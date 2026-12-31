//! Verified contact name cache, display-name sanitising, and conflict key
//! normalization for automatic contact naming (x0x #2977).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use icu_normalizer::ComposingNormalizer;
use icu_properties::props::GeneralCategory;
use icu_properties::{CodePointMapData, CodePointMapDataBorrowed};
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, Mutex, RwLock};
use tokio::time::Instant;

use crate::contacts::MAX_CONTACT_LABEL_BYTES;
use crate::identity::{AgentId, MachineId};
use crate::revocation::{RevocationSet, RevokedSubject};

const CACHE_VERSION: u32 = 1;
const DEFAULT_SAVE_THROTTLE: Duration = Duration::from_secs(10);
const FAILED_WRITE_RETRY_MIN: Duration = Duration::from_millis(100);
const FAILED_WRITE_RETRY_MAX: Duration = Duration::from_secs(60);

/// Default filename for the verified contact name cache inside the daemon data dir.
pub const CONTACT_NAMES_FILE: &str = "contact-names.json";

/// Derive the verified contact name cache path as a sibling of `contacts_path`.
///
/// Uses `contact-names.json` next to `contacts.json`, and `<stem>-names.json`
/// for custom filenames so tests sharing a directory do not collide.
#[must_use]
pub fn cache_path_for_contacts(contacts_path: &Path) -> PathBuf {
    let file_name = contacts_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("contacts.json");
    if file_name == "contacts.json" {
        contacts_path.with_file_name(CONTACT_NAMES_FILE)
    } else {
        let stem = contacts_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("contacts");
        contacts_path.with_file_name(format!("{stem}-names.json"))
    }
}

fn collapse_spaces(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Truncate `s` to at most `max_bytes` UTF-8 bytes on a character boundary,
/// trimming any trailing whitespace left by truncation.
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s.trim_end();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].trim_end()
}

fn is_stripped_invisible(gc: CodePointMapDataBorrowed<'_, GeneralCategory>, ch: char) -> bool {
    gc.get(ch) == GeneralCategory::Format
        || ch.is_control()
        || matches!(
            ch,
            '\u{034F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FFA0}'
        )
}

/// Sanitise a candidate contact display name from any source (including user labels).
///
/// Strips ANSI escape sequences, control characters, bidi controls, Unicode
/// General Category `Cf` format characters, and blank-looking invisible filler
/// characters, collapses whitespace runs, and caps the result at
/// [`MAX_CONTACT_LABEL_BYTES`] bytes on a character boundary. Returns `None`
/// when nothing remains.
#[must_use]
pub fn sanitize_contact_display_name(raw: &str) -> Option<String> {
    let gc = CodePointMapData::<GeneralCategory>::new();
    let stripped = x0x_api::harness_wakes::strip_control_and_collapse_whitespace(raw);
    let no_format: String = stripped
        .chars()
        .filter(|&ch| !is_stripped_invisible(gc, ch))
        .collect();
    let collapsed = collapse_spaces(&no_format);
    let bounded = truncate_utf8_bytes(&collapsed, MAX_CONTACT_LABEL_BYTES);
    (!bounded.is_empty()).then(|| bounded.to_string())
}

/// Normalize a sanitised display name for conflict comparison: NFKC, format
/// and invisible filler characters stripped, case-folded, and
/// whitespace-collapsed.
///
/// Lookalike characters from different scripts (cross-script homoglyphs) are
/// not fully caught by NFKC and case-folding.
#[must_use]
pub fn conflict_comparison_key(name: &str) -> Option<String> {
    let nfkc = ComposingNormalizer::new_nfkc();
    let gc = CodePointMapData::<GeneralCategory>::new();
    let normalized = nfkc.normalize(name);
    let stripped: String = normalized
        .chars()
        .filter(|&ch| !is_stripped_invisible(gc, ch))
        .collect();
    // Lower -> upper -> lower folds full-case pairs such as `ß`/`ẞ` -> `ss`
    // and final sigma `ς` -> `σ` using std Unicode tables.
    let folded = stripped.to_lowercase().to_uppercase().to_lowercase();
    let renorm = nfkc.normalize(&folded);
    let clean: String = renorm
        .chars()
        .filter(|&ch| !is_stripped_invisible(gc, ch))
        .collect();
    let collapsed = collapse_spaces(&clean);
    (!collapsed.is_empty()).then_some(collapsed)
}

/// Format an own-machine display name with its 8-character short agent ID
/// (`"<machine_name> · <short_hex>"`), staying within [`MAX_CONTACT_LABEL_BYTES`].
#[must_use]
pub fn format_own_machine_with_short_id(machine_name: &str, short_hex: &str) -> String {
    const SEP: &str = " \u{00B7} ";
    let suffix_len = SEP.len() + short_hex.len();
    let max_prefix = MAX_CONTACT_LABEL_BYTES.saturating_sub(suffix_len);
    let prefix = truncate_utf8_bytes(machine_name, max_prefix);
    if prefix.is_empty() {
        short_hex.to_string()
    } else {
        format!("{prefix}{SEP}{short_hex}")
    }
}

/// Last verified advertised `self_name` for a contact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedAdvertisedName {
    pub name: String,
    pub machine_id: MachineId,
    pub observed_at: u64,
    #[serde(default)]
    pub announced_at: u64,
}

/// Last verified own-machine binding hint for a contact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedOwnMachineHint {
    pub machine_id: MachineId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<u64>,
    pub verified_at: u64,
}

/// Per-contact cached naming state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedContactNameEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertised: Option<CachedAdvertisedName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_machine: Option<CachedOwnMachineHint>,
}

impl CachedContactNameEntry {
    fn is_empty(&self) -> bool {
        self.advertised.is_none() && self.own_machine.is_none()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct ContactNamesFile {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    entries: Vec<ContactNamesFileEntry>,
}

const fn default_version() -> u32 {
    CACHE_VERSION
}

#[derive(Debug, Serialize, Deserialize)]
struct ContactNamesFileEntry {
    agent_id: AgentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    advertised: Option<CachedAdvertisedName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    own_machine: Option<CachedOwnMachineHint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    advertised_cleared_at: Option<u64>,
}

#[derive(Debug, Default)]
struct CacheInner {
    entries: HashMap<[u8; 32], CachedContactNameEntry>,
    /// Latest accepted `announced_at` per contact (including explicit clears),
    /// so concurrent out-of-order feeds cannot overwrite newer names or
    /// resurrect cleared names.
    last_advertised_announced_at: HashMap<[u8; 32], u64>,
    dirty: bool,
    last_save: Option<Instant>,
    flush_scheduled: bool,
    consecutive_failures: u32,
}

#[derive(Debug)]
struct CacheState {
    path: PathBuf,
    throttle: Duration,
    inner: RwLock<CacheInner>,
    persist_lock: Mutex<()>,
    flush_handle: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    save_seq: watch::Sender<u64>,
    attempt_seq: watch::Sender<u64>,
}

impl CacheState {
    fn failed_retry_delay(&self, consecutive_failures: u32) -> Duration {
        let base = self.throttle.max(FAILED_WRITE_RETRY_MIN);
        let shift = consecutive_failures.saturating_sub(1).min(3);
        let cap = FAILED_WRITE_RETRY_MAX.max(base);
        base.saturating_mul(1u32 << shift).min(cap)
    }

    fn schedule_trailing_flush(self: &Arc<Self>, delay: Duration) -> bool {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let weak = Arc::downgrade(self);
        let task = handle.spawn(async move {
            tokio::time::sleep(delay).await;
            if let Some(state) = weak.upgrade() {
                state.run_trailing_flush().await;
            }
        });
        let mut slot = self
            .flush_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = slot.replace(task);
        true
    }

    async fn run_trailing_flush(self: &Arc<Self>) {
        self.persist_inner(false, true).await;
    }

    async fn maybe_persist(self: &Arc<Self>, force: bool) {
        self.persist_inner(force, false).await;
    }

    async fn persist_inner(self: &Arc<Self>, force: bool, from_trailing_timer: bool) {
        let _guard = self.persist_lock.lock().await;
        let payload = {
            let mut inner = self.inner.write().await;
            if from_trailing_timer {
                inner.flush_scheduled = false;
            }
            if !inner.dirty {
                return;
            }
            if !force {
                if let Some(last_save) = inner.last_save {
                    let elapsed = last_save.elapsed();
                    if elapsed < self.throttle {
                        if !inner.flush_scheduled {
                            let delay = self.throttle.saturating_sub(elapsed);
                            if self.schedule_trailing_flush(delay) {
                                inner.flush_scheduled = true;
                            }
                        }
                        return;
                    }
                }
            }
            let mut all_ids: HashSet<[u8; 32]> = inner.entries.keys().copied().collect();
            all_ids.extend(
                inner
                    .last_advertised_announced_at
                    .iter()
                    .filter(|(_, &ts)| ts > 0)
                    .map(|(id, _)| *id),
            );
            let mut entries: Vec<ContactNamesFileEntry> = all_ids
                .into_iter()
                .filter_map(|id| {
                    let e = inner.entries.get(&id);
                    let advertised = e.and_then(|e| e.advertised.clone());
                    let own_machine = e.and_then(|e| e.own_machine.clone());
                    let advertised_cleared_at = if advertised.is_none() {
                        inner
                            .last_advertised_announced_at
                            .get(&id)
                            .copied()
                            .filter(|&ts| ts > 0)
                    } else {
                        None
                    };
                    if advertised.is_none()
                        && own_machine.is_none()
                        && advertised_cleared_at.is_none()
                    {
                        return None;
                    }
                    Some(ContactNamesFileEntry {
                        agent_id: AgentId(id),
                        advertised,
                        own_machine,
                        advertised_cleared_at,
                    })
                })
                .collect();
            entries.sort_by_key(|e| e.agent_id.0);
            let file = ContactNamesFile {
                version: CACHE_VERSION,
                entries,
            };
            match serde_json::to_vec_pretty(&file) {
                Ok(bytes) => {
                    inner.dirty = false;
                    inner.last_save = Some(Instant::now());
                    bytes
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to serialize contact-names cache");
                    return;
                }
            }
        };

        let result = crate::secret_file::write_secret_file(&self.path, &payload).await;
        let next_attempt = self.attempt_seq.borrow().saturating_add(1);
        let _ = self.attempt_seq.send_replace(next_attempt);
        match result {
            Ok(()) => {
                {
                    let mut inner = self.inner.write().await;
                    inner.consecutive_failures = 0;
                }
                let next_save = self.save_seq.borrow().saturating_add(1);
                let _ = self.save_seq.send_replace(next_save);
            }
            Err(e) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %e,
                    "failed to persist contact-names cache"
                );
                let mut inner = self.inner.write().await;
                inner.dirty = true;
                inner.consecutive_failures = inner.consecutive_failures.saturating_add(1);
                if !inner.flush_scheduled {
                    let delay = self.failed_retry_delay(inner.consecutive_failures);
                    if self.schedule_trailing_flush(delay) {
                        inner.flush_scheduled = true;
                    }
                }
            }
        }
    }
}

/// Local persisted cache of verified advertised names and own-machine hints,
/// scoped strictly to agents in the contact store.
#[derive(Debug)]
pub struct ContactNameCache {
    state: Arc<CacheState>,
}

impl Drop for ContactNameCache {
    fn drop(&mut self) {
        let mut slot = self
            .state
            .flush_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(handle) = slot.take() {
            handle.abort();
        }
    }
}

impl ContactNameCache {
    /// Load an existing cache file from `path`, or create an empty cache when
    /// absent or unreadable.
    #[must_use]
    pub fn load(path: PathBuf) -> Self {
        Self::load_with_throttle(path, DEFAULT_SAVE_THROTTLE)
    }

    #[must_use]
    pub(crate) fn load_with_throttle(path: PathBuf, throttle: Duration) -> Self {
        let mut entries = HashMap::new();
        let mut last_advertised_announced_at = HashMap::new();
        if path.exists() {
            match std::fs::read_to_string(&path) {
                Ok(raw) => match serde_json::from_str::<ContactNamesFile>(&raw) {
                    Ok(file) if file.version == CACHE_VERSION => {
                        for item in file.entries {
                            let advertised = item.advertised.and_then(|mut adv| {
                                let clean = sanitize_contact_display_name(&adv.name)?;
                                if adv.machine_id.0 == [0u8; 32] {
                                    return None;
                                }
                                adv.name = clean;
                                Some(adv)
                            });
                            if let Some(ref adv) = advertised {
                                if adv.announced_at > 0 {
                                    last_advertised_announced_at
                                        .insert(item.agent_id.0, adv.announced_at);
                                }
                            } else if let Some(cleared_at) = item.advertised_cleared_at {
                                if cleared_at > 0 {
                                    last_advertised_announced_at
                                        .insert(item.agent_id.0, cleared_at);
                                }
                            }
                            let own_machine =
                                item.own_machine.filter(|h| h.machine_id.0 != [0u8; 32]);
                            let entry = CachedContactNameEntry {
                                advertised,
                                own_machine,
                            };
                            if !entry.is_empty() {
                                entries.insert(item.agent_id.0, entry);
                            }
                        }
                    }
                    Ok(file) => {
                        tracing::warn!(
                            path = %path.display(),
                            version = file.version,
                            expected = CACHE_VERSION,
                            "ignoring unsupported contact-names cache version"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            path = %path.display(),
                            error = %e,
                            "ignoring unreadable contact-names cache"
                        );
                    }
                },
                Err(e) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "failed to read contact-names cache"
                    );
                }
            }
        }
        let (save_seq, _) = watch::channel(0u64);
        let (attempt_seq, _) = watch::channel(0u64);
        Self {
            state: Arc::new(CacheState {
                path,
                throttle,
                inner: RwLock::new(CacheInner {
                    entries,
                    last_advertised_announced_at,
                    dirty: false,
                    last_save: None,
                    flush_scheduled: false,
                    consecutive_failures: 0,
                }),
                persist_lock: Mutex::new(()),
                flush_handle: std::sync::Mutex::new(None),
                save_seq,
                attempt_seq,
            }),
        }
    }

    /// Storage path for this cache.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.state.path
    }

    /// Snapshot the cached entry for one contact.
    pub async fn get(&self, agent_id: &AgentId) -> Option<CachedContactNameEntry> {
        self.state
            .inner
            .read()
            .await
            .entries
            .get(&agent_id.0)
            .cloned()
    }

    /// Snapshot cached entries for a slice of contacts.
    pub async fn snapshot_for(
        &self,
        agents: &[AgentId],
    ) -> HashMap<AgentId, CachedContactNameEntry> {
        let inner = self.state.inner.read().await;
        agents
            .iter()
            .filter_map(|id| inner.entries.get(&id.0).cloned().map(|e| (*id, e)))
            .collect()
    }

    /// Number of contacts currently represented in the cache.
    pub async fn len(&self) -> usize {
        self.state.inner.read().await.entries.len()
    }

    /// Whether the cache has no entries.
    pub async fn is_empty(&self) -> bool {
        self.state.inner.read().await.entries.is_empty()
    }

    /// Leaf-lock in-memory update for [`Self::record_advertised_name`].
    ///
    /// Callers that must re-check contact membership under `contact_store.read()`
    /// call this while holding the read guard, then drop the guard and call
    /// [`Self::persist_if_dirty`].
    pub(crate) async fn record_advertised_name_in_memory(
        &self,
        agent_id: AgentId,
        raw_name: &str,
        machine_id: MachineId,
        observed_at: u64,
        announced_at: u64,
    ) -> bool {
        if machine_id.0 == [0u8; 32] {
            return false;
        }
        let Some(clean) = sanitize_contact_display_name(raw_name) else {
            return self
                .clear_advertised_name_in_memory(&agent_id, announced_at)
                .await;
        };
        let mut inner = self.state.inner.write().await;
        if inner
            .last_advertised_announced_at
            .get(&agent_id.0)
            .is_some_and(|&prev| announced_at < prev)
        {
            return false;
        }
        inner
            .last_advertised_announced_at
            .insert(agent_id.0, announced_at);
        let entry = inner.entries.entry(agent_id.0).or_default();
        let mut changed = match &entry.advertised {
            Some(prev) => prev.name != clean || prev.machine_id != machine_id,
            None => true,
        };
        entry.advertised = Some(CachedAdvertisedName {
            name: clean,
            machine_id,
            observed_at,
            announced_at,
        });
        if entry
            .own_machine
            .as_ref()
            .is_some_and(|h| h.machine_id != machine_id)
        {
            entry.own_machine = None;
            changed = true;
        }
        if changed {
            inner.dirty = true;
        }
        changed
    }

    /// Leaf-lock in-memory clear for [`Self::clear_advertised_name`].
    pub(crate) async fn clear_advertised_name_in_memory(
        &self,
        agent_id: &AgentId,
        announced_at: u64,
    ) -> bool {
        let mut inner = self.state.inner.write().await;
        if inner
            .last_advertised_announced_at
            .get(&agent_id.0)
            .is_some_and(|&prev| announced_at < prev)
        {
            return false;
        }
        let had_watermark = inner.last_advertised_announced_at.contains_key(&agent_id.0);
        inner
            .last_advertised_announced_at
            .insert(agent_id.0, announced_at);
        let mut changed = !had_watermark && announced_at > 0;
        if let Some(entry) = inner.entries.get_mut(&agent_id.0) {
            if entry.advertised.take().is_some() {
                changed = true;
            }
            if entry.is_empty() {
                inner.entries.remove(&agent_id.0);
            }
        }
        if changed {
            inner.dirty = true;
        }
        changed
    }

    /// Leaf-lock in-memory update for [`Self::record_own_machine_hint`].
    pub(crate) async fn record_own_machine_hint_in_memory(
        &self,
        agent_id: AgentId,
        machine_id: MachineId,
        cert_not_after: Option<u64>,
        verified_at: u64,
    ) -> bool {
        if machine_id.0 == [0u8; 32] {
            return false;
        }
        let mut inner = self.state.inner.write().await;
        let entry = inner.entries.entry(agent_id.0).or_default();
        let changed = match &entry.own_machine {
            Some(prev) => prev.machine_id != machine_id || prev.cert_not_after != cert_not_after,
            None => true,
        };
        entry.own_machine = Some(CachedOwnMachineHint {
            machine_id,
            cert_not_after,
            verified_at,
        });
        if changed {
            inner.dirty = true;
        }
        changed
    }

    /// Leaf-lock in-memory purge used under `revocation_set.read()` to close
    /// TOCTOU races between an in-flight feed/seed and a concurrent revocation.
    pub(crate) async fn purge_revoked_in_memory(
        &self,
        agent_id: &AgentId,
        machine_id: &MachineId,
        agent_revoked: bool,
        machine_or_binding_revoked: bool,
    ) -> bool {
        if !agent_revoked && !machine_or_binding_revoked {
            return false;
        }
        let mut inner = self.state.inner.write().await;
        let mut changed = false;
        if agent_revoked {
            let removed_wm = inner
                .last_advertised_announced_at
                .remove(&agent_id.0)
                .is_some();
            if inner.entries.remove(&agent_id.0).is_some() || removed_wm {
                changed = true;
            }
        } else if machine_or_binding_revoked {
            let mut drop_adv_watermark = false;
            if let Some(entry) = inner.entries.get_mut(&agent_id.0) {
                if entry
                    .advertised
                    .as_ref()
                    .is_some_and(|adv| adv.machine_id == *machine_id)
                {
                    entry.advertised = None;
                    drop_adv_watermark = true;
                    changed = true;
                }
                if entry
                    .own_machine
                    .as_ref()
                    .is_some_and(|h| h.machine_id == *machine_id)
                {
                    entry.own_machine = None;
                    changed = true;
                }
                if entry.is_empty() {
                    inner.entries.remove(&agent_id.0);
                }
            }
            if drop_adv_watermark {
                inner.last_advertised_announced_at.remove(&agent_id.0);
            }
        }
        if changed {
            inner.dirty = true;
        }
        changed
    }

    /// Persist dirty state subject to the save throttle (scheduling a coalesced
    /// trailing flush when inside the throttle window).
    pub(crate) async fn persist_if_dirty(&self) {
        self.state.maybe_persist(false).await;
    }

    /// Record a verified advertised name for a contact.
    ///
    /// Sanitises and bounds the name on entry. If nothing remains after
    /// sanitising, clears any cached advertised name for the contact.
    /// Ignores updates older than the latest accepted `announced_at`.
    /// Writes to disk only when the name or announcing machine changed,
    /// subject to the save throttle (with a coalesced trailing flush).
    pub async fn record_advertised_name(
        &self,
        agent_id: AgentId,
        raw_name: &str,
        machine_id: MachineId,
        observed_at: u64,
        announced_at: u64,
    ) {
        if self
            .record_advertised_name_in_memory(
                agent_id,
                raw_name,
                machine_id,
                observed_at,
                announced_at,
            )
            .await
        {
            self.state.maybe_persist(false).await;
        }
    }

    /// Clear the cached advertised name for a contact (explicit empty clear).
    ///
    /// Ignores clears older than the latest accepted `announced_at`.
    pub async fn clear_advertised_name(&self, agent_id: &AgentId, announced_at: u64) {
        if self
            .clear_advertised_name_in_memory(agent_id, announced_at)
            .await
        {
            self.state.maybe_persist(false).await;
        }
    }

    /// Record a verified own-machine hint for a contact.
    pub async fn record_own_machine_hint(
        &self,
        agent_id: AgentId,
        machine_id: MachineId,
        cert_not_after: Option<u64>,
        verified_at: u64,
    ) {
        if self
            .record_own_machine_hint_in_memory(agent_id, machine_id, cert_not_after, verified_at)
            .await
        {
            self.state.maybe_persist(false).await;
        }
    }

    /// Drop the persisted own-machine hint for a contact without touching any
    /// cached advertised name, persisting immediately so an invalidated or
    /// expired hint cannot revive across restarts.
    pub async fn clear_own_machine_hint(&self, agent_id: &AgentId) {
        let changed = {
            let mut inner = self.state.inner.write().await;
            let mut changed = false;
            if let Some(entry) = inner.entries.get_mut(&agent_id.0) {
                if entry.own_machine.take().is_some() {
                    changed = true;
                }
                if entry.is_empty() {
                    inner.entries.remove(&agent_id.0);
                }
            }
            if changed {
                inner.dirty = true;
            }
            changed
        };
        if changed {
            self.state.maybe_persist(true).await;
        }
    }

    /// Delete all cached entries for a contact (removal or revocation) and
    /// persist immediately so removed or revoked data does not linger on disk.
    pub async fn remove(&self, agent_id: &AgentId) {
        let removed = {
            let mut inner = self.state.inner.write().await;
            let removed_wm = inner
                .last_advertised_announced_at
                .remove(&agent_id.0)
                .is_some();
            let removed = inner.entries.remove(&agent_id.0).is_some() || removed_wm;
            if removed {
                inner.dirty = true;
            }
            removed
        };
        if removed {
            self.state.maybe_persist(true).await;
        }
    }

    /// Delete cached entries for multiple contacts and persist immediately if
    /// any were present.
    pub async fn remove_many(&self, agent_ids: &[AgentId]) {
        let removed = {
            let mut inner = self.state.inner.write().await;
            let mut any = false;
            for id in agent_ids {
                let removed_wm = inner.last_advertised_announced_at.remove(&id.0).is_some();
                if inner.entries.remove(&id.0).is_some() || removed_wm {
                    any = true;
                }
            }
            if any {
                inner.dirty = true;
            }
            any
        };
        if removed {
            self.state.maybe_persist(true).await;
        }
    }

    /// Delete cached entries for a revoked `(agent, machine)` binding,
    /// comparing `machine_id` so a name or hint learned from another machine
    /// is preserved. Persists immediately if anything changed.
    pub async fn remove_binding(&self, agent_id: &AgentId, machine_id: &MachineId) {
        let changed = self
            .purge_revoked_in_memory(agent_id, machine_id, false, true)
            .await;
        if changed {
            self.state.maybe_persist(true).await;
        }
    }

    /// Delete cached advertised names and own-machine hints associated with a
    /// revoked machine across all contacts, persisting immediately if changed.
    pub async fn remove_machine(&self, machine_id: &MachineId) {
        let changed = {
            let mut inner = self.state.inner.write().await;
            let mut changed = false;
            let mut drop_watermarks = Vec::new();
            for (agent_bytes, entry) in &mut inner.entries {
                if entry
                    .advertised
                    .as_ref()
                    .is_some_and(|adv| adv.machine_id == *machine_id)
                {
                    entry.advertised = None;
                    drop_watermarks.push(*agent_bytes);
                    changed = true;
                }
                if entry
                    .own_machine
                    .as_ref()
                    .is_some_and(|h| h.machine_id == *machine_id)
                {
                    entry.own_machine = None;
                    changed = true;
                }
            }
            for agent_bytes in drop_watermarks {
                inner.last_advertised_announced_at.remove(&agent_bytes);
            }
            inner.entries.retain(|_, entry| !entry.is_empty());
            if changed {
                inner.dirty = true;
            }
            changed
        };
        if changed {
            self.state.maybe_persist(true).await;
        }
    }

    /// Purge cached entries affected by one or more newly inserted revocation
    /// subjects (Agent, matching AgentMachineBinding, or Machine).
    pub async fn purge_for_revoked_subjects(&self, subjects: &[RevokedSubject]) {
        if subjects.is_empty() {
            return;
        }
        let changed = {
            let mut inner = self.state.inner.write().await;
            let mut changed = false;
            for subject in subjects {
                match subject {
                    RevokedSubject::Agent(agent_id) => {
                        let removed_wm = inner
                            .last_advertised_announced_at
                            .remove(&agent_id.0)
                            .is_some();
                        if inner.entries.remove(&agent_id.0).is_some() || removed_wm {
                            changed = true;
                        }
                    }
                    RevokedSubject::AgentMachineBinding(binding) => {
                        let mut drop_watermark = false;
                        if let Some(entry) = inner.entries.get_mut(&binding.agent.0) {
                            if entry
                                .advertised
                                .as_ref()
                                .is_some_and(|adv| adv.machine_id == binding.machine)
                            {
                                entry.advertised = None;
                                drop_watermark = true;
                                changed = true;
                            }
                            if entry
                                .own_machine
                                .as_ref()
                                .is_some_and(|h| h.machine_id == binding.machine)
                            {
                                entry.own_machine = None;
                                changed = true;
                            }
                            if entry.is_empty() {
                                inner.entries.remove(&binding.agent.0);
                            }
                        }
                        if drop_watermark {
                            inner.last_advertised_announced_at.remove(&binding.agent.0);
                        }
                    }
                    RevokedSubject::Machine(machine_id) => {
                        let mut drop_watermarks = Vec::new();
                        for (agent_bytes, entry) in &mut inner.entries {
                            if entry
                                .advertised
                                .as_ref()
                                .is_some_and(|adv| adv.machine_id == *machine_id)
                            {
                                entry.advertised = None;
                                drop_watermarks.push(*agent_bytes);
                                changed = true;
                            }
                            if entry
                                .own_machine
                                .as_ref()
                                .is_some_and(|h| h.machine_id == *machine_id)
                            {
                                entry.own_machine = None;
                                changed = true;
                            }
                        }
                        for agent_bytes in drop_watermarks {
                            inner.last_advertised_announced_at.remove(&agent_bytes);
                        }
                        inner.entries.retain(|_, entry| !entry.is_empty());
                    }
                    RevokedSubject::ShareGrant(_) => {}
                }
            }
            if changed {
                inner.dirty = true;
            }
            changed
        };
        if changed {
            self.state.maybe_persist(true).await;
        }
    }

    /// Reconcile loaded cache entries against the current eligible (present and
    /// non-revoked) contacts and the loaded revocation set, removing any orphan
    /// or revoked entries and persisting immediately if anything changed.
    pub(crate) async fn reconcile_contacts(
        &self,
        eligible_contacts: &HashSet<AgentId>,
        revocations: &RwLock<RevocationSet>,
    ) {
        let rev = revocations.read().await;
        let changed = {
            let mut inner = self.state.inner.write().await;
            let mut changed = false;
            let mut drop_watermarks = Vec::new();
            inner.entries.retain(|agent_bytes, entry| {
                let agent_id = AgentId(*agent_bytes);
                if !eligible_contacts.contains(&agent_id) || rev.is_agent_revoked(&agent_id) {
                    drop_watermarks.push(*agent_bytes);
                    changed = true;
                    return false;
                }
                if entry.advertised.as_ref().is_some_and(|adv| {
                    rev.is_machine_revoked(&adv.machine_id)
                        || rev.is_binding_revoked(&agent_id, &adv.machine_id)
                }) {
                    entry.advertised = None;
                    drop_watermarks.push(*agent_bytes);
                    changed = true;
                }
                if entry.own_machine.as_ref().is_some_and(|h| {
                    rev.is_machine_revoked(&h.machine_id)
                        || rev.is_binding_revoked(&agent_id, &h.machine_id)
                }) {
                    entry.own_machine = None;
                    changed = true;
                }
                !entry.is_empty()
            });
            for agent_bytes in drop_watermarks {
                inner.last_advertised_announced_at.remove(&agent_bytes);
            }
            let wm_before = inner.last_advertised_announced_at.len();
            inner.last_advertised_announced_at.retain(|agent_bytes, _| {
                let agent_id = AgentId(*agent_bytes);
                eligible_contacts.contains(&agent_id) && !rev.is_agent_revoked(&agent_id)
            });
            if inner.last_advertised_announced_at.len() != wm_before {
                changed = true;
            }
            if changed {
                inner.dirty = true;
            }
            changed
        };
        drop(rev);
        if changed {
            self.state.maybe_persist(true).await;
        }
    }

    /// Flush any pending dirty changes to disk immediately.
    pub async fn flush(&self) {
        self.state.maybe_persist(true).await;
    }

    #[cfg(test)]
    pub(crate) fn save_count_for_test(&self) -> u64 {
        *self.state.save_seq.borrow()
    }

    #[cfg(test)]
    pub(crate) async fn wait_for_save_after_for_test(&self, after: u64) -> u64 {
        let mut rx = self.state.save_seq.subscribe();
        loop {
            let cur = *rx.borrow_and_update();
            if cur > after {
                return cur;
            }
            if rx.changed().await.is_err() {
                return cur;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn attempt_count_for_test(&self) -> u64 {
        *self.state.attempt_seq.borrow()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_control_bidi_format_ansi_and_caps_bytes() {
        assert_eq!(
            sanitize_contact_display_name("  Alice\t\n  Smith  "),
            Some("Alice Smith".to_string())
        );
        assert_eq!(
            sanitize_contact_display_name("\x1b[31mRed\x1b[0m\u{200B}\u{202E}Name\u{FEFF}"),
            Some("RedName".to_string())
        );
        // Unicode GeneralCategory::Format (Cf) outside the hardcoded bidi list
        assert_eq!(
            sanitize_contact_display_name("A\u{E0001}B\u{0600}C"),
            Some("ABC".to_string())
        );
        // Blank-looking non-Cf invisible fillers (Hangul Filler, CGJ, Braille Pattern Blank)
        assert_eq!(
            sanitize_contact_display_name("\u{3164}\u{034F}\u{2800}\u{FFA0}"),
            None
        );
        assert_eq!(
            sanitize_contact_display_name("A\u{034F}li\u{3164}ce\u{2800}"),
            Some("Alice".to_string())
        );
        // Emoji presentation variation selector (U+FE0F) stays intact for user labels.
        assert_eq!(
            sanitize_contact_display_name("\u{2600}\u{FE0F} Sun"),
            Some("\u{2600}\u{FE0F} Sun".to_string())
        );
        assert_eq!(
            sanitize_contact_display_name("\u{200B}\u{202E}\t\n  "),
            None
        );

        // Multi-byte UTF-8 boundary cap at MAX_CONTACT_LABEL_BYTES (128).
        let long = "é".repeat(100); // 200 bytes
        let capped = sanitize_contact_display_name(&long).expect("non-empty");
        assert!(capped.len() <= MAX_CONTACT_LABEL_BYTES);
        assert_eq!(capped, "é".repeat(64));

        // HTML characters are preserved as plain text (GUI escapes on render).
        assert_eq!(
            sanitize_contact_display_name("<b>Alice</b>"),
            Some("<b>Alice</b>".to_string())
        );
    }

    #[test]
    fn conflict_key_uses_nfkc_format_strip_and_case_fold() {
        // Fullwidth ASCII -> NFKC -> ASCII -> case-folded.
        assert_eq!(
            conflict_comparison_key("Ａｌｉｃｅ"),
            conflict_comparison_key("alice")
        );
        // Zero-width and bidi stripped.
        assert_eq!(
            conflict_comparison_key("A\u{200B}li\u{202E}ce"),
            conflict_comparison_key("Alice")
        );
        // Ligatures under NFKC.
        assert_eq!(
            conflict_comparison_key("ﬁre"),
            conflict_comparison_key("FIRE")
        );
        // Combining vs precomposed.
        assert_eq!(
            conflict_comparison_key("Cafe\u{0301}"),
            conflict_comparison_key("café")
        );
        // Case folding sharp s.
        assert_eq!(
            conflict_comparison_key("Straße"),
            conflict_comparison_key("STRASSE")
        );
        // Blank-looking non-Cf fillers cannot evade conflict matching.
        assert_eq!(
            conflict_comparison_key("A\u{034F}li\u{3164}ce\u{2800}"),
            conflict_comparison_key("Alice")
        );
        assert_eq!(conflict_comparison_key("\u{3164}\u{2800}\u{034F}"), None);
    }

    #[test]
    fn format_own_machine_respects_byte_cap() {
        let short = "8dcb634c";
        assert_eq!(
            format_own_machine_with_short_id("studio", short),
            "studio \u{00B7} 8dcb634c"
        );
        let long_name = "m".repeat(MAX_CONTACT_LABEL_BYTES);
        let formatted = format_own_machine_with_short_id(&long_name, short);
        assert!(formatted.len() <= MAX_CONTACT_LABEL_BYTES);
        assert!(formatted.ends_with(" \u{00B7} 8dcb634c"));
    }

    #[tokio::test(start_paused = true)]
    async fn cache_persists_throttles_clears_and_reloads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("contact-names.json");
        let cache = ContactNameCache::load_with_throttle(path.clone(), Duration::from_secs(10));
        let agent = AgentId([0x11; 32]);
        let machine = MachineId([0x22; 32]);

        // First write persists immediately.
        cache
            .record_advertised_name(agent, "  Alice\u{200B}  ", machine, 100, 100)
            .await;
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reload sees sanitised name.
        let reloaded = ContactNameCache::load(path.clone());
        assert_eq!(
            reloaded.get(&agent).await.unwrap().advertised.unwrap().name,
            "Alice"
        );

        // Second write within throttle stays in memory until the trailing flush fires.
        let saves_before = cache.save_count_for_test();
        cache
            .record_advertised_name(agent, "Alice 2", machine, 101, 101)
            .await;
        let still_old = ContactNameCache::load(path.clone());
        assert_eq!(
            still_old
                .get(&agent)
                .await
                .unwrap()
                .advertised
                .unwrap()
                .name,
            "Alice"
        );

        // Advance past throttle -> trailing flush writes "Alice 2" without another change.
        tokio::time::advance(Duration::from_secs(10)).await;
        cache.wait_for_save_after_for_test(saves_before).await;
        let updated = ContactNameCache::load(path.clone());
        assert_eq!(
            updated.get(&agent).await.unwrap().advertised.unwrap().name,
            "Alice 2"
        );

        // Explicit clear removes advertised name on flush.
        cache.clear_advertised_name(&agent, 102).await;
        cache.flush().await;
        let cleared = ContactNameCache::load(path.clone());
        assert!(cleared.get(&agent).await.is_none());

        // Hint + clear_own_machine_hint leaves advertised untouched.
        cache
            .record_advertised_name(agent, "Alice 3", machine, 200, 200)
            .await;
        cache
            .record_own_machine_hint(agent, machine, Some(9999), 200)
            .await;
        cache.flush().await;
        assert!(ContactNameCache::load(path.clone())
            .get(&agent)
            .await
            .unwrap()
            .own_machine
            .is_some());
        cache.clear_own_machine_hint(&agent).await;
        let after_hint_clear = ContactNameCache::load(path.clone())
            .get(&agent)
            .await
            .unwrap();
        assert!(after_hint_clear.own_machine.is_none());
        assert_eq!(after_hint_clear.advertised.unwrap().name, "Alice 3");

        // Remove persists immediately.
        cache.remove(&agent).await;
        assert!(ContactNameCache::load(path).get(&agent).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn burst_and_clear_inside_throttle_window_flush_without_explicit_flush() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("contact-names.json");
        let cache = ContactNameCache::load_with_throttle(path.clone(), Duration::from_secs(10));
        let a1 = AgentId([0x01; 32]);
        let a2 = AgentId([0x02; 32]);
        let a3 = AgentId([0x03; 32]);
        let m1 = MachineId([0x11; 32]);
        let m2 = MachineId([0x12; 32]);
        let m3 = MachineId([0x13; 32]);

        // First write persists immediately.
        cache
            .record_advertised_name(a1, "First", m1, 100, 100)
            .await;
        let saves_after_first = cache.save_count_for_test();
        assert_eq!(saves_after_first, 1);

        // Burst inside the 10 s throttle window: two new names plus an explicit clear of a1.
        cache
            .record_advertised_name(a2, "Second", m2, 101, 101)
            .await;
        cache
            .record_advertised_name(a3, "Third", m3, 102, 102)
            .await;
        cache.clear_advertised_name(&a1, 103).await;

        // Disk still shows only the pre-throttle state; no extra saves fired yet.
        assert_eq!(cache.save_count_for_test(), saves_after_first);
        let pre = ContactNameCache::load(path.clone());
        assert_eq!(
            pre.get(&a1).await.unwrap().advertised.unwrap().name,
            "First"
        );
        assert!(pre.get(&a2).await.is_none());
        assert!(pre.get(&a3).await.is_none());

        // Advance past the throttle window with NO explicit flush() and NO further mutation.
        tokio::time::advance(Duration::from_secs(10)).await;
        let saves_after_trailing = cache.wait_for_save_after_for_test(saves_after_first).await;
        assert_eq!(
            saves_after_trailing,
            saves_after_first + 1,
            "burst must coalesce into a single trailing write"
        );

        let post = ContactNameCache::load(path);
        assert!(post.get(&a1).await.is_none(), "cleared name must stay gone");
        assert_eq!(
            post.get(&a2).await.unwrap().advertised.unwrap().name,
            "Second"
        );
        assert_eq!(
            post.get(&a3).await.unwrap().advertised.unwrap().name,
            "Third"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failed_write_schedules_trailing_retry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("contact-names.json");
        // Block the target path with a directory so atomic rename fails reliably
        // (even under root in containerised CI).
        std::fs::create_dir(&path).expect("blocking dir");

        let cache = ContactNameCache::load_with_throttle(path.clone(), Duration::from_secs(10));
        let agent = AgentId([0x44; 32]);
        let machine = MachineId([0x55; 32]);

        cache
            .record_advertised_name(agent, "RetryMe", machine, 100, 100)
            .await;
        assert_eq!(cache.save_count_for_test(), 0);
        assert_eq!(cache.attempt_count_for_test(), 1);

        // Remove the obstruction; advancing past retry delay must persist without another write.
        std::fs::remove_dir(&path).expect("remove blocking dir");
        tokio::time::advance(Duration::from_secs(10)).await;
        cache.wait_for_save_after_for_test(0).await;

        let reloaded = ContactNameCache::load(path);
        assert_eq!(
            reloaded.get(&agent).await.unwrap().advertised.unwrap().name,
            "RetryMe"
        );
    }

    #[tokio::test]
    async fn out_of_order_announced_at_cannot_overwrite_or_resurrect_clear() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("contact-names.json");
        let cache = ContactNameCache::load_with_throttle(path, Duration::from_secs(10));
        let agent = AgentId([0x77; 32]);
        let machine = MachineId([0x88; 32]);

        // Newer name arrives before older name.
        cache
            .record_advertised_name(agent, "Newer", machine, 200, 105)
            .await;
        cache
            .record_advertised_name(agent, "Older", machine, 201, 104)
            .await;
        assert_eq!(
            cache.get(&agent).await.unwrap().advertised.unwrap().name,
            "Newer"
        );

        // Older clear cannot erase newer name.
        cache.clear_advertised_name(&agent, 104).await;
        assert_eq!(
            cache.get(&agent).await.unwrap().advertised.unwrap().name,
            "Newer"
        );

        // Newer clear erases name; older name arriving afterwards cannot resurrect it.
        cache.clear_advertised_name(&agent, 106).await;
        assert!(cache.get(&agent).await.is_none());
        cache
            .record_advertised_name(agent, "StaleResurrect", machine, 202, 105)
            .await;
        assert!(cache.get(&agent).await.is_none());

        // Strictly newer name after clear works.
        cache
            .record_advertised_name(agent, "Fresh", machine, 203, 107)
            .await;
        assert_eq!(
            cache.get(&agent).await.unwrap().advertised.unwrap().name,
            "Fresh"
        );
    }

    #[tokio::test]
    async fn binding_and_machine_revocation_purge_matches_machine() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("contact-names.json");
        let cache = ContactNameCache::load_with_throttle(path.clone(), Duration::from_secs(10));
        let agent = AgentId([0x91; 32]);
        let other_agent = AgentId([0x92; 32]);
        let old_machine = MachineId([0xA1; 32]);
        let new_machine = MachineId([0xA2; 32]);

        cache
            .record_advertised_name(agent, "MovedName", new_machine, 100, 100)
            .await;
        cache
            .record_own_machine_hint(agent, new_machine, Some(9999), 100)
            .await;
        cache
            .record_advertised_name(other_agent, "OldBoxPeer", old_machine, 100, 100)
            .await;
        cache.flush().await;

        // Revoking the old binding must NOT wipe agent's name/hint from new_machine.
        cache.remove_binding(&agent, &old_machine).await;
        let entry = cache.get(&agent).await.unwrap();
        assert_eq!(entry.advertised.unwrap().name, "MovedName");
        assert_eq!(entry.own_machine.unwrap().machine_id, new_machine);

        // Revoking old_machine purges other_agent (on old_machine) but keeps agent (on new_machine).
        cache.remove_machine(&old_machine).await;
        assert!(cache.get(&other_agent).await.is_none());
        assert_eq!(
            cache.get(&agent).await.unwrap().advertised.unwrap().name,
            "MovedName"
        );

        // Revoking the matching binding purges agent on disk too.
        cache.remove_binding(&agent, &new_machine).await;
        assert!(ContactNameCache::load(path).get(&agent).await.is_none());
    }

    #[tokio::test]
    async fn clear_watermark_persists_across_restart_and_prunes_on_remove_and_reconcile() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("contact-names.json");
        let agent = AgentId([0x61; 32]);
        let orphan = AgentId([0x62; 32]);
        let machine = MachineId([0x63; 32]);

        let cache = ContactNameCache::load_with_throttle(path.clone(), Duration::from_secs(10));
        cache
            .record_advertised_name(agent, "BeforeClear", machine, 100, 100)
            .await;
        cache.clear_advertised_name(&agent, 106).await;
        cache.clear_advertised_name(&orphan, 120).await;
        cache.flush().await;
        drop(cache);

        // Reload after restart: cleared name is absent and replayed older announcement
        // cannot resurrect it.
        let reloaded = ContactNameCache::load(path.clone());
        assert!(reloaded.get(&agent).await.is_none());
        reloaded
            .record_advertised_name(agent, "Resurrected", machine, 200, 105)
            .await;
        assert!(
            reloaded.get(&agent).await.is_none(),
            "older announcement after restart must not resurrect a cleared name"
        );

        // Reconciling drops orphan clear watermarks on disk while keeping eligible ones.
        let eligible = HashSet::from([agent]);
        let revocations = RwLock::new(RevocationSet::new());
        reloaded.reconcile_contacts(&eligible, &revocations).await;
        drop(reloaded);

        let after_reconcile = ContactNameCache::load(path.clone());
        after_reconcile
            .record_advertised_name(agent, "StillBlocked", machine, 201, 105)
            .await;
        assert!(after_reconcile.get(&agent).await.is_none());
        after_reconcile
            .record_advertised_name(orphan, "OrphanFreshAfterPrune", machine, 201, 105)
            .await;
        assert_eq!(
            after_reconcile
                .get(&orphan)
                .await
                .unwrap()
                .advertised
                .unwrap()
                .name,
            "OrphanFreshAfterPrune"
        );

        // Newer announcement after clear succeeds.
        after_reconcile
            .record_advertised_name(agent, "AfterClearNew", machine, 202, 107)
            .await;
        assert_eq!(
            after_reconcile
                .get(&agent)
                .await
                .unwrap()
                .advertised
                .unwrap()
                .name,
            "AfterClearNew"
        );

        // Clear again, then remove(agent): persisted clear watermark is dropped from disk.
        after_reconcile.clear_advertised_name(&agent, 130).await;
        after_reconcile.flush().await;
        after_reconcile.remove(&agent).await;
        drop(after_reconcile);

        let after_remove = ContactNameCache::load(path);
        after_remove
            .record_advertised_name(agent, "ReaddedFresh", machine, 203, 105)
            .await;
        assert_eq!(
            after_remove
                .get(&agent)
                .await
                .unwrap()
                .advertised
                .unwrap()
                .name,
            "ReaddedFresh"
        );
    }
}
