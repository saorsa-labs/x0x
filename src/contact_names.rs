//! Verified contact name cache, display-name sanitising, and conflict key
//! normalization for automatic contact naming (x0x #2977).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use icu_normalizer::ComposingNormalizer;
use icu_properties::props::GeneralCategory;
use icu_properties::CodePointMapData;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};
use tokio::time::Instant;

use crate::contacts::MAX_CONTACT_LABEL_BYTES;
use crate::identity::{AgentId, MachineId};

const CACHE_VERSION: u32 = 1;
const DEFAULT_SAVE_THROTTLE: Duration = Duration::from_secs(10);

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

fn is_format_char(ch: char) -> bool {
    CodePointMapData::<GeneralCategory>::new().get(ch) == GeneralCategory::Format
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

/// Sanitise a candidate contact display name from any source (including user labels).
///
/// Strips ANSI escape sequences, control characters, bidi controls, and all
/// Unicode General Category `Cf` format characters, collapses whitespace runs,
/// and caps the result at [`MAX_CONTACT_LABEL_BYTES`] bytes on a character
/// boundary. Returns `None` when nothing remains.
#[must_use]
pub fn sanitize_contact_display_name(raw: &str) -> Option<String> {
    let stripped = x0x_api::harness_wakes::strip_control_and_collapse_whitespace(raw);
    let no_format: String = stripped
        .chars()
        .filter(|&ch| !is_format_char(ch) && !ch.is_control())
        .collect();
    let collapsed = collapse_spaces(&no_format);
    let bounded = truncate_utf8_bytes(&collapsed, MAX_CONTACT_LABEL_BYTES);
    (!bounded.is_empty()).then(|| bounded.to_string())
}

/// Normalize a sanitised display name for conflict comparison: NFKC, format
/// characters stripped, case-folded, and whitespace-collapsed.
///
/// Lookalike characters from different scripts (cross-script homoglyphs) are
/// not fully caught by NFKC and case-folding.
#[must_use]
pub fn conflict_comparison_key(name: &str) -> Option<String> {
    let nfkc = ComposingNormalizer::new_nfkc();
    let normalized = nfkc.normalize(name);
    let stripped: String = normalized
        .chars()
        .filter(|&ch| !is_format_char(ch) && !ch.is_control())
        .collect();
    // Lower -> upper -> lower folds full-case pairs such as `ß`/`ẞ` -> `ss`
    // and final sigma `ς` -> `σ` using std Unicode tables.
    let folded = stripped.to_lowercase().to_uppercase().to_lowercase();
    let renorm = nfkc.normalize(&folded);
    let clean: String = renorm
        .chars()
        .filter(|&ch| !is_format_char(ch) && !ch.is_control())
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
}

#[derive(Debug, Default)]
struct CacheInner {
    entries: HashMap<[u8; 32], CachedContactNameEntry>,
    dirty: bool,
    last_save: Option<Instant>,
}

/// Local persisted cache of verified advertised names and own-machine hints,
/// scoped strictly to agents in the contact store.
#[derive(Debug)]
pub struct ContactNameCache {
    path: PathBuf,
    throttle: Duration,
    inner: RwLock<CacheInner>,
    persist_lock: Mutex<()>,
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
        if path.exists() {
            match std::fs::read_to_string(&path) {
                Ok(raw) => match serde_json::from_str::<ContactNamesFile>(&raw) {
                    Ok(file) => {
                        for item in file.entries {
                            let advertised = item.advertised.and_then(|mut adv| {
                                let clean = sanitize_contact_display_name(&adv.name)?;
                                if adv.machine_id.0 == [0u8; 32] {
                                    return None;
                                }
                                adv.name = clean;
                                Some(adv)
                            });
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
        Self {
            path,
            throttle,
            inner: RwLock::new(CacheInner {
                entries,
                dirty: false,
                last_save: None,
            }),
            persist_lock: Mutex::new(()),
        }
    }

    /// Storage path for this cache.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Snapshot the cached entry for one contact.
    pub async fn get(&self, agent_id: &AgentId) -> Option<CachedContactNameEntry> {
        self.inner.read().await.entries.get(&agent_id.0).cloned()
    }

    /// Snapshot cached entries for a slice of contacts.
    pub async fn snapshot_for(
        &self,
        agents: &[AgentId],
    ) -> HashMap<AgentId, CachedContactNameEntry> {
        let inner = self.inner.read().await;
        agents
            .iter()
            .filter_map(|id| inner.entries.get(&id.0).cloned().map(|e| (*id, e)))
            .collect()
    }

    /// Number of contacts currently represented in the cache.
    pub async fn len(&self) -> usize {
        self.inner.read().await.entries.len()
    }

    /// Whether the cache has no entries.
    pub async fn is_empty(&self) -> bool {
        self.inner.read().await.entries.is_empty()
    }

    /// Record a verified advertised name for a contact.
    ///
    /// Sanitises and bounds the name on entry. If nothing remains after
    /// sanitising, clears any cached advertised name for the contact.
    /// Writes to disk only when the name or announcing machine changed,
    /// subject to the save throttle.
    pub async fn record_advertised_name(
        &self,
        agent_id: AgentId,
        raw_name: &str,
        machine_id: MachineId,
        observed_at: u64,
    ) {
        if machine_id.0 == [0u8; 32] {
            return;
        }
        let Some(clean) = sanitize_contact_display_name(raw_name) else {
            self.clear_advertised_name(&agent_id).await;
            return;
        };
        let should_persist = {
            let mut inner = self.inner.write().await;
            let entry = inner.entries.entry(agent_id.0).or_default();
            let changed = match &entry.advertised {
                Some(prev) => prev.name != clean || prev.machine_id != machine_id,
                None => true,
            };
            entry.advertised = Some(CachedAdvertisedName {
                name: clean,
                machine_id,
                observed_at,
            });
            if changed {
                inner.dirty = true;
            }
            changed
        };
        if should_persist {
            self.maybe_persist(false).await;
        }
    }

    /// Clear the cached advertised name for a contact (explicit empty clear).
    pub async fn clear_advertised_name(&self, agent_id: &AgentId) {
        let changed = {
            let mut inner = self.inner.write().await;
            let mut changed = false;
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
        };
        if changed {
            self.maybe_persist(false).await;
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
        if machine_id.0 == [0u8; 32] {
            return;
        }
        let changed = {
            let mut inner = self.inner.write().await;
            let entry = inner.entries.entry(agent_id.0).or_default();
            let changed = match &entry.own_machine {
                Some(prev) => {
                    prev.machine_id != machine_id || prev.cert_not_after != cert_not_after
                }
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
        };
        if changed {
            self.maybe_persist(false).await;
        }
    }

    /// Delete all cached entries for a contact (removal or revocation) and
    /// persist immediately so removed or revoked data does not linger on disk.
    pub async fn remove(&self, agent_id: &AgentId) {
        let removed = {
            let mut inner = self.inner.write().await;
            let removed = inner.entries.remove(&agent_id.0).is_some();
            if removed {
                inner.dirty = true;
            }
            removed
        };
        if removed {
            self.maybe_persist(true).await;
        }
    }

    /// Delete cached entries for multiple contacts and persist immediately if
    /// any were present.
    pub async fn remove_many(&self, agent_ids: &[AgentId]) {
        let removed = {
            let mut inner = self.inner.write().await;
            let mut any = false;
            for id in agent_ids {
                if inner.entries.remove(&id.0).is_some() {
                    any = true;
                }
            }
            if any {
                inner.dirty = true;
            }
            any
        };
        if removed {
            self.maybe_persist(true).await;
        }
    }

    /// Flush any pending dirty changes to disk immediately.
    pub async fn flush(&self) {
        self.maybe_persist(true).await;
    }

    async fn maybe_persist(&self, force: bool) {
        let _guard = self.persist_lock.lock().await;
        let payload = {
            let mut inner = self.inner.write().await;
            if !inner.dirty {
                return;
            }
            if !force
                && inner
                    .last_save
                    .is_some_and(|at| at.elapsed() < self.throttle)
            {
                return;
            }
            let mut entries: Vec<ContactNamesFileEntry> = inner
                .entries
                .iter()
                .filter(|(_, e)| !e.is_empty())
                .map(|(id, e)| ContactNamesFileEntry {
                    agent_id: AgentId(*id),
                    advertised: e.advertised.clone(),
                    own_machine: e.own_machine.clone(),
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

        if let Err(e) = crate::secret_file::write_secret_file(&self.path, &payload).await {
            tracing::warn!(
                path = %self.path.display(),
                error = %e,
                "failed to persist contact-names cache"
            );
            let mut inner = self.inner.write().await;
            inner.dirty = true;
        }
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
            .record_advertised_name(agent, "  Alice\u{200B}  ", machine, 100)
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

        // Second write within throttle stays in memory until flush or throttle elapses.
        cache
            .record_advertised_name(agent, "Alice 2", machine, 101)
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

        // Advance past throttle and record another change -> persists.
        tokio::time::advance(Duration::from_secs(11)).await;
        cache
            .record_advertised_name(agent, "Alice 3", machine, 102)
            .await;
        let updated = ContactNameCache::load(path.clone());
        assert_eq!(
            updated.get(&agent).await.unwrap().advertised.unwrap().name,
            "Alice 3"
        );

        // Explicit clear removes advertised name on flush.
        cache.clear_advertised_name(&agent).await;
        cache.flush().await;
        let cleared = ContactNameCache::load(path.clone());
        assert!(cleared.get(&agent).await.is_none());

        // Hint + remove persists immediately on remove.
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
        cache.remove(&agent).await;
        assert!(ContactNameCache::load(path).get(&agent).await.is_none());
    }
}
