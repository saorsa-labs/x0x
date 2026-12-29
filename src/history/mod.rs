//! Durable local history (ADR-0023).
//!
//! Default-on in `x0xd`, opt-in for library embedders
//! (`AgentBuilder::with_history`). The store is SQLite (bundled rusqlite)
//! in the instance data directory; writes go through a bounded,
//! shed-on-full writer thread so hot paths never block on disk; a periodic
//! reaper enforces retention. History is **local-only** — it is never
//! served to the network (ADR-0023 non-goal).
//!
//! `history.db` must live on local disk: WAL requires working file locks
//! (no NFS/SMB). The store holds SQLite's `EXCLUSIVE` locking mode so a
//! second process opening the same database fails loud at open.

pub mod classify;
pub mod policy;
pub mod record;
pub mod store;
pub mod trim;
pub mod writer;

mod reaper;

use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::error::{HistoryError, HistoryResult};

pub use policy::{
    ClassLimit, CompiledBounds, CompiledTopicRule, DmRecording, HistoryPolicy, RetainedClass,
    TopicRecording, TopicRule, MAX_POLICY_RULES, MAX_TOPIC_PREFIX_BYTES,
};
pub use record::{Direction, HistoryRecord, MessageClass, Provenance, Scope};
pub(crate) use record::{DmDeliveryState, OutboundDmInsert, OutboundDmWrite};
pub use store::{
    HistoryQuery, HistoryStats, InsertOutcome, PinnedScopes, RetainOutcome, RetentionPolicy,
    ScopeLimit, ScopeSummary, Store, StoredRecord, HISTORY_QUARANTINE_PIN_ABSOLUTE_DIVISOR,
    HISTORY_QUARANTINE_PIN_BASE_DIVISOR, HISTORY_QUARANTINE_PIN_MULTIPLIER, MAX_QUERY_LIMIT,
};
pub use trim::{
    RetainDeleted, RetainError, RetainOptions, RetainReport, RetainState, RetainStop,
    RETAIN_DEFAULT_BUDGET_MS, RETAIN_DEFAULT_MAX_ROWS, RETAIN_MAX_BUDGET_MS, RETAIN_MAX_ROWS,
};
pub use writer::{HistoryCounters, WriterHandle, WRITER_QUEUE_CAPACITY};

pub use reaper::HISTORY_REAPER_INTERVAL_SECS;

/// Run `f` on tokio's blocking pool, or inline on the current-thread
/// runtime when the W3-H shim is active (#1245). Inline execution stops
/// blocking-pool wakeups from reordering same-instant ready tasks.
pub(crate) async fn run_blocking<F, R>(f: F) -> Result<R, tokio::task::JoinError>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    #[cfg(test)]
    {
        if std::env::var_os("W3H_SHIM_ACTIVE").as_deref() == Some(std::ffi::OsStr::new("1")) {
            return Ok(f());
        }
    }
    // Same set as the harness wrappers: this spawn is admitted and its
    // finish is counted. A build without `tokio_unstable` has no counters.
    #[cfg(all(test, tokio_unstable))]
    let join = crate::server::counted_spawn_blocking(f);
    #[cfg(not(all(test, tokio_unstable)))]
    let join = tokio::task::spawn_blocking(f);
    join.await
}

/// Default whole-database byte budget: 1 GiB (ADR-0023 §6).
pub const DEFAULT_MAX_BYTES: u64 = 1_073_741_824;
/// Default daemon age limit in days while at least one reader is registered.
pub const DEFAULT_READER_MAX_AGE_DAYS: u64 = 90;
/// Default daemon age limit in days while no reader is registered.
pub const DEFAULT_NO_READER_MAX_AGE_DAYS: u64 = 7;

const MS_PER_DAY: i64 = 86_400_000;

/// History configuration (TOML `[history]` in the daemon; builder option in
/// the library).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryConfig {
    /// Master switch. Library default **off**; the daemon defaults this to
    /// **on** (ADR-0023: core capability, `enabled = false` is the escape
    /// hatch).
    #[serde(default)]
    pub enabled: bool,
    /// Whole-database byte budget (default 1 GiB).
    #[serde(default = "default_max_bytes")]
    pub max_bytes: u64,
    /// Explicit age override in days; 0 (default) defers to
    /// `reader_max_age_days` / `no_reader_max_age_days`, while a positive value
    /// overrides both states.
    #[serde(default)]
    pub max_age_days: u64,
    /// Age bound in days while at least one reader is registered; 0 disables
    /// age eviction in this state. Library default 0; daemon default 90.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub reader_max_age_days: u64,
    /// Age bound in days while no reader is registered; 0 disables age
    /// eviction in this state. Library default 0; daemon default 7.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub no_reader_max_age_days: u64,
    /// Per-scope byte overrides.
    #[serde(default)]
    pub scope_limits: Vec<ScopeLimit>,
    /// Explicit database path. `None` ⇒ `<data_dir>/history.db`.
    #[serde(default)]
    pub db_path: Option<PathBuf>,
    /// Pub/sub topics this daemon records (ADR-0023 §4 "Durable opt-in").
    /// A **local ingest option**: it never obliges any other daemon, and a
    /// publisher cannot force recording on a receiver.
    #[serde(default)]
    pub record_topics: Vec<String>,
    /// ADR 0116 §1: how this node records ordinary inbound and outbound
    /// DMs. Default `inherit` (record as ADR 0023 classifies them).
    /// Omitted from serialized output while it is the default.
    #[serde(default, skip_serializing_if = "DmRecording::is_inherit")]
    pub dm_recording: DmRecording,
    /// ADR 0116 §1: per-class retention bounds (`[[history.class_limits]]`).
    /// Default empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub class_limits: Vec<ClassLimit>,
    /// ADR 0116 §1: topic-prefix recording and retention rules
    /// (`[[history.topic_rules]]`). They only filter topics that
    /// `record_topics` already selects. Default empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topic_rules: Vec<TopicRule>,
}

fn default_max_bytes() -> u64 {
    DEFAULT_MAX_BYTES
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn default_daemon_enabled() -> bool {
    true
}

fn default_daemon_reader_max_age_days() -> u64 {
    DEFAULT_READER_MAX_AGE_DAYS
}

fn default_daemon_no_reader_max_age_days() -> u64 {
    DEFAULT_NO_READER_MAX_AGE_DAYS
}

#[derive(Deserialize)]
struct DaemonHistoryConfigDe {
    #[serde(default = "default_daemon_enabled")]
    enabled: bool,
    #[serde(default = "default_max_bytes")]
    max_bytes: u64,
    #[serde(default)]
    max_age_days: u64,
    #[serde(default = "default_daemon_reader_max_age_days")]
    reader_max_age_days: u64,
    #[serde(default = "default_daemon_no_reader_max_age_days")]
    no_reader_max_age_days: u64,
    #[serde(default)]
    scope_limits: Vec<ScopeLimit>,
    #[serde(default)]
    db_path: Option<PathBuf>,
    #[serde(default)]
    record_topics: Vec<String>,
    #[serde(default)]
    dm_recording: DmRecording,
    #[serde(default)]
    class_limits: Vec<ClassLimit>,
    #[serde(default)]
    topic_rules: Vec<TopicRule>,
}

/// Deserialize a `[history]` table with daemon defaults (`enabled = true`,
/// `reader_max_age_days = 90`, `no_reader_max_age_days = 7`) for missing keys.
pub(crate) fn deserialize_daemon_config<'de, D>(deserializer: D) -> Result<HistoryConfig, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = DaemonHistoryConfigDe::deserialize(deserializer)?;
    Ok(HistoryConfig {
        enabled: raw.enabled,
        max_bytes: raw.max_bytes,
        max_age_days: raw.max_age_days,
        reader_max_age_days: raw.reader_max_age_days,
        no_reader_max_age_days: raw.no_reader_max_age_days,
        scope_limits: raw.scope_limits,
        db_path: raw.db_path,
        record_topics: raw.record_topics,
        dm_recording: raw.dm_recording,
        class_limits: raw.class_limits,
        topic_rules: raw.topic_rules,
    })
}

fn validate_age_days(field: &str, days: u64) -> HistoryResult<()> {
    if days == 0 {
        return Ok(());
    }
    let valid = i64::try_from(days)
        .ok()
        .and_then(|d| d.checked_mul(MS_PER_DAY))
        .is_some();
    if !valid {
        return Err(HistoryError::InvalidConfig(format!(
            "[history] {field} {days} overflows a millisecond age"
        )));
    }
    Ok(())
}

impl Default for HistoryConfig {
    /// Library default: disabled (zero-footprint embedding).
    fn default() -> Self {
        Self {
            enabled: false,
            max_bytes: DEFAULT_MAX_BYTES,
            max_age_days: 0,
            reader_max_age_days: 0,
            no_reader_max_age_days: 0,
            scope_limits: Vec::new(),
            db_path: None,
            record_topics: Vec::new(),
            dm_recording: DmRecording::Inherit,
            class_limits: Vec::new(),
            topic_rules: Vec::new(),
        }
    }
}

impl HistoryConfig {
    /// The daemon default: enabled, 1 GiB budget (ADR-0023 default-on),
    /// 90-day age limit with readers and 7-day age limit without readers.
    #[must_use]
    pub fn daemon_default() -> Self {
        Self {
            enabled: true,
            reader_max_age_days: DEFAULT_READER_MAX_AGE_DAYS,
            no_reader_max_age_days: DEFAULT_NO_READER_MAX_AGE_DAYS,
            ..Self::default()
        }
    }

    /// Resolve the effective age bound in days for the given reader state:
    /// `max_age_days` when `> 0` (explicit override), else
    /// `reader_max_age_days` when `readers_present` is `true`, else
    /// `no_reader_max_age_days`. `0` disables age eviction.
    #[must_use]
    pub fn effective_max_age_days(&self, readers_present: bool) -> u64 {
        self.age_limits().effective(readers_present)
    }

    pub(crate) fn age_limits(&self) -> AgeLimits {
        AgeLimits {
            max_age_days: self.max_age_days,
            reader_max_age_days: self.reader_max_age_days,
            no_reader_max_age_days: self.no_reader_max_age_days,
        }
    }

    fn retention_policy(&self) -> RetentionPolicy {
        RetentionPolicy {
            max_bytes: self.max_bytes,
            max_age_days: self.max_age_days,
            scope_limits: self.scope_limits.clone(),
        }
    }

    /// Validate and compile the ADR 0116 rules (`dm_recording`,
    /// `class_limits`, `topic_rules`). This is the ADR 0116 §1 check only;
    /// [`Self::validate`] also refuses rules this build cannot enforce.
    ///
    /// # Errors
    /// [`crate::error::HistoryError::InvalidConfig`] names the rule that
    /// fails validation.
    pub fn compile_policy(&self) -> HistoryResult<HistoryPolicy> {
        HistoryPolicy::compile(self.dm_recording, &self.class_limits, &self.topic_rules)
    }

    /// The check history runs before it opens, and the daemon runs at
    /// config load whatever `enabled` says (ADR 0116 §1).
    ///
    /// # Errors
    /// [`crate::error::HistoryError::InvalidConfig`] names the first rule
    /// refused.
    pub fn validate(&self) -> HistoryResult<HistoryPolicy> {
        validate_age_days("max_age_days", self.max_age_days)?;
        validate_age_days("reader_max_age_days", self.reader_max_age_days)?;
        validate_age_days("no_reader_max_age_days", self.no_reader_max_age_days)?;
        self.compile_policy()
    }
}

/// ADR-0068 D1: where the retention reaper learns which scopes are
/// fork-quarantined.
///
/// The history module deliberately knows nothing about named groups, so the
/// marker lookup stays in the daemon (one resolver, both spellings) and is
/// injected through [`QuarantinePinSlot`]. Called once per retention pass,
/// BEFORE the blocking `retain`, so an implementation may take async locks —
/// but it must not hold one across the return.
pub trait QuarantinePins: Send + Sync + 'static {
    /// Canonical scope strings (`group:<id>`) that currently hold a live
    /// fork-quarantine marker, in both spellings where a group's map key
    /// differs from its stable id. An empty vector pins nothing.
    fn pinned_scopes(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<String>> + Send + '_>>;
}

/// Set-once slot holding the [`QuarantinePins`] source for this store's
/// reaper.
///
/// Set-once because the daemon installs exactly one source, after `AppState`
/// exists (the store is created by the `Agent`, which `AppState` owns). Never
/// set ⇒ nothing is pinned and retention behaves exactly as it did before
/// ADR-0068, which is the library-embedding contract: an embedder has no
/// marker to honour.
#[derive(Default)]
pub struct QuarantinePinSlot(std::sync::OnceLock<Arc<dyn QuarantinePins>>);

impl std::fmt::Debug for QuarantinePinSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantinePinSlot")
            .field("installed", &self.0.get().is_some())
            .finish()
    }
}

impl QuarantinePinSlot {
    /// Install the pin source. Returns `false` if one was already installed
    /// (the existing source is kept).
    pub fn install(&self, pins: Arc<dyn QuarantinePins>) -> bool {
        self.0.set(pins).is_ok()
    }

    /// The pinned scopes for the pass about to run, or none when no source is
    /// installed.
    pub async fn pinned(&self) -> store::PinnedScopes {
        match self.0.get() {
            Some(pins) => store::PinnedScopes::from_canonical(pins.pinned_scopes().await),
            None => store::PinnedScopes::none(),
        }
    }
}

/// Age-limit inputs fixed at store open.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AgeLimits {
    pub max_age_days: u64,
    pub reader_max_age_days: u64,
    pub no_reader_max_age_days: u64,
}

impl AgeLimits {
    #[must_use]
    pub(crate) fn effective(self, readers_present: bool) -> u64 {
        if self.max_age_days > 0 {
            self.max_age_days
        } else if readers_present {
            self.reader_max_age_days
        } else {
            self.no_reader_max_age_days
        }
    }
}

/// Cheap, non-blocking check of whether at least one history reader is
/// currently registered.
pub(crate) trait ReaderPresence: Send + Sync + 'static {
    fn readers_present(&self) -> bool;
}

/// Set-once slot holding the daemon's `ReaderPresence` source.
/// Unset => `true` (conservative: keep the longer reader window).
#[derive(Default)]
pub(crate) struct ReaderPresenceSlot(std::sync::OnceLock<Arc<dyn ReaderPresence>>);

impl std::fmt::Debug for ReaderPresenceSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReaderPresenceSlot")
            .field("installed", &self.0.get().is_some())
            .finish()
    }
}

impl ReaderPresenceSlot {
    pub(crate) fn install(&self, presence: Arc<dyn ReaderPresence>) -> bool {
        self.0.set(presence).is_ok()
    }

    #[must_use]
    pub(crate) fn readers_present(&self) -> bool {
        match self.0.get() {
            Some(presence) => presence.readers_present(),
            None => true,
        }
    }
}

/// Cheap-to-clone handle producers and readers hold.
///
/// Every public path through the handle obeys the ADR 0116 local policy:
/// writes go through [`Self::record`] / [`Self::record_committed`] (the
/// recording gate), and deletes through [`Self::retain`] and [`Self::purge`]
/// (the retention admission). Reads are the synchronous methods
/// ([`Self::query`], [`Self::search`], …). The raw store is not public
/// (issue #1317), so code outside the crate cannot write or delete around
/// the policy:
///
/// ```compile_fail
/// fn bypass(handle: &x0x::history::HistoryHandle) {
///     let _store = handle.store();
/// }
/// ```
#[derive(Clone, Debug)]
pub struct HistoryHandle {
    writer: WriterHandle,
    store: Arc<Store>,
    /// ADR-0068 D1: shared with the reaper, so the daemon can install the
    /// pin source through any handle after `AppState` is built.
    quarantine_pins: Arc<QuarantinePinSlot>,
    /// Shared with the reaper, so the daemon can install the reader-presence
    /// source after `AppState` is built.
    reader_presence: Arc<ReaderPresenceSlot>,
    /// Age limits fixed at open for reader-aware effective age resolution.
    age_limits: AgeLimits,
    /// ADR 0116 §1: the compiled local recording and retention policy,
    /// fixed at open. A policy change needs a restart (ADR 0116 §4).
    policy: Arc<HistoryPolicy>,
    /// The global and exact-scope retention bounds the reaper enforces,
    /// fixed at open (reported by `GET /history/policy`).
    retention: Arc<RetentionPolicy>,
}

impl HistoryHandle {
    /// ADR 0116 §3: the typed local history policy this store was opened
    /// with. [`HistoryPolicy::is_unset`] when no ADR 0116 key is set.
    #[must_use]
    pub fn policy(&self) -> &HistoryPolicy {
        &self.policy
    }

    /// The global and exact-scope retention bounds this store's reaper
    /// enforces, as fixed at open.
    #[must_use]
    pub fn retention_policy(&self) -> &RetentionPolicy {
        &self.retention
    }

    /// Enqueue a record (never blocks; sheds on full — ADR-0023 §5).
    ///
    /// ADR 0116 §3: a record the local policy suppresses is dropped here,
    /// before it is enqueued, and counted. That is an ordinary DM under
    /// `dm_recording = "ephemeral"`, or a message on a topic whose winning
    /// rule is `ephemeral`. It writes no row, payload, artifact, FTS entry,
    /// canonical projection or replay source.
    pub fn record(&self, record: HistoryRecord) {
        if self.suppressed_by_policy(&record) {
            return;
        }
        self.writer.record(record);
    }

    /// Enqueue a record and wait for its SQLite transaction to commit.
    ///
    /// This is reserved for protocol surfaces whose success receipt promises
    /// durable local history. Hot paths should continue using [`Self::record`].
    ///
    /// ADR 0116 §3: a record the local policy suppresses is not written,
    /// and the call returns [`HistoryError::PolicySuppressed`], never a
    /// success, so a durable receipt can never be built on it.
    pub async fn record_committed(&self, record: HistoryRecord) -> HistoryResult<InsertOutcome> {
        if self.suppressed_by_policy(&record) {
            return Err(HistoryError::PolicySuppressed);
        }
        self.writer.record_committed(record).await
    }

    /// Wait until every row queued before this call is readable or was lost.
    pub(crate) async fn settle(&self) {
        self.writer.settle().await;
    }

    /// Enqueue a locally-sent DM row at send time under the wire
    /// `request_id` (#2454); `write` decides its state. The policy check of
    /// [`Self::record`] applies: a suppressed DM writes no row and so never
    /// carries a state.
    pub(crate) fn record_outbound_dm(
        &self,
        record: HistoryRecord,
        request_id: [u8; 16],
        write: OutboundDmWrite,
    ) {
        if self.suppressed_by_policy(&record) {
            return;
        }
        self.writer.record_outbound_dm(record, request_id, write);
    }

    pub(crate) async fn record_outbound_dm_committed(
        &self,
        record: HistoryRecord,
        request_id: [u8; 16],
        write: OutboundDmWrite,
    ) -> HistoryResult<Option<OutboundDmInsert>> {
        if self.suppressed_by_policy(&record) {
            return Ok(None);
        }
        self.writer
            .record_outbound_dm_committed(record, request_id, write)
            .await
            .map(Some)
    }

    /// Write the row of a queued send and wait for the commit (#2454). A new
    /// row is `pending`; an existing row keeps its state. `None` when the
    /// policy suppresses the row.
    ///
    /// # Errors
    /// The writer's error when the row could not be committed.
    pub(crate) async fn record_queued_dm(
        &self,
        record: HistoryRecord,
        request_id: [u8; 16],
    ) -> HistoryResult<Option<OutboundDmInsert>> {
        if self.suppressed_by_policy(&record) {
            return Ok(None);
        }
        self.writer
            .record_outbound_dm_committed(record, request_id, OutboundDmWrite::Queue)
            .await
            .map(Some)
    }

    /// Remove a locally-sent DM row whose send the queue refused (#2454).
    pub(crate) fn remove_outbound_dm(&self, msg_id: [u8; 32]) {
        self.writer.remove_outbound_dm(msg_id);
    }

    pub(crate) async fn lookup_outbound_dm_payload(
        &self,
        request_id: [u8; 16],
        recipient_hex: &str,
    ) -> Option<Vec<u8>> {
        let store = Arc::clone(&self.store);
        let scope = Scope::Dm(recipient_hex.to_string());
        let looked_up =
            run_blocking(move || store.lookup_outbound_dm_payload(request_id, &scope)).await;
        match looked_up {
            Ok(Ok(payload)) => payload,
            Ok(Err(e)) => {
                tracing::warn!("outbound DM payload lookup failed: {e}");
                None
            }
            Err(e) => {
                tracing::warn!("outbound DM payload lookup task failed: {e}");
                None
            }
        }
    }

    /// The one place a delivery outcome reaches history (#2454): the send
    /// funnel, the DM receipt ledger and the queued-send outbox all report
    /// here, and the rows sent under `request_id` (or only row `only`) move
    /// as [`DmDeliveryState::advance`] allows.
    pub(crate) fn mirror_dm_delivery(
        &self,
        request_id: [u8; 16],
        only: Option<[u8; 32]>,
        state: DmDeliveryState,
    ) {
        self.writer.mirror_dm_delivery(request_id, only, state);
    }

    /// ADR 0116 §3, the shared write boundary: does the local policy keep
    /// `record` out of history? Counts it when it does.
    ///
    /// - Ordinary DM: `Scope::Dm` with no `replace_key` (ruling Q5). That
    ///   covers every DM producer: the gossip inbox, the raw-QUIC path and
    ///   the outbound DM record. A Replaceable row in DM scope, such as an
    ///   imported agent card, is not a DM and is kept.
    /// - Topic message: `Scope::Topic` whose winning rule is `ephemeral`.
    /// - Group rows are never suppressed (quarantine ingest stays
    ///   tag-and-retain).
    ///
    /// The counters carry no topic or payload.
    fn suppressed_by_policy(&self, record: &HistoryRecord) -> bool {
        let dm = matches!(record.scope, Scope::Dm(_))
            && record.replace_key.is_none()
            && self.policy.suppresses_ordinary_dms();
        let topic = !dm
            && matches!(&record.scope, Scope::Topic(name) if self.policy.suppresses_topic(name));
        if !(dm || topic) {
            return false;
        }
        let counters = self.writer.counters();
        let counter = if dm {
            &counters.policy_suppressed_dm_total
        } else {
            &counters.policy_suppressed_topic_total
        };
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        true
    }

    /// The raw store, for this crate only (issue #1317). It bypasses the
    /// recording policy (ADR 0116 §2) and the retention admission, so it
    /// is not public: embedders read through [`Self::query`] and the other
    /// read methods, and delete through [`Self::purge`] and
    /// [`Self::retain`]. Synchronous — call from `spawn_blocking` on async
    /// paths.
    #[must_use]
    pub(crate) fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Rows of one scope (or across scopes), newest first: [`Store::query`].
    /// Blocking: call it from `spawn_blocking` on async paths.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn query(&self, q: &HistoryQuery) -> HistoryResult<Vec<StoredRecord>> {
        self.store.query(q)
    }

    /// Full-text search: [`Store::search`]. Blocking.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn search(&self, needle: &str, q: &HistoryQuery) -> HistoryResult<Vec<StoredRecord>> {
        self.store.search(needle, q)
    }

    /// The scopes that hold rows, keyset-paginated: [`Store::scopes`].
    /// Blocking.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn scopes(&self, after: Option<&Scope>, limit: usize) -> HistoryResult<Vec<ScopeSummary>> {
        self.store.scopes(after, limit)
    }

    /// Row counts and database size: [`Store::stats`]. Blocking.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn stats(&self) -> HistoryResult<HistoryStats> {
        self.store.stats()
    }

    /// One row by its stored `msg_id`: [`Store::get_by_msg_id`]. Blocking.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn get_by_msg_id(&self, msg_id: [u8; 32]) -> HistoryResult<Option<StoredRecord>> {
        self.store.get_by_msg_id(msg_id)
    }

    /// One group row by its canonical (ADR-0029) message id:
    /// [`Store::get_by_canonical_group_msg_id`]. Blocking.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn get_by_canonical_group_msg_id(
        &self,
        canonical_msg_id: [u8; 32],
        group_id: &str,
    ) -> HistoryResult<Option<StoredRecord>> {
        self.store
            .get_by_canonical_group_msg_id(canonical_msg_id, group_id)
    }

    /// The rows of one logical request: [`Store::find_by_logical_request`].
    /// Blocking.
    ///
    /// # Errors
    /// SQLite failure.
    pub fn find_by_logical_request(
        &self,
        ingress_sender_agent: &str,
        logical_request_id: [u8; 16],
    ) -> HistoryResult<Vec<StoredRecord>> {
        self.store
            .find_by_logical_request(ingress_sender_agent, logical_request_id)
    }

    /// `scope_limits` entries the latest retention pass skipped (#1286).
    #[must_use]
    pub fn skipped_scope_limits(&self) -> u64 {
        self.store.skipped_scope_limits()
    }

    /// Bounded topic rules the latest pass skipped on a non-UTF-8 database.
    #[must_use]
    pub fn skipped_topic_rules(&self) -> u64 {
        self.store.skipped_topic_rules()
    }

    /// The database's text encoding (`PRAGMA encoding`).
    #[must_use]
    pub fn text_encoding(&self) -> &str {
        self.store.text_encoding()
    }

    /// Delete every row of one scope from the local store. Local-only: it
    /// is never propagated (ADR-0023 non-goal). It is not policy-gated: an
    /// explicit purge applies to any scope; callers that must refuse a
    /// fork-quarantined group (ADR 0066 row 14, the REST route) check that
    /// first.
    ///
    /// Issue #1317: it shares the retention admission with the reaper and
    /// [`Self::retain`]. While a reaper pass or a trim holds the store it
    /// returns [`RetainError::Busy`] at once, rather than deleting under
    /// a trim. The SQLite work runs on the blocking pool.
    ///
    /// A purge is not atomic. Its row delete commits first; then the
    /// canonical-id cleanup and an incremental vacuum run. If a later step
    /// fails, the rows stay deleted.
    ///
    /// # Errors
    /// [`RetainError::Busy`], or [`RetainError::Failed`] on an SQLite
    /// failure. `committed.deleted` counts the rows that the committed
    /// delete removed: 0 when the delete itself failed, else every row of
    /// the scope, also when a later step failed. If the blocking task does
    /// not finish (it panicked), the count is not known; the error says so.
    pub async fn purge(&self, scope: &Scope) -> Result<u64, RetainError> {
        let started = std::time::Instant::now();
        let store = Arc::clone(&self.store);
        let scope = scope.clone();
        match run_blocking(move || store.purge_admitted(&scope)).await {
            Ok(outcome) => outcome,
            Err(join) => Err(RetainError::Failed {
                error: HistoryError::Database(format!(
                    "history purge task did not finish: {join}; rows it deleted, if any, \
                     are not counted"
                )),
                committed: RetainReport::purged(0, started.elapsed()),
            }),
        }
    }

    /// Writer/reaper counters for `/diagnostics/history`.
    #[must_use]
    pub fn counters(&self) -> Arc<HistoryCounters> {
        self.writer.counters()
    }

    /// Whether the writer was still in SQLite when its shutdown grace ended.
    ///
    /// The thread stays in custody and the store stays open. Shutdown must
    /// not report success while this is `true`.
    #[must_use]
    pub fn writer_shutdown_incomplete(&self) -> bool {
        self.writer.shutdown_incomplete()
    }

    pub(super) fn mark_writer_shutdown_incomplete(&self) {
        self.writer.mark_shutdown_incomplete();
    }

    /// ADR-0068 D1: install the fork-quarantine pin source the reaper
    /// consults. Returns `false` if one is already installed.
    pub fn install_quarantine_pins(&self, pins: Arc<dyn QuarantinePins>) -> bool {
        self.quarantine_pins.install(pins)
    }

    /// Install the reader-presence source the reaper and stats consult.
    /// Returns `false` if one is already installed.
    pub(crate) fn install_reader_presence(&self, presence: Arc<dyn ReaderPresence>) -> bool {
        self.reader_presence.install(presence)
    }

    /// Age limits fixed at open.
    #[must_use]
    pub(crate) fn age_limits(&self) -> AgeLimits {
        self.age_limits
    }

    /// Current `(readers_present, effective_max_age_days)` snapshot.
    #[must_use]
    pub(crate) fn effective_age_state(&self) -> (bool, u64) {
        let present = self.reader_presence.readers_present();
        (present, self.age_limits.effective(present))
    }

    /// ADR 0116 §4: one bounded runtime trim of this store under its own
    /// startup policy, the same service `POST /history/retain` and
    /// `x0x history retain` use.
    ///
    /// - It refreshes the fork-quarantine pins from the installed pin source
    ///   for this call. A library with no pin source pins nothing (ADR
    ///   0068's no-pin contract).
    /// - It shares admission with the reaper: while a reaper pass or another
    ///   trim holds the store it returns [`RetainError::Busy`] at once,
    ///   rather than queueing.
    /// - The SQLite work runs on the blocking pool. Dropping the returned
    ///   future cancels the trim at its next committed boundary.
    /// - Use it before `serve()` to trim without opening SQLite yourself.
    ///
    /// # Errors
    /// [`RetainError::InvalidOptions`] for an out-of-range budget,
    /// [`RetainError::Busy`], or [`RetainError::Failed`] with the counts of
    /// the batches committed before an SQLite failure.
    pub async fn retain(&self, options: RetainOptions) -> Result<RetainReport, RetainError> {
        options.validate()?;
        let started = std::time::Instant::now();
        let deadline = started + std::time::Duration::from_millis(u64::from(options.budget_ms));
        let pinned = self.quarantine_pins.pinned().await;
        let (_, effective_age_days) = self.effective_age_state();
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let _cancel_on_drop = trim::CancelOnDrop(Arc::clone(&cancel));
        let store = Arc::clone(&self.store);
        let mut retention = (*self.retention).clone();
        retention.max_age_days = effective_age_days;
        let rules = Arc::clone(&self.policy);
        let counters = self.writer.counters();
        let max_rows = u64::from(options.max_rows);
        let joined = run_blocking(move || {
            let result = store.trim(
                &retention,
                &rules,
                &pinned,
                &trim::TrimBudget {
                    max_rows,
                    started,
                    deadline,
                    cancel: &cancel,
                },
            );
            // Published here, on the blocking task, not after the caller's
            // await: a caller that leaves must not lose ADR 0068's count of
            // rows already committed (Codex D r1 P2-3).
            publish_pinned_evictions(&counters, &result);
            result
        })
        .await;
        match joined {
            Ok(result) => result,
            Err(join) => Err(RetainError::Failed {
                error: HistoryError::Database(format!("history trim task did not finish: {join}")),
                committed: RetainReport::new(
                    RetainState::MoreWork,
                    RetainDeleted::default(),
                    started.elapsed(),
                    None,
                ),
            }),
        }
    }
}

/// ADR 0068's counter keeps counting every row a pinned scope sheds at its
/// own ceiling, whether the reaper or a trim deleted it. Called with the
/// trim's result on the blocking task, after the store's locks are released.
fn publish_pinned_evictions(
    counters: &HistoryCounters,
    result: &Result<RetainReport, RetainError>,
) {
    let pinned_evicted = match result {
        Ok(report) => report.pin_ceiling_deleted,
        Err(RetainError::Failed { committed, .. }) => committed.pin_ceiling_deleted,
        Err(_) => 0,
    };
    if pinned_evicted > 0 {
        counters
            .quarantine_pinned_evictions
            .fetch_add(pinned_evicted, std::sync::atomic::Ordering::Relaxed);
        tracing::warn!(
            pinned_evicted,
            "[history] a trim cut a fork-quarantined scope back to its pinned \
             ceiling; it shed its OWN oldest rows (ADR-0068 D1)"
        );
    }
}

/// Owns the store, the writer thread, and the reaper task.
#[derive(Debug)]
pub struct HistoryService {
    handle: HistoryHandle,
    writer: Option<writer::Writer>,
    reaper: tokio::task::JoinHandle<()>,
}

/// What [`HistoryService::open`] produced: the opened store plus everything
/// the service's tasks need, with **no tasks spawned yet**. Dropping it
/// closes the store and releases the exclusive database lock. This is the
/// cancellation-safe unit the blocking-pool boot path moves across the
/// `await` (review round 2, R2-E): if the builder future is dropped while
/// the blocking `Store::open` is still running, the runtime drops this value
/// when the task completes — instead of leaking an unowned writer thread and
/// reaper that hold the database forever.
pub(crate) struct OpenedHistory {
    store: Arc<Store>,
    policy: RetentionPolicy,
    age_limits: AgeLimits,
    quarantine_pins: Arc<QuarantinePinSlot>,
    reader_presence: Arc<ReaderPresenceSlot>,
    /// ADR 0116 §1: validated before the store opened.
    rules: Arc<HistoryPolicy>,
}

impl HistoryService {
    /// Open the store at `config.db_path` (or `<data_dir>/history.db`) and
    /// start the writer thread + retention reaper.
    ///
    /// The constructor itself is SYNCHRONOUS and blocking — migrations plus
    /// the canonical-id backfill can take minutes on a large history — and
    /// must be called from within a tokio runtime (the reaper is a tokio
    /// task). An async caller runs it on the blocking pool:
    /// `tokio::task::spawn_blocking(move || HistoryService::start(&cfg, &dir))`
    /// with owned config/path values. `AgentBuilder::build` does exactly
    /// that, through the cancellation-safe open/start-tasks split this
    /// method is a shorthand for.
    pub fn start(config: &HistoryConfig, data_dir: &std::path::Path) -> HistoryResult<Self> {
        Ok(Self::start_tasks(Self::open(config, data_dir)?))
    }

    /// Open (migrate + canonical backfill) WITHOUT spawning any tasks.
    ///
    /// Blocking; run inside `spawn_blocking` on async paths. The builder
    /// calls this in the blocking closure and defers [`Self::start_tasks`]
    /// to after the `await`: a cancelled build future can therefore never
    /// leave an unowned writer/reaper running — the runtime drops the
    /// returned value, closing the store.
    pub(crate) fn open(
        config: &HistoryConfig,
        data_dir: &std::path::Path,
    ) -> HistoryResult<OpenedHistory> {
        Self::open_inner(config, data_dir, true)?
            .ok_or_else(|| HistoryError::Database("history migration deferred".into()))
    }

    /// As [`Self::open`], but inside an uncommitted ADR 0094 upgrade trial
    /// (`journal::host_commit_gate_open` closed for `data_dir`) a database
    /// that needs a schema migration is not opened: `Ok(None)`, every file
    /// unchanged (#1377). The daemon then runs without history until a
    /// start after host commit migrates it.
    pub(crate) fn open_unless_trial_needs_migration(
        config: &HistoryConfig,
        data_dir: &std::path::Path,
    ) -> HistoryResult<Option<OpenedHistory>> {
        let migrate_allowed = crate::upgrade::journal::host_commit_gate_open(data_dir);
        Self::open_inner(config, data_dir, migrate_allowed)
    }

    fn open_inner(
        config: &HistoryConfig,
        data_dir: &std::path::Path,
        migrate_allowed: bool,
    ) -> HistoryResult<Option<OpenedHistory>> {
        // ADR 0116 §1: refuse a bad rule before history opens: no database
        // file is created or migrated for a config that will not run.
        let rules = Arc::new(config.validate()?);
        let db_path = config
            .db_path
            .clone()
            .unwrap_or_else(|| data_dir.join("history.db"));
        let store = if migrate_allowed {
            Store::open(&db_path)?
        } else {
            match Store::open_unless_migration_needed(&db_path)? {
                Some(store) => store,
                None => return Ok(None),
            }
        };
        // Codex review of slice B, round 2 (controller decision): topic-rule
        // limits match topic names in SQL as UTF-8 bytes, so they need a
        // UTF-8 database. On a database created with another text encoding
        // they are refused here, after `Store::open` and with no other file
        // change. Everything else still opens there, as before.
        if rules.bounded_topic_rule_count() > 0 && !store.text_encoding_is_utf8() {
            return Err(HistoryError::InvalidConfig(format!(
                "[[history.topic_rules]] max_bytes / max_age_days need a UTF-8 history \
                 database, but {} uses {}. Remove the topic limits, or use a UTF-8 history \
                 database",
                db_path.display(),
                store.text_encoding()
            )));
        }
        Ok(Some(OpenedHistory {
            store: Arc::new(store),
            policy: config.retention_policy(),
            age_limits: config.age_limits(),
            quarantine_pins: Arc::new(QuarantinePinSlot::default()),
            reader_presence: Arc::new(ReaderPresenceSlot::default()),
            rules,
        }))
    }

    /// Spawn the writer thread + retention reaper over an [`Self::open`]ed
    /// store. Only ever called by an owner that survived the open — the
    /// public [`Self::start`], or the builder after its `await` resolved.
    pub(crate) fn start_tasks(opened: OpenedHistory) -> Self {
        let OpenedHistory {
            store,
            policy,
            age_limits,
            quarantine_pins,
            reader_presence,
            rules,
        } = opened;
        let writer = writer::Writer::spawn(Arc::clone(&store));
        let handle = HistoryHandle {
            writer: writer.handle(),
            store: Arc::clone(&store),
            quarantine_pins: Arc::clone(&quarantine_pins),
            reader_presence: Arc::clone(&reader_presence),
            age_limits,
            policy: Arc::clone(&rules),
            retention: Arc::new(policy.clone()),
        };
        let reaper = reaper::spawn(
            store,
            policy,
            age_limits,
            rules,
            handle.counters(),
            HISTORY_REAPER_INTERVAL_SECS,
            quarantine_pins,
            reader_presence,
        );
        Self {
            handle,
            writer: Some(writer),
            reaper,
        }
    }

    /// The shared handle.
    #[must_use]
    pub fn handle(&self) -> HistoryHandle {
        self.handle.clone()
    }

    /// Stop the reaper and drain the writer (bounded grace, then abandon
    /// with count — ADR-0023 §5 shutdown semantics).
    ///
    /// The reaper task owns an `Arc<Store>` for its whole life, so an
    /// aborted-but-unawaited reaper keeps the SQLite connection open until
    /// the runtime happens to drop the cancelled task — potentially after
    /// the server supervisor has finished and released `instance.lock`
    /// (#661 item 2). Awaiting the abort parks that release deterministically
    /// *inside* `shutdown`, before the drain that precedes lock release.
    /// Residual, accepted: a `retain` already inside its `spawn_blocking`
    /// runs to completion holding the connection — blocking code cannot be
    /// cancelled — which is bounded by one retention pass and covered by the
    /// restart-side retry in `tests/f2_public_group_bootstrap_wiring.rs`.
    ///
    /// `false` means the writer was still in SQLite when the grace ended.
    /// The thread stays in custody. Callers must not report success.
    pub async fn shutdown(mut self) -> bool {
        self.reaper.abort();
        // Awaits the cancelled task's reaping: returns promptly with a
        // cancelled JoinError once the runtime drops the aborted future.
        let _ = self.reaper.await;
        let Some(writer) = self.writer.take() else {
            return true;
        };
        // The grace covers submission and queueing, not only the time
        // after a blocking worker starts. Tokio queues `spawn_blocking`
        // once `max_blocking_threads` is reached, so awaiting the job
        // with no outer deadline waits for that queue with no bound.
        // On expiry the handle is dropped, not awaited: a later pool
        // cleanup must not wait out a second grace. The closure still
        // owns the writer until it runs; `shutdown_until` then retains
        // the thread immediately because this same deadline has passed.
        let budget = writer::SHUTDOWN_DRAIN_GRACE;
        let deadline = std::time::Instant::now() + budget;
        let join = run_blocking(move || writer.shutdown_until(deadline));
        // `SHUTDOWN_SUBMIT_SLACK` only covers the last sleep inside a
        // worker that already started. A job still queued at `deadline`
        // is not awaited: dropping `join` detaches it, and that later
        // run retains immediately because `deadline` has passed.
        match tokio::time::timeout(budget + writer::SHUTDOWN_SUBMIT_SLACK, join).await {
            Ok(Ok(completed)) => completed,
            Ok(Err(_)) | Err(_) => {
                self.handle.mark_writer_shutdown_incomplete();
                false
            }
        }
    }
}

/// ADR 0116 Validation "Storage and downgrade": the released v0.46.6
/// schema-4 fixture (slice F).
#[cfg(test)]
mod fixture_v0466_tests;

#[cfg(test)]
mod dm_delivery_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Review round 2 (R2-E): cancelling the builder while its blocking
    /// `Store::open` runs must not leak an unowned writer/reaper that holds
    /// the exclusive database lock forever. The builder moves only the
    /// NOT-YET-STARTED opened store ([`OpenedHistory`]) across the `await`;
    /// when the build future is dropped, the runtime drops that value when
    /// the blocking task completes — closing the store — because no tasks
    /// were ever spawned. This test reproduces the builder's exact shape:
    /// the join handle is dropped mid-flight (the cancelled `await`), the
    /// closure still finishes, and the history file must become openable
    /// again. `Store` holds `PRAGMA locking_mode = EXCLUSIVE`, so a leaked
    /// owner would fail every reopen here.
    #[tokio::test]
    async fn cancelled_boot_open_leaves_no_orphan_owner() {
        let dir = tempfile::tempdir().unwrap();
        let config = HistoryConfig {
            enabled: true,
            db_path: Some(dir.path().join("history.db")),
            ..HistoryConfig::default()
        };
        // Seed a database so the blocking open does real work.
        drop(Store::open(config.db_path.as_ref().unwrap()).unwrap());

        // The builder's blocking closure: open WITHOUT starting tasks.
        let opened_cfg = config.clone();
        let opened_dir = dir.path().to_path_buf();
        // 0 = running, 1 = the closure's open succeeded, 2 = it failed.
        let finished = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let finished_in_closure = Arc::clone(&finished);
        let join = tokio::task::spawn_blocking(move || {
            let opened = HistoryService::open(&opened_cfg, &opened_dir);
            // Signals the test the closure is done; the task harness then
            // drops the returned (unclaimed, un-started) value.
            let outcome = if opened.is_ok() { 1 } else { 2 };
            finished_in_closure.store(outcome, std::sync::atomic::Ordering::Release);
            opened
        });
        // The cancelled build: nobody awaits the open.
        drop(join);

        // Wait until the closure has really opened the store, so the probe
        // below cannot win the lock before the cancelled open takes it.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while finished.load(std::sync::atomic::Ordering::Acquire) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the cancelled boot open never finished"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            finished.load(std::sync::atomic::Ordering::Acquire),
            1,
            "the cancelled boot open itself must succeed"
        );

        // Then wait for the runtime to drop its unclaimed output, and prove
        // the lock came back: a fresh open must succeed. Under the round-2
        // shape (tasks started inside the closure) the reaper would hold the
        // store forever and every probe would fail until the deadline.
        loop {
            if HistoryService::open(&config, dir.path()).is_ok() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "history.db stayed exclusively locked after a cancelled boot open: \
                 an unowned service is holding the store"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }

    // ── ADR 0116 §1: `[history]` rule configuration and validation ──────
    //
    // Each case decodes a `[history]` table the way the daemon does (TOML)
    // and then opens history, the library's path. Validation must refuse a
    // bad rule at one of those two steps, before any history is open.

    /// Decode `body` as a `[history]` table, then open history in `dir`.
    /// `Err` names the step that refused and carries its message.
    fn open_history_toml(dir: &std::path::Path, body: &str) -> Result<(), String> {
        let decoded: HistoryConfig = toml::from_str(body).map_err(|e| format!("decode: {e}"))?;
        let config = HistoryConfig {
            enabled: true,
            db_path: Some(dir.join("history.db")),
            ..decoded
        };
        HistoryService::open(&config, dir)
            .map(drop)
            .map_err(|e| format!("open: {e}"))
    }

    /// Assert that `body` is refused with a message containing `needle`.
    fn assert_refused(body: &str, needle: &str) {
        let dir = tempfile::tempdir().unwrap();
        match open_history_toml(dir.path(), body) {
            Ok(()) => panic!("history opened, but this config must be refused ({needle}):\n{body}"),
            Err(message) => assert!(
                message.contains(needle),
                "refused for the wrong reason; wanted {needle:?}, got {message:?}\n{body}"
            ),
        }
    }

    /// Assert that `body` decodes and history opens.
    fn assert_opens(body: &str) {
        let dir = tempfile::tempdir().unwrap();
        if let Err(message) = open_history_toml(dir.path(), body) {
            panic!("history must open with this config, got {message:?}\n{body}");
        }
    }

    #[test]
    fn adr0116_rejects_a_duplicate_class_limit() {
        assert_refused(
            "[[class_limits]]\nclass = \"durable\"\nmax_bytes = 1\n\n\
             [[class_limits]]\nclass = \"durable\"\nmax_age_days = 7\n",
            "more than one entry for class \"durable\"",
        );
    }

    #[test]
    fn adr0116_rejects_unknown_keys_in_new_rule_objects() {
        assert_refused(
            "[[class_limits]]\nclass = \"durable\"\nmax_bytez = 1\n",
            "unknown field `max_bytez`",
        );
        assert_refused(
            "[[topic_rules]]\nprefix = \"app.\"\nrecord = \"ephemeral\"\n",
            "unknown field `record`",
        );
    }

    #[test]
    fn adr0116_rejects_unknown_values() {
        // `ephemeral` is not a retained class: it cannot carry a budget.
        assert_refused(
            "[[class_limits]]\nclass = \"ephemeral\"\nmax_bytes = 1\n",
            "unknown variant `ephemeral`",
        );
        assert_refused("dm_recording = \"never\"\n", "unknown variant `never`");
        assert_refused(
            "[[topic_rules]]\nprefix = \"app.\"\nrecording = \"drop\"\n",
            "unknown variant `drop`",
        );
    }

    /// Q8: a class entry must set `max_bytes` or a positive age. A zero or
    /// omitted age adds no bound, so it does not count.
    #[test]
    fn adr0116_rejects_a_class_limit_without_a_bound() {
        for body in [
            "[[class_limits]]\nclass = \"durable\"\n",
            "[[class_limits]]\nclass = \"replaceable\"\nmax_age_days = 0\n",
        ] {
            assert_refused(body, "sets neither max_bytes nor a positive max_age_days");
        }
    }

    /// Zero and omitted are different for bytes and the same for age.
    /// `max_bytes = 0` is a real bound (retain no eligible rows), so it is
    /// accepted; a zero age alone bounds nothing and is refused.
    #[test]
    fn adr0116_zero_bytes_is_a_bound_but_zero_age_is_not() {
        assert_opens("[[class_limits]]\nclass = \"durable\"\nmax_bytes = 0\n");
        assert_refused(
            "[[class_limits]]\nclass = \"durable\"\nmax_age_days = 0\n",
            "sets neither max_bytes nor a positive max_age_days",
        );
    }

    #[test]
    fn adr0116_rejects_duplicate_and_empty_topic_prefixes() {
        assert_refused(
            "[[topic_rules]]\nprefix = \"app.chat\"\n\n[[topic_rules]]\nprefix = \"app.chat\"\n",
            "more than one rule for prefix \"app.chat\"",
        );
        assert_refused(
            "[[topic_rules]]\nprefix = \"\"\n",
            "prefix must not be empty",
        );
    }

    /// The prefix bound is 256 UTF-8 BYTES, not characters: `é` is two.
    #[test]
    fn adr0116_prefix_length_is_bounded_in_bytes() {
        let at_limit = format!("{}é", "a".repeat(254)); // 256 bytes
        let over_limit = format!("{}é", "a".repeat(255)); // 257 bytes, 256 chars
        assert_opens(&format!("[[topic_rules]]\nprefix = \"{at_limit}\"\n"));
        assert_refused(
            &format!("[[topic_rules]]\nprefix = \"{over_limit}\"\n"),
            "at most 256 UTF-8 bytes",
        );
    }

    /// At most 256 new rules in total, class entries included.
    #[test]
    fn adr0116_rule_count_is_bounded() {
        let rules = |n: usize| {
            (0..n)
                .map(|i| format!("[[topic_rules]]\nprefix = \"t{i}.\"\n"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_opens(&rules(256));
        assert_refused(&rules(257), "at most 256 are allowed");
        assert_refused(
            &format!(
                "[[class_limits]]\nclass = \"durable\"\nmax_bytes = 1\n\n{}",
                rules(256)
            ),
            "at most 256 are allowed",
        );
    }

    /// A positive age must fit `i64` milliseconds. (A byte budget above
    /// `i64::MAX` cannot be written in TOML at all; the library-side check
    /// is covered in `policy.rs`.)
    #[test]
    fn adr0116_rejects_an_overflowing_age() {
        assert_refused(
            "[[class_limits]]\nclass = \"durable\"\nmax_age_days = 106751991168\n",
            "overflows",
        );
    }

    /// Slice C enforces the `ephemeral` recording modes, so every valid rule
    /// opens; none is refused for being unenforced.
    #[test]
    fn adr0116_every_valid_rule_opens() {
        for body in [
            "dm_recording = \"ephemeral\"\n",
            "[[topic_rules]]\nprefix = \"app.sync.\"\nrecording = \"ephemeral\"\n",
            "[[topic_rules]]\nprefix = \"app.sync.\"\nrecording = \"ephemeral\"\nmax_bytes = 1\n",
            "[[class_limits]]\nclass = \"durable\"\nmax_age_days = 7\n",
            "[[class_limits]]\nclass = \"replaceable\"\nmax_bytes = 8388608\n",
            "[[topic_rules]]\nprefix = \"app.chat\"\nmax_bytes = 16777216\n",
            "[[topic_rules]]\nprefix = \"app.chat\"\nmax_age_days = 3\n",
        ] {
            assert_opens(body);
        }
        assert_opens("dm_recording = \"inherit\"\n");
        assert_opens("[[topic_rules]]\nprefix = \"app.chat\"\nrecording = \"inherit\"\n");
        assert_opens("[[topic_rules]]\nprefix = \"app.chat\"\nmax_age_days = 0\n");
    }

    /// Validation row 1 (defaults): a `[history]` table written before ADR
    /// 0116 decodes to the same config and opens as before.
    #[test]
    fn adr0116_pre_existing_history_config_is_unchanged() {
        let body = "enabled = true\nmax_bytes = 1073741824\nmax_age_days = 0\n\
                    record_topics = [\"app.chat\"]\n\n\
                    [[scope_limits]]\nscope = \"group:example\"\nmax_bytes = 268435456\n";
        let decoded: HistoryConfig = toml::from_str(body).unwrap();
        assert_eq!(
            decoded,
            HistoryConfig {
                enabled: true,
                max_bytes: 1_073_741_824,
                max_age_days: 0,
                scope_limits: vec![ScopeLimit {
                    scope: "group:example".into(),
                    max_bytes: 268_435_456,
                }],
                record_topics: vec!["app.chat".into()],
                ..HistoryConfig::default()
            }
        );
        assert_opens(body);
    }

    /// Validation runs before the store opens: a refused config creates no
    /// database file.
    #[test]
    fn adr0116_refused_config_creates_no_database() {
        let dir = tempfile::tempdir().unwrap();
        let refused = open_history_toml(dir.path(), "[[topic_rules]]\nprefix = \"\"\n");
        assert!(refused.is_err(), "an empty prefix is refused");
        assert!(
            !dir.path().join("history.db").exists(),
            "no history.db is created for a refused config"
        );
    }

    /// ADR 0116 §3: the typed policy is reachable from the handle, and an
    /// unconfigured store reports an unset policy.
    #[tokio::test]
    async fn adr0116_handle_exposes_the_compiled_policy() {
        let dir = tempfile::tempdir().unwrap();
        let config = HistoryConfig {
            enabled: true,
            db_path: Some(dir.path().join("history.db")),
            topic_rules: vec![TopicRule {
                prefix: "app.chat".into(),
                recording: TopicRecording::Inherit,
                max_bytes: None,
                max_age_days: None,
            }],
            ..HistoryConfig::default()
        };
        let service = HistoryService::start(&config, dir.path()).unwrap();
        let handle = service.handle();
        assert!(!handle.policy().is_unset());
        assert_eq!(
            handle
                .policy()
                .winning_topic_rule("app.chat.room")
                .map(|rule| rule.prefix.as_str()),
            Some("app.chat")
        );
        service.shutdown().await;

        let plain_dir = tempfile::tempdir().unwrap();
        let plain = HistoryService::start(
            &HistoryConfig {
                enabled: true,
                db_path: Some(plain_dir.path().join("history.db")),
                ..HistoryConfig::default()
            },
            plain_dir.path(),
        )
        .unwrap();
        assert!(plain.handle().policy().is_unset());
        plain.shutdown().await;
    }

    /// ADR 0116 slice B: the periodic reaper applies the compiled class and
    /// topic rules (here a 1-day Durable age), not only the global bounds.
    #[tokio::test]
    async fn adr0116_reaper_applies_the_compiled_rules() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("history.db")).unwrap());
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        for (payload, seen_at_ms) in [(&b"old row"[..], now - 5 * 86_400_000), (b"new row", now)] {
            store
                .insert(&HistoryRecord {
                    msg_id: HistoryRecord::compute_msg_id(None, payload),
                    scope: Scope::Dm("ab".repeat(32)),
                    author_agent: None,
                    author_machine: None,
                    author_pubkey: None,
                    sent_at_ms: seen_at_ms,
                    seen_at_ms,
                    direction: Direction::Inbound,
                    content_type: "text/plain".into(),
                    payload: payload.to_vec(),
                    signed_artifact: None,
                    signature: None,
                    sig_context: None,
                    provenance: Provenance::LocalAppDecrypt,
                    replace_key: None,
                    thread_root: None,
                    thread_parent: None,
                    ingress_sender_agent: None,
                    logical_request_id: None,
                })
                .unwrap();
        }
        let config = HistoryConfig {
            class_limits: vec![ClassLimit {
                class: RetainedClass::Durable,
                max_bytes: None,
                max_age_days: Some(1),
            }],
            ..HistoryConfig::default()
        };
        let rules = Arc::new(config.validate().unwrap());
        let reaper = reaper::spawn(
            Arc::clone(&store),
            config.retention_policy(),
            config.age_limits(),
            rules,
            Arc::new(HistoryCounters::default()),
            1,
            Arc::new(QuarantinePinSlot::default()),
            Arc::new(ReaderPresenceSlot::default()),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if store.stats().unwrap().rows == 1 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the reaper never applied the class age"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        reaper.abort();
        let _ = reaper.await;
    }

    /// Codex B review r2 (controller decision): bounded topic rules need a
    /// UTF-8 database, so `open` refuses them on a database created with
    /// another text encoding, after `Store::open` and with no other file
    /// change. Everything else still opens there: no rule, a class limit, a
    /// prefix-only topic rule.
    #[test]
    fn adr0116_open_refuses_topic_limits_on_a_non_utf8_database() {
        for encoding in ["UTF-16le", "UTF-16be"] {
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("history.db");
            {
                let conn = rusqlite::Connection::open(&db).unwrap();
                conn.execute_batch(&format!(
                    "PRAGMA encoding = '{encoding}'; CREATE TABLE seed(x);"
                ))
                .unwrap();
            }
            let open = |config: HistoryConfig| {
                HistoryService::open(
                    &HistoryConfig {
                        enabled: true,
                        db_path: Some(db.clone()),
                        ..config
                    },
                    dir.path(),
                )
                .map(drop)
            };
            let bounded = HistoryConfig {
                topic_rules: vec![TopicRule {
                    prefix: "app.".into(),
                    recording: TopicRecording::Inherit,
                    max_bytes: None,
                    max_age_days: Some(3),
                }],
                ..HistoryConfig::default()
            };
            match open(bounded) {
                Err(crate::error::HistoryError::InvalidConfig(message)) => assert!(
                    message.contains("UTF-8"),
                    "{encoding}: the refusal names the encoding need: {message}"
                ),
                other => panic!("{encoding}: topic limits must be refused, got {other:?}"),
            }
            open(HistoryConfig::default()).unwrap();
            open(HistoryConfig {
                class_limits: vec![ClassLimit {
                    class: RetainedClass::Durable,
                    max_bytes: None,
                    max_age_days: Some(7),
                }],
                ..HistoryConfig::default()
            })
            .unwrap();
            open(HistoryConfig {
                topic_rules: vec![TopicRule {
                    prefix: "app.".into(),
                    recording: TopicRecording::Inherit,
                    max_bytes: None,
                    max_age_days: None,
                }],
                ..HistoryConfig::default()
            })
            .unwrap();
        }
    }

    // ── ADR 0116 slice C: Ephemeral at the shared write boundary ─────────
    //
    // Every history producer (raw-QUIC and gossip-inbox DMs, outbound DMs,
    // topic subscriptions, the durable-commit path) goes through
    // `HistoryHandle::record` / `record_committed`, so the gate is tested
    // there, with records shaped exactly as each producer builds them.

    fn c_row(
        scope: Scope,
        text: &str,
        direction: Direction,
        provenance: Provenance,
        replace_key: Option<&str>,
    ) -> HistoryRecord {
        let payload = text.as_bytes().to_vec();
        HistoryRecord {
            msg_id: HistoryRecord::compute_msg_id(None, &payload),
            scope,
            author_agent: None,
            author_machine: None,
            author_pubkey: None,
            sent_at_ms: 1_000,
            seen_at_ms: 1_000,
            direction,
            content_type: "text/plain".into(),
            payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance,
            replace_key: replace_key.map(str::to_string),
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        }
    }

    /// An inbound DM as the gossip inbox and the raw-QUIC path record it.
    fn c_inbound_dm(text: &str) -> HistoryRecord {
        c_row(
            Scope::Dm("ab".repeat(32)),
            text,
            Direction::Inbound,
            Provenance::VerifiedEnvelope,
            None,
        )
    }

    /// An outbound DM as `record_dm_outbound` records it.
    fn c_outbound_dm(text: &str) -> HistoryRecord {
        c_row(
            Scope::Dm("cd".repeat(32)),
            text,
            Direction::Outbound,
            Provenance::LocalSend,
            None,
        )
    }

    fn c_group(id: &str, text: &str) -> HistoryRecord {
        c_row(
            Scope::Group(id.into()),
            text,
            Direction::Inbound,
            Provenance::LocalAppDecrypt,
            None,
        )
    }

    fn c_topic(name: &str, text: &str) -> HistoryRecord {
        c_row(
            Scope::Topic(name.into()),
            text,
            Direction::Inbound,
            Provenance::VerifiedEnvelope,
            None,
        )
    }

    fn c_start(dir: &std::path::Path, config: HistoryConfig) -> HistoryService {
        HistoryService::start(
            &HistoryConfig {
                enabled: true,
                db_path: Some(dir.join("history.db")),
                ..config
            },
            dir,
        )
        .unwrap()
    }

    /// Commit a group barrier row through the same writer queue (so every
    /// earlier `record` has been processed), shut the service down, reopen
    /// the database as a restart would, and return it.
    async fn c_restart(dir: &std::path::Path, service: HistoryService) -> Store {
        service
            .handle()
            .record_committed(c_group("barrier", "group barrier row"))
            .await
            .unwrap();
        service.shutdown().await;
        Store::open(&dir.join("history.db")).unwrap()
    }

    fn c_search(store: &Store, needle: &str) -> usize {
        store
            .search(needle, &HistoryQuery::default())
            .unwrap()
            .len()
    }

    fn c_dm_ephemeral() -> HistoryConfig {
        HistoryConfig {
            dm_recording: DmRecording::Ephemeral,
            ..HistoryConfig::default()
        }
    }

    /// Validation row 4: under `dm_recording = "ephemeral"` an ordinary DM,
    /// inbound or outbound, writes no history row, no FTS document and no
    /// canonical projection; after a restart only the group barrier row is
    /// there. The suppression is counted, without a label.
    #[tokio::test]
    async fn adr0116_c_dm_ephemeral_writes_no_dm_row_fts_or_projection() {
        let dir = tempfile::tempdir().unwrap();
        let service = c_start(dir.path(), c_dm_ephemeral());
        let handle = service.handle();
        handle.record(c_inbound_dm("inbound secret words"));
        handle.record(c_outbound_dm("outbound secret words"));
        let counters = handle.counters();
        drop(handle);
        let store = c_restart(dir.path(), service).await;
        assert_eq!(
            store.table_counts_for_tests(),
            (1, 1, 0),
            "(history rows, FTS documents, canonical rows): only the barrier"
        );
        assert_eq!(c_search(&store, "secret"), 0, "no FTS entry for a DM");
        assert_eq!(c_search(&store, "barrier"), 1);
        assert_eq!(
            counters
                .policy_suppressed_dm_total
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );
    }

    /// Validation row 4, negative control: the same records with the
    /// policy unset are stored and indexed.
    #[tokio::test]
    async fn adr0116_c_negative_control_dm_rows_are_stored_without_the_policy() {
        let dir = tempfile::tempdir().unwrap();
        let service = c_start(dir.path(), HistoryConfig::default());
        let handle = service.handle();
        handle.record(c_inbound_dm("inbound secret words"));
        handle.record(c_outbound_dm("outbound secret words"));
        drop(handle);
        let store = c_restart(dir.path(), service).await;
        assert_eq!(store.table_counts_for_tests(), (3, 3, 0));
        assert_eq!(c_search(&store, "secret"), 2);
    }

    /// Ruling Q5: only ORDINARY DMs (`Scope::Dm` with no `replace_key`) are
    /// suppressed. An imported agent card is a Replaceable row in DM scope
    /// (`routes/identity.rs`) and is still stored.
    #[tokio::test]
    async fn adr0116_c_agent_card_in_dm_scope_is_still_stored() {
        let dir = tempfile::tempdir().unwrap();
        let service = c_start(dir.path(), c_dm_ephemeral());
        let handle = service.handle();
        handle.record(c_row(
            Scope::Dm("ef".repeat(32)),
            "agent card body",
            Direction::Inbound,
            Provenance::VerifiedEnvelope,
            Some("agent-card:ef"),
        ));
        drop(handle);
        let store = c_restart(dir.path(), service).await;
        assert_eq!(store.table_counts_for_tests().0, 2, "card + barrier");
        assert_eq!(c_search(&store, "card"), 1);
    }

    /// ADR 0116 §3: group history has no Ephemeral opt-out. Neither the DM
    /// policy nor a topic rule whose prefix happens to match a group id
    /// suppresses a group row.
    #[tokio::test]
    async fn adr0116_c_group_rows_are_never_suppressed() {
        let dir = tempfile::tempdir().unwrap();
        let config = HistoryConfig {
            topic_rules: vec![TopicRule {
                prefix: "app.".into(),
                recording: TopicRecording::Ephemeral,
                max_bytes: None,
                max_age_days: None,
            }],
            ..c_dm_ephemeral()
        };
        let service = c_start(dir.path(), config);
        let handle = service.handle();
        handle.record(c_group("app.x", "group message words"));
        handle
            .record_committed(c_group("app.y", "committed group words"))
            .await
            .unwrap();
        drop(handle);
        let store = c_restart(dir.path(), service).await;
        assert_eq!(store.table_counts_for_tests().0, 3);
    }

    /// Validation row 4, topic path: the winning `ephemeral` rule keeps a
    /// topic's messages out of history; a longer `inherit` rule carves its
    /// topics back in, and a topic no rule matches is recorded as before.
    #[tokio::test]
    async fn adr0116_c_topic_rule_ephemeral_keeps_its_topics_out() {
        let dir = tempfile::tempdir().unwrap();
        let config = HistoryConfig {
            topic_rules: vec![
                TopicRule {
                    prefix: "app.".into(),
                    recording: TopicRecording::Ephemeral,
                    max_bytes: None,
                    max_age_days: None,
                },
                TopicRule {
                    prefix: "app.chat".into(),
                    recording: TopicRecording::Inherit,
                    max_bytes: None,
                    max_age_days: None,
                },
            ],
            ..HistoryConfig::default()
        };
        let service = c_start(dir.path(), config);
        let handle = service.handle();
        handle.record(c_topic("app.sync", "sync presence words"));
        handle.record(c_topic("app.chat.room", "chat room words"));
        handle.record(c_topic("other", "other topic words"));
        let counters = handle.counters();
        drop(handle);
        let store = c_restart(dir.path(), service).await;
        assert_eq!(c_search(&store, "presence"), 0, "app.sync is ephemeral");
        assert_eq!(c_search(&store, "room"), 1, "app.chat carves back in");
        assert_eq!(c_search(&store, "other"), 1, "no rule: recorded");
        assert_eq!(
            counters
                .policy_suppressed_topic_total
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    /// Validation row 4, committed-write path: a suppressed record is never
    /// reported as committed. `record_committed` returns `PolicySuppressed`
    /// and writes nothing, so no caller can turn it into a durable receipt.
    #[tokio::test]
    async fn adr0116_c_suppressed_committed_write_is_an_error_never_a_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let service = c_start(dir.path(), c_dm_ephemeral());
        let handle = service.handle();
        let result = handle
            .record_committed(c_inbound_dm("must not commit"))
            .await;
        assert!(
            matches!(result, Err(crate::error::HistoryError::PolicySuppressed)),
            "got {result:?}"
        );
        drop(handle);
        let store = c_restart(dir.path(), service).await;
        assert_eq!(c_search(&store, "commit"), 0);
        assert_eq!(store.table_counts_for_tests().0, 1, "only the barrier");
    }

    /// Validation row 1 (defaults): the new keys are omitted from a
    /// serialized default config, so its bytes do not change.
    #[test]
    fn adr0116_default_config_serializes_unchanged() {
        assert_eq!(
            serde_json::to_string(&HistoryConfig::daemon_default()).unwrap(),
            "{\"enabled\":true,\"max_bytes\":1073741824,\"max_age_days\":0,\
             \"reader_max_age_days\":90,\"no_reader_max_age_days\":7,\
             \"scope_limits\":[],\"db_path\":null,\"record_topics\":[]}"
        );
        assert_eq!(
            serde_json::to_string(&HistoryConfig::default()).unwrap(),
            "{\"enabled\":false,\"max_bytes\":1073741824,\"max_age_days\":0,\
             \"scope_limits\":[],\"db_path\":null,\"record_topics\":[]}"
        );
    }

    // ── ADR 0116 slice D: HistoryHandle::retain (§4) ────────────────────

    fn d_old_rows(store: &Store, scope: &Scope, n: usize) {
        let rows: Vec<HistoryRecord> = (0..n)
            .map(|i| {
                c_row(
                    scope.clone(),
                    &format!("old row {i} in {}", scope.canonical()),
                    Direction::Inbound,
                    Provenance::LocalAppDecrypt,
                    None,
                )
            })
            .collect();
        store.insert_batch(&rows).unwrap();
    }

    fn d_aged() -> HistoryConfig {
        HistoryConfig {
            max_age_days: 1,
            ..HistoryConfig::default()
        }
    }

    /// §4: the body knobs are `max_rows` 1–65 536 (default 4 096) and
    /// `budget_ms` 1–10 000 (default 2 000); anything else is refused
    /// before any work.
    #[tokio::test]
    async fn adr0116_d_handle_retain_validates_its_options() {
        let dir = tempfile::tempdir().unwrap();
        let service = c_start(dir.path(), HistoryConfig::default());
        let handle = service.handle();
        for (max_rows, budget_ms) in [(0, 2_000), (65_537, 2_000), (4_096, 0), (4_096, 10_001)] {
            let result = handle
                .retain(RetainOptions {
                    max_rows,
                    budget_ms,
                })
                .await;
            assert!(
                matches!(result, Err(RetainError::InvalidOptions(_))),
                "{max_rows}/{budget_ms}: {result:?}"
            );
        }
        for options in [
            RetainOptions {
                max_rows: 1,
                budget_ms: 1,
            },
            RetainOptions {
                max_rows: 65_536,
                budget_ms: 10_000,
            },
            RetainOptions::default(),
        ] {
            assert!(handle.retain(options).await.is_ok(), "{options:?}");
        }
        assert_eq!(
            RetainOptions::default(),
            RetainOptions {
                max_rows: 4_096,
                budget_ms: 2_000
            }
        );
        service.shutdown().await;
    }

    /// §4: the SQLite work runs off the async executor. On a single-thread
    /// runtime the test's own polling loop keeps running while the trim is
    /// parked holding the store, which it could not do if the trim ran on
    /// that thread.
    #[tokio::test(flavor = "current_thread")]
    async fn adr0116_d_handle_retain_runs_its_sqlite_work_off_the_executor() {
        let dir = tempfile::tempdir().unwrap();
        let service = c_start(dir.path(), d_aged());
        let handle = service.handle();
        let store = Arc::clone(handle.store());
        d_old_rows(&store, &Scope::Topic("old".into()), 300);
        store.pause_trim_for_tests(true);
        let task = {
            let handle = handle.clone();
            tokio::spawn(async move { handle.retain(RetainOptions::default()).await })
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !store.trim_parked_for_tests() {
            assert!(
                std::time::Instant::now() < deadline,
                "the trim never parked"
            );
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(!task.is_finished());
        store.pause_trim_for_tests(false);
        let report = task.await.unwrap().unwrap();
        assert_eq!(report.deleted, 300);
        assert_eq!(report.state, RetainState::Complete);
        service.shutdown().await;
    }

    /// §4: caller cancellation. Dropping the `retain` future stops the trim
    /// at its next committed boundary; the batch in flight completes.
    #[tokio::test]
    async fn adr0116_d_dropping_the_retain_future_cancels_at_the_next_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let service = c_start(dir.path(), d_aged());
        let handle = service.handle();
        let store = Arc::clone(handle.store());
        d_old_rows(&store, &Scope::Topic("old".into()), 2_000);
        store.slow_next_trim_delete_for_tests(300);
        let dropped = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            handle.retain(RetainOptions {
                max_rows: 65_536,
                budget_ms: 10_000,
            }),
        )
        .await;
        assert!(dropped.is_err(), "the caller left before the trim finished");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let probe = Arc::clone(&store);
        let rows = tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !probe.retention_admission_free_for_tests() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the trim never stopped"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            probe.table_counts_for_tests().0
        })
        .await
        .unwrap();
        assert_eq!(rows, 1_744, "only the batch in flight completed");
        service.shutdown().await;
    }

    struct DPins(std::sync::Mutex<Vec<String>>);

    impl QuarantinePins for DPins {
        fn pinned_scopes(
            &self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<String>> + Send + '_>> {
            let scopes = self.0.lock().unwrap().clone();
            Box::pin(async move { scopes })
        }
    }

    /// §4 pins: a library with no pin source pins nothing (ADR 0068's
    /// contract). With a source installed the pins are read on every call,
    /// so a pinned group survives and, once its marker clears, the next call
    /// trims it.
    #[tokio::test]
    async fn adr0116_d_handle_retain_reads_the_live_pin_source_on_every_call() {
        let dir = tempfile::tempdir().unwrap();
        let service = c_start(dir.path(), d_aged());
        let handle = service.handle();
        let store = Arc::clone(handle.store());
        d_old_rows(&store, &Scope::Group("g".into()), 3);
        let report = handle.retain(RetainOptions::default()).await.unwrap();
        assert_eq!(report.deleted, 3, "no pin source: nothing is pinned");
        service.shutdown().await;

        let dir = tempfile::tempdir().unwrap();
        let service = c_start(dir.path(), d_aged());
        let handle = service.handle();
        let store = Arc::clone(handle.store());
        let pins = Arc::new(DPins(std::sync::Mutex::new(vec!["group:g".into()])));
        assert!(handle.install_quarantine_pins(Arc::clone(&pins) as Arc<dyn QuarantinePins>));
        d_old_rows(&store, &Scope::Group("g".into()), 3);
        let report = handle.retain(RetainOptions::default()).await.unwrap();
        assert_eq!(report.deleted, 0, "the pinned group survives");
        assert_eq!(store.table_counts_for_tests().0, 3);
        pins.0.lock().unwrap().clear();
        let report = handle.retain(RetainOptions::default()).await.unwrap();
        assert_eq!(
            report.deleted, 3,
            "the marker cleared: the next call trims it"
        );
        service.shutdown().await;
    }

    /// Codex D r1 P2-3: a caller that leaves must not lose the ADR 0068
    /// counter. The pin-ceiling rows a trim committed are counted in
    /// `quarantine_pinned_evictions` by the blocking operation itself,
    /// whether the caller left during a pin batch or after one committed.
    #[tokio::test]
    async fn adr0116_d_r2_a_dropped_trim_still_counts_its_committed_pin_rows() {
        for during_the_batch in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let service = c_start(
                dir.path(),
                HistoryConfig {
                    max_bytes: 64_000,
                    ..HistoryConfig::default()
                },
            );
            let handle = service.handle();
            let store = Arc::clone(handle.store());
            let pins = Arc::new(DPins(std::sync::Mutex::new(vec!["group:pin".into()])));
            assert!(handle.install_quarantine_pins(pins as Arc<dyn QuarantinePins>));
            // 300 rows of 100 bytes against a 4 000-byte pin ceiling: 260
            // rows over it, a 256-row batch then a 4-row one.
            let rows: Vec<HistoryRecord> = (0..300)
                .map(|i| {
                    c_row(
                        Scope::Group("pin".into()),
                        &format!("{i:0>100}"),
                        Direction::Inbound,
                        Provenance::LocalAppDecrypt,
                        None,
                    )
                })
                .collect();
            store.insert_batch(&rows).unwrap();
            if during_the_batch {
                store.slow_next_trim_delete_for_tests(300);
            } else {
                store.slow_after_statement_for_tests("pin_delete", 1, 300);
            }
            let dropped = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                handle.retain(RetainOptions {
                    max_rows: 65_536,
                    budget_ms: 10_000,
                }),
            )
            .await;
            assert!(dropped.is_err(), "the caller left mid-trim");
            let counters = handle.counters();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while counters
                .quarantine_pinned_evictions
                .load(std::sync::atomic::Ordering::Relaxed)
                < 256
                && std::time::Instant::now() < deadline
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(
                counters
                    .quarantine_pinned_evictions
                    .load(std::sync::atomic::Ordering::Relaxed),
                256,
                "during the batch = {during_the_batch}"
            );
            let probe = Arc::clone(&store);
            let left = tokio::task::spawn_blocking(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !probe.retention_admission_free_for_tests() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the trim never stopped"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                probe.table_counts_for_tests().0
            })
            .await
            .unwrap();
            assert_eq!(left, 44, "one batch committed, the next never started");
            service.shutdown().await;
        }
    }

    /// Issue #1317: `HistoryHandle::purge` shares the retention admission.
    /// While a trim holds the store it returns `Busy` at once and deletes
    /// nothing; after the trim it deletes the scope.
    #[tokio::test]
    async fn issue1317_purge_is_busy_while_a_trim_holds_admission() {
        let dir = tempfile::tempdir().unwrap();
        let service = c_start(dir.path(), d_aged());
        let handle = service.handle();
        let store = Arc::clone(handle.store());
        let scope = Scope::Topic("purge-me".into());
        d_old_rows(&store, &scope, 3);
        d_old_rows(&store, &Scope::Topic("old".into()), 5);
        store.pause_trim_for_tests(true);
        let trim = {
            let handle = handle.clone();
            tokio::spawn(async move { handle.retain(RetainOptions::default()).await })
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !store.trim_parked_for_tests() {
            assert!(
                std::time::Instant::now() < deadline,
                "the trim never parked"
            );
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        let started = std::time::Instant::now();
        // Bounded, so a purge that queues behind the trim fails here
        // instead of deadlocking the test.
        let busy =
            tokio::time::timeout(std::time::Duration::from_secs(2), handle.purge(&scope)).await;
        let waited = started.elapsed();
        store.pause_trim_for_tests(false);
        let trimmed = trim.await.unwrap().unwrap();
        assert!(
            matches!(busy, Ok(Err(RetainError::Busy))),
            "{busy:?} ({waited:?})"
        );
        assert!(
            waited < std::time::Duration::from_secs(1),
            "never queued: {waited:?}"
        );
        // The trim still found all 8 aged rows, purge-me included: the
        // refused purge deleted nothing. (The row count cannot be read
        // while the parked trim holds the connection.)
        assert_eq!(trimmed.deleted, 8, "the refused purge deleted nothing");
        d_old_rows(&store, &scope, 2);
        assert_eq!(handle.purge(&scope).await.unwrap(), 2);
        service.shutdown().await;
    }

    /// Issue #1317 round 2 (Codex P2): a purge is not atomic. Its row
    /// delete commits, and then the canonical-id cleanup and the
    /// incremental vacuum run. When a later step fails, the rows stay
    /// deleted, and `Failed.committed` must count them.
    #[tokio::test]
    async fn issue1317_purge_failure_after_the_delete_counts_the_deleted_rows() {
        let dir = tempfile::tempdir().unwrap();
        let service = c_start(dir.path(), HistoryConfig::default());
        let handle = service.handle();
        let store = Arc::clone(handle.store());
        let scope = Scope::Topic("purge-me".into());
        let kept = Scope::Topic("keep".into());
        d_old_rows(&store, &scope, 3);
        d_old_rows(&store, &kept, 2);
        let rows_in = |scope: &Scope| {
            handle
                .query(&HistoryQuery {
                    scope: Some(scope.clone()),
                    limit: 16,
                    ..HistoryQuery::default()
                })
                .unwrap()
                .len()
        };
        assert_eq!((rows_in(&scope), rows_in(&kept)), (3, 2));

        store.fail_purge_cleanup_for_tests(true);
        let failed = handle.purge(&scope).await;
        store.fail_purge_cleanup_for_tests(false);
        match &failed {
            Err(RetainError::Failed { error, committed }) => {
                assert!(
                    error.to_string().contains("injected cleanup failure"),
                    "{error}"
                );
                assert_eq!(committed.deleted, 3, "{failed:?}");
                assert_eq!(committed.deleted_by_phase, RetainDeleted::default());
            }
            other => panic!("expected Failed after the delete: {other:?}"),
        }
        // The deletion committed and is not rolled back; the other scope
        // is untouched; the cleanup did not run (the orphan is still there).
        assert_eq!((rows_in(&scope), rows_in(&kept)), (0, 2));
        assert_eq!(store.table_counts_for_tests(), (2, 2, 1));

        // With the fault gone, a purge of the now-empty scope deletes
        // nothing and its cleanup removes the orphan.
        assert_eq!(handle.purge(&scope).await.unwrap(), 0);
        assert_eq!(store.table_counts_for_tests(), (2, 2, 0));
        service.shutdown().await;
    }

    struct FixedPresence(std::sync::atomic::AtomicBool);

    impl FixedPresence {
        fn new(present: bool) -> Self {
            Self(std::sync::atomic::AtomicBool::new(present))
        }

        fn set(&self, present: bool) {
            self.0.store(present, std::sync::atomic::Ordering::Relaxed);
        }
    }

    impl ReaderPresence for FixedPresence {
        fn readers_present(&self) -> bool {
            self.0.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    fn test_now_ms() -> i64 {
        i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    }

    fn row_with_age(
        scope: Scope,
        body: &str,
        age_days: i64,
        replace_key: Option<&str>,
    ) -> HistoryRecord {
        let now = test_now_ms();
        let seen_at_ms = now - age_days * MS_PER_DAY;
        let payload = body.as_bytes().to_vec();
        HistoryRecord {
            msg_id: HistoryRecord::compute_msg_id(None, &payload),
            scope,
            author_agent: None,
            author_machine: None,
            author_pubkey: None,
            sent_at_ms: seen_at_ms,
            seen_at_ms,
            direction: Direction::Inbound,
            content_type: "text/plain".into(),
            payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: Provenance::LocalAppDecrypt,
            replace_key: replace_key.map(str::to_string),
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        }
    }

    fn remaining_bodies(store: &Store, scope: &Scope) -> Vec<String> {
        store
            .query(&HistoryQuery {
                scope: Some(scope.clone()),
                limit: 64,
                ..HistoryQuery::default()
            })
            .unwrap()
            .into_iter()
            .map(|r| String::from_utf8(r.record.payload).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn reader_age_no_reader_deletes_over_7d_keeps_6d() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("history.db")).unwrap());
        let scope = Scope::Dm("11".repeat(32));
        store
            .insert_batch(&[
                row_with_age(scope.clone(), "age-8d", 8, None),
                row_with_age(scope.clone(), "age-6d", 6, None),
                row_with_age(scope.clone(), "replaceable-10d", 10, Some("card:11")),
            ])
            .unwrap();

        let config = HistoryConfig::daemon_default();
        let rules = Arc::new(config.validate().unwrap());
        let counters = HistoryCounters::default();
        let pins = QuarantinePinSlot::default();
        let presence = ReaderPresenceSlot::default();
        presence.install(Arc::new(FixedPresence::new(false)));
        let mut last_age = None;

        reaper::run_pass(
            &store,
            &config.retention_policy(),
            config.age_limits(),
            &rules,
            &counters,
            &pins,
            &presence,
            &mut last_age,
        )
        .await;

        assert_eq!(last_age, Some(7));
        let kept = remaining_bodies(&store, &scope);
        assert!(kept.contains(&"age-6d".to_string()), "{kept:?}");
        assert!(kept.contains(&"replaceable-10d".to_string()), "{kept:?}");
        assert!(!kept.contains(&"age-8d".to_string()), "{kept:?}");
    }

    #[tokio::test]
    async fn reader_age_reader_present_keeps_8d_deletes_91d() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("history.db")).unwrap());
        let scope = Scope::Topic("chat".into());
        store
            .insert_batch(&[
                row_with_age(scope.clone(), "age-91d", 91, None),
                row_with_age(scope.clone(), "age-8d", 8, None),
            ])
            .unwrap();

        let config = HistoryConfig::daemon_default();
        let rules = Arc::new(config.validate().unwrap());
        let counters = HistoryCounters::default();
        let pins = QuarantinePinSlot::default();
        let presence = ReaderPresenceSlot::default();
        presence.install(Arc::new(FixedPresence::new(true)));
        let mut last_age = None;

        reaper::run_pass(
            &store,
            &config.retention_policy(),
            config.age_limits(),
            &rules,
            &counters,
            &pins,
            &presence,
            &mut last_age,
        )
        .await;

        assert_eq!(last_age, Some(90));
        assert_eq!(remaining_bodies(&store, &scope), vec!["age-8d"]);
    }

    #[tokio::test]
    async fn reader_age_max_age_days_overrides_both_states() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("history.db")).unwrap());
        let scope = Scope::Topic("override".into());
        store
            .insert_batch(&[
                row_with_age(scope.clone(), "age-4d", 4, None),
                row_with_age(scope.clone(), "age-1d", 1, None),
            ])
            .unwrap();

        let config = HistoryConfig {
            max_age_days: 2,
            ..HistoryConfig::daemon_default()
        };
        let rules = Arc::new(config.validate().unwrap());
        let counters = HistoryCounters::default();
        let pins = QuarantinePinSlot::default();
        let fixed = Arc::new(FixedPresence::new(true));
        let presence = ReaderPresenceSlot::default();
        presence.install(Arc::clone(&fixed) as Arc<dyn ReaderPresence>);
        let mut last_age = None;

        reaper::run_pass(
            &store,
            &config.retention_policy(),
            config.age_limits(),
            &rules,
            &counters,
            &pins,
            &presence,
            &mut last_age,
        )
        .await;
        assert_eq!(last_age, Some(2));
        assert_eq!(remaining_bodies(&store, &scope), vec!["age-1d"]);

        store
            .insert(&row_with_age(scope.clone(), "age-3d", 3, None))
            .unwrap();
        fixed.set(false);
        reaper::run_pass(
            &store,
            &config.retention_policy(),
            config.age_limits(),
            &rules,
            &counters,
            &pins,
            &presence,
            &mut last_age,
        )
        .await;
        assert_eq!(last_age, Some(2));
        assert_eq!(remaining_bodies(&store, &scope), vec!["age-1d"]);
    }

    #[tokio::test]
    async fn reader_age_zero_disables_for_that_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("history.db")).unwrap());
        let scope = Scope::Topic("zero".into());
        store
            .insert(&row_with_age(scope.clone(), "age-120d", 120, None))
            .unwrap();

        // reader_max_age_days = 0 disables when reader is present.
        let config = HistoryConfig {
            reader_max_age_days: 0,
            no_reader_max_age_days: 7,
            ..HistoryConfig::daemon_default()
        };
        let rules = Arc::new(config.validate().unwrap());
        let counters = HistoryCounters::default();
        let pins = QuarantinePinSlot::default();
        let fixed = Arc::new(FixedPresence::new(true));
        let presence = ReaderPresenceSlot::default();
        presence.install(Arc::clone(&fixed) as Arc<dyn ReaderPresence>);
        let mut last_age = None;

        reaper::run_pass(
            &store,
            &config.retention_policy(),
            config.age_limits(),
            &rules,
            &counters,
            &pins,
            &presence,
            &mut last_age,
        )
        .await;
        assert_eq!(last_age, Some(0));
        assert_eq!(remaining_bodies(&store, &scope), vec!["age-120d"]);

        // Switching to no-reader applies 7d.
        fixed.set(false);
        reaper::run_pass(
            &store,
            &config.retention_policy(),
            config.age_limits(),
            &rules,
            &counters,
            &pins,
            &presence,
            &mut last_age,
        )
        .await;
        assert_eq!(last_age, Some(7));
        assert!(remaining_bodies(&store, &scope).is_empty());

        // no_reader_max_age_days = 0 disables when no reader is present.
        store
            .insert(&row_with_age(scope.clone(), "age-30d", 30, None))
            .unwrap();
        let config_no_reader_off = HistoryConfig {
            reader_max_age_days: 90,
            no_reader_max_age_days: 0,
            ..HistoryConfig::daemon_default()
        };
        let rules_off = Arc::new(config_no_reader_off.validate().unwrap());
        reaper::run_pass(
            &store,
            &config_no_reader_off.retention_policy(),
            config_no_reader_off.age_limits(),
            &rules_off,
            &counters,
            &pins,
            &presence,
            &mut last_age,
        )
        .await;
        assert_eq!(last_age, Some(0));
        assert_eq!(remaining_bodies(&store, &scope), vec!["age-30d"]);
    }

    #[tokio::test]
    async fn reader_age_pinned_scope_is_exempt() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("history.db")).unwrap());
        let pinned_scope = Scope::Group("pinned".into());
        let free_scope = Scope::Group("free".into());
        store
            .insert_batch(&[
                row_with_age(pinned_scope.clone(), "pinned-30d", 30, None),
                row_with_age(free_scope.clone(), "free-30d", 30, None),
            ])
            .unwrap();

        let config = HistoryConfig::daemon_default();
        let rules = Arc::new(config.validate().unwrap());
        let counters = HistoryCounters::default();
        let pins = QuarantinePinSlot::default();
        pins.install(Arc::new(DPins(std::sync::Mutex::new(vec![
            "group:pinned".into()
        ]))));
        let presence = ReaderPresenceSlot::default();
        presence.install(Arc::new(FixedPresence::new(false)));
        let mut last_age = None;

        reaper::run_pass(
            &store,
            &config.retention_policy(),
            config.age_limits(),
            &rules,
            &counters,
            &pins,
            &presence,
            &mut last_age,
        )
        .await;

        assert_eq!(last_age, Some(7));
        assert_eq!(remaining_bodies(&store, &pinned_scope), vec!["pinned-30d"]);
        assert!(remaining_bodies(&store, &free_scope).is_empty());
    }

    #[tokio::test]
    async fn reader_age_no_slot_installed_uses_reader_window() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("history.db")).unwrap());
        let scope = Scope::Topic("no-slot".into());
        store
            .insert_batch(&[
                row_with_age(scope.clone(), "age-91d", 91, None),
                row_with_age(scope.clone(), "age-8d", 8, None),
            ])
            .unwrap();

        let config = HistoryConfig::daemon_default();
        let rules = Arc::new(config.validate().unwrap());
        let counters = HistoryCounters::default();
        let pins = QuarantinePinSlot::default();
        let presence = ReaderPresenceSlot::default();
        let mut last_age = None;

        reaper::run_pass(
            &store,
            &config.retention_policy(),
            config.age_limits(),
            &rules,
            &counters,
            &pins,
            &presence,
            &mut last_age,
        )
        .await;

        assert_eq!(last_age, Some(90));
        assert_eq!(remaining_bodies(&store, &scope), vec!["age-8d"]);
    }

    #[test]
    fn reader_age_library_default_is_zero_zero_and_validates_overflow() {
        let lib = HistoryConfig::default();
        assert_eq!(lib.max_age_days, 0);
        assert_eq!(lib.reader_max_age_days, 0);
        assert_eq!(lib.no_reader_max_age_days, 0);
        assert_eq!(lib.effective_max_age_days(true), 0);
        assert_eq!(lib.effective_max_age_days(false), 0);

        let daemon = HistoryConfig::daemon_default();
        assert_eq!(daemon.reader_max_age_days, 90);
        assert_eq!(daemon.no_reader_max_age_days, 7);
        assert_eq!(daemon.effective_max_age_days(true), 90);
        assert_eq!(daemon.effective_max_age_days(false), 7);

        let overflow_days = 106_751_991_168_u64;
        for (field, cfg) in [
            (
                "max_age_days",
                HistoryConfig {
                    max_age_days: overflow_days,
                    ..HistoryConfig::default()
                },
            ),
            (
                "reader_max_age_days",
                HistoryConfig {
                    reader_max_age_days: overflow_days,
                    ..HistoryConfig::default()
                },
            ),
            (
                "no_reader_max_age_days",
                HistoryConfig {
                    no_reader_max_age_days: overflow_days,
                    ..HistoryConfig::default()
                },
            ),
        ] {
            let err = cfg.validate().unwrap_err();
            match err {
                HistoryError::InvalidConfig(msg) => {
                    assert!(msg.contains(field) && msg.contains("overflows"), "{msg}");
                }
                other => panic!("expected InvalidConfig for {field}, got {other:?}"),
            }
        }
    }
}
