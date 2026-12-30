//! Local requests queue for verified non-trusted inbound DMs (`dm_requests.db`).
//!
//! Stored separately from `history.db` (`0600`, WAL, `synchronous = FULL`) so
//! `history.db` stays at schema v4 and unaccepted stranger payloads never enter
//! DM history, granted DM events, webhooks, rider inboxes, or harness wake
//! (metadata + bounded preview notices are pushed as `direct.request` events
//! on owner SSE/WS streams).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use tokio::sync::broadcast;

use crate::dm::DmDurableBindingDigest;
use crate::identity::{AgentId, MachineId};

/// Pre-decrypt stranger DM rate limit: per-sender refill (tokens/min).
pub const STRANGER_DM_PER_SENDER_PER_MIN: f64 = 10.0;
/// Pre-decrypt stranger DM rate limit: per-sender burst capacity.
pub const STRANGER_DM_PER_SENDER_BURST: f64 = 5.0;
/// Pre-decrypt stranger DM rate limit: global refill (tokens/min).
pub const STRANGER_DM_GLOBAL_PER_MIN: f64 = 120.0;
/// Pre-decrypt stranger DM rate limit: global burst capacity.
pub const STRANGER_DM_GLOBAL_BURST: f64 = 30.0;
/// Bounded LRU capacity for per-sender token buckets.
pub const STRANGER_RATE_LIMIT_MAX_SENDERS: usize = 4_096;

/// Stranger typed ShareGrant rate limit: per-sender refill (tokens/min).
pub const STRANGER_GRANT_PER_SENDER_PER_MIN: f64 = 8.0;
/// Stranger typed ShareGrant rate limit: per-sender burst capacity.
pub const STRANGER_GRANT_PER_SENDER_BURST: f64 = 4.0;
/// Stranger typed ShareGrant rate limit: global refill (tokens/min).
pub const STRANGER_GRANT_GLOBAL_PER_MIN: f64 = 64.0;
/// Stranger typed ShareGrant rate limit: global burst capacity.
pub const STRANGER_GRANT_GLOBAL_BURST: f64 = 16.0;

/// Pre-dispatch stranger plumbing rate limit: per-sender refill (tokens/min).
pub const STRANGER_PLUMBING_PER_SENDER_PER_MIN: f64 = 120.0;
/// Pre-dispatch stranger plumbing rate limit: per-sender burst capacity.
pub const STRANGER_PLUMBING_PER_SENDER_BURST: f64 = 64.0;
/// Pre-dispatch stranger plumbing rate limit: global refill (tokens/min).
pub const STRANGER_PLUMBING_GLOBAL_PER_MIN: f64 = 600.0;
/// Pre-dispatch stranger plumbing rate limit: global burst capacity.
pub const STRANGER_PLUMBING_GLOBAL_BURST: f64 = 256.0;

/// Pre-dispatch verified file-continuation rate limit: per-sender refill (tokens/sec).
pub const STRANGER_FILE_CONTINUATION_PER_SENDER_PER_SEC: f64 = 2_000.0;
/// Pre-dispatch verified file-continuation rate limit: per-sender burst capacity.
pub const STRANGER_FILE_CONTINUATION_PER_SENDER_BURST: f64 = 256.0;
/// Pre-dispatch verified file-continuation rate limit: global refill (tokens/sec).
pub const STRANGER_FILE_CONTINUATION_GLOBAL_PER_SEC: f64 = 4_000.0;
/// Pre-dispatch verified file-continuation rate limit: global burst capacity.
pub const STRANGER_FILE_CONTINUATION_GLOBAL_BURST: f64 = 512.0;

/// Configuration for [`DualTokenBucketLimiter`].
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    pub per_sender_per_sec: f64,
    pub per_sender_burst: f64,
    pub global_per_sec: f64,
    pub global_burst: f64,
    pub max_senders: usize,
}

impl RateLimitConfig {
    /// Production defaults for the pre-decrypt stranger DM gate.
    #[must_use]
    pub const fn stranger_dm_default() -> Self {
        Self {
            per_sender_per_sec: STRANGER_DM_PER_SENDER_PER_MIN / 60.0,
            per_sender_burst: STRANGER_DM_PER_SENDER_BURST,
            global_per_sec: STRANGER_DM_GLOBAL_PER_MIN / 60.0,
            global_burst: STRANGER_DM_GLOBAL_BURST,
            max_senders: STRANGER_RATE_LIMIT_MAX_SENDERS,
        }
    }

    /// Production defaults for the stranger typed `ShareGrant` gate.
    #[must_use]
    pub const fn stranger_share_grant_default() -> Self {
        Self {
            per_sender_per_sec: STRANGER_GRANT_PER_SENDER_PER_MIN / 60.0,
            per_sender_burst: STRANGER_GRANT_PER_SENDER_BURST,
            global_per_sec: STRANGER_GRANT_GLOBAL_PER_MIN / 60.0,
            global_burst: STRANGER_GRANT_GLOBAL_BURST,
            max_senders: STRANGER_RATE_LIMIT_MAX_SENDERS,
        }
    }

    /// Production defaults for the pre-dispatch stranger plumbing gate.
    #[must_use]
    pub const fn stranger_plumbing_default() -> Self {
        Self {
            per_sender_per_sec: STRANGER_PLUMBING_PER_SENDER_PER_MIN / 60.0,
            per_sender_burst: STRANGER_PLUMBING_PER_SENDER_BURST,
            global_per_sec: STRANGER_PLUMBING_GLOBAL_PER_MIN / 60.0,
            global_burst: STRANGER_PLUMBING_GLOBAL_BURST,
            max_senders: STRANGER_RATE_LIMIT_MAX_SENDERS,
        }
    }

    /// Production defaults for the pre-dispatch verified file-continuation gate.
    #[must_use]
    pub const fn stranger_file_continuation_default() -> Self {
        Self {
            per_sender_per_sec: STRANGER_FILE_CONTINUATION_PER_SENDER_PER_SEC,
            per_sender_burst: STRANGER_FILE_CONTINUATION_PER_SENDER_BURST,
            global_per_sec: STRANGER_FILE_CONTINUATION_GLOBAL_PER_SEC,
            global_burst: STRANGER_FILE_CONTINUATION_GLOBAL_BURST,
            max_senders: STRANGER_RATE_LIMIT_MAX_SENDERS,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

impl Bucket {
    fn new(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            last_refill: now,
        }
    }

    fn refill(&mut self, rate_per_sec: f64, burst: f64, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * rate_per_sec).min(burst);
            self.last_refill = now;
        }
    }
}

struct SenderEntry {
    bucket: Bucket,
    lru_seq: u64,
}

struct LimiterInner {
    global: Bucket,
    senders: HashMap<AgentId, SenderEntry>,
    lru_order: BTreeMap<u64, AgentId>,
    next_seq: u64,
}

/// Per-sender + global token-bucket rate limiter with O(log N) bounded LRU
/// sender tracking.
///
/// Checks both buckets before consuming a token from either, so a rate-limited
/// sender cannot drain the global budget and a saturated global bucket does not
/// penalize an individual sender's bucket.
pub struct DualTokenBucketLimiter {
    config: RateLimitConfig,
    inner: Mutex<LimiterInner>,
}

impl std::fmt::Debug for DualTokenBucketLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DualTokenBucketLimiter")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Return the current monotonic instant, using Tokio's virtual clock when
/// running inside a Tokio runtime (so `tokio::time::pause()` advances refills
/// deterministically in W3-H and unit tests).
fn monotonic_now() -> Instant {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::time::Instant::now().into_std()
    } else {
        Instant::now()
    }
}

impl DualTokenBucketLimiter {
    /// Create a new limiter with the given configuration.
    #[must_use]
    pub fn new(config: RateLimitConfig) -> Self {
        let now = monotonic_now();
        Self {
            config,
            inner: Mutex::new(LimiterInner {
                global: Bucket::new(config.global_burst, now),
                senders: HashMap::new(),
                lru_order: BTreeMap::new(),
                next_seq: 0,
            }),
        }
    }

    /// Create a limiter with production stranger-DM defaults.
    #[must_use]
    pub fn stranger_dm_default() -> Self {
        Self::new(RateLimitConfig::stranger_dm_default())
    }

    /// Create a limiter with production stranger-ShareGrant defaults.
    #[must_use]
    pub fn stranger_share_grant_default() -> Self {
        Self::new(RateLimitConfig::stranger_share_grant_default())
    }

    /// Create a limiter with production stranger-plumbing defaults.
    #[must_use]
    pub fn stranger_plumbing_default() -> Self {
        Self::new(RateLimitConfig::stranger_plumbing_default())
    }

    /// Create a limiter with production verified file-continuation defaults.
    #[must_use]
    pub fn stranger_file_continuation_default() -> Self {
        Self::new(RateLimitConfig::stranger_file_continuation_default())
    }

    /// Attempt to admit one frame from `sender` at the current monotonic instant.
    #[must_use]
    pub fn check_and_consume(&self, sender: AgentId) -> bool {
        self.check_and_consume_at(sender, monotonic_now())
    }

    /// Attempt to admit one frame from `sender` at explicit `now` (test seam).
    #[must_use]
    pub fn check_and_consume_at(&self, sender: AgentId, now: Instant) -> bool {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner
            .global
            .refill(self.config.global_per_sec, self.config.global_burst, now);

        let max_senders = self.config.max_senders.max(1);
        if !inner.senders.contains_key(&sender) && inner.senders.len() >= max_senders {
            if let Some((oldest_seq, oldest_agent)) =
                inner.lru_order.iter().next().map(|(&seq, &id)| (seq, id))
            {
                inner.lru_order.remove(&oldest_seq);
                inner.senders.remove(&oldest_agent);
            }
        }

        let seq = inner.next_seq;
        inner.next_seq = inner.next_seq.wrapping_add(1);
        if let Some(entry) = inner.senders.get_mut(&sender) {
            let old_seq = entry.lru_seq;
            entry.lru_seq = seq;
            entry.bucket.refill(
                self.config.per_sender_per_sec,
                self.config.per_sender_burst,
                now,
            );
            inner.lru_order.remove(&old_seq);
            inner.lru_order.insert(seq, sender);
        } else {
            inner.senders.insert(
                sender,
                SenderEntry {
                    bucket: Bucket::new(self.config.per_sender_burst, now),
                    lru_seq: seq,
                },
            );
            inner.lru_order.insert(seq, sender);
        }

        let sender_has_token = inner
            .senders
            .get(&sender)
            .is_some_and(|entry| entry.bucket.tokens >= 1.0);
        if !sender_has_token || inner.global.tokens < 1.0 {
            return false;
        }
        inner.global.tokens -= 1.0;
        if let Some(entry) = inner.senders.get_mut(&sender) {
            entry.bucket.tokens -= 1.0;
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn tracked_senders_for_test(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .senders
            .len()
    }
}

/// SQLite filename under `<data_dir>/`.
pub const DM_REQUESTS_DB_FILE: &str = "dm_requests.db";
/// Maximum total pending requests retained across all senders and owners.
pub const MAX_TOTAL_REQUESTS: usize = 512;
/// Maximum pending requests retained per sender agent (drop-oldest within cap).
pub const MAX_PER_SENDER_REQUESTS: usize = 16;
/// Maximum pending requests retained per verified sender owner (`UserId`).
pub const MAX_PER_OWNER_REQUESTS: usize = 64;
/// Maximum application payload size admitted into the requests queue (64 KiB).
pub const MAX_REQUEST_PAYLOAD_BYTES: usize = 64 * 1024;
/// Maximum payload a gossip DM may place in the requests queue (48 KiB).
///
/// A non-accepted sender does not get the raised [`crate::dm::MAX_PAYLOAD_BYTES`].
pub const MAX_GOSSIP_REQUEST_PAYLOAD_BYTES: usize = crate::dm::BASELINE_MAX_PAYLOAD_BYTES;
/// Pending request lifetime: 7 days in milliseconds.
pub const REQUEST_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Maximum owed late ACKs retained (oldest dropped first).
pub(crate) const MAX_OWED_LATE_ACKS: usize = 1_024;
/// Maximum owed late ACKs retained per sender agent (oldest dropped first).
pub(crate) const MAX_OWED_LATE_ACKS_PER_SENDER: usize = 64;
/// Maximum UTF-8 byte length for the summary preview returned by `GET /direct/requests`.
pub const PREVIEW_MAX_BYTES: usize = 256;

const SCHEMA_SQL: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
CREATE TABLE IF NOT EXISTS dm_requests (
    id TEXT PRIMARY KEY NOT NULL,
    request_id BLOB NOT NULL,
    sender_agent_id TEXT NOT NULL,
    sender_machine_id TEXT NOT NULL,
    sender_user_id TEXT NOT NULL,
    origin_authenticated INTEGER NOT NULL,
    sender_pubkey BLOB NOT NULL,
    payload BLOB NOT NULL,
    content_type TEXT NOT NULL,
    received_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    protocol_version INTEGER NOT NULL,
    UNIQUE (sender_agent_id, request_id)
);
CREATE INDEX IF NOT EXISTS idx_dm_requests_sender
    ON dm_requests (sender_agent_id, received_at_ms);
CREATE INDEX IF NOT EXISTS idx_dm_requests_owner
    ON dm_requests (sender_user_id, received_at_ms);
CREATE INDEX IF NOT EXISTS idx_dm_requests_expires
    ON dm_requests (expires_at_ms);
CREATE TABLE IF NOT EXISTS owed_late_acks (
    sender_agent_id TEXT NOT NULL,
    request_id BLOB NOT NULL,
    sender_machine_id TEXT NOT NULL,
    protocol_version INTEGER NOT NULL,
    binding BLOB NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    connected_publishes INTEGER NOT NULL DEFAULT 0,
    last_attempt_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (sender_agent_id, request_id)
);
CREATE INDEX IF NOT EXISTS idx_owed_late_acks_machine
    ON owed_late_acks (sender_machine_id);
";

/// Input payload for inserting a pending DM request.
#[derive(Debug, Clone)]
pub struct NewDmRequest {
    pub request_id: [u8; 16],
    pub sender_agent_id: String,
    pub sender_machine_id: String,
    pub sender_user_id: String,
    pub origin_authenticated: bool,
    pub sender_pubkey: Vec<u8>,
    pub payload: Vec<u8>,
    pub content_type: String,
    pub received_at_ms: u64,
    pub protocol_version: u16,
}

/// Full stored row in `dm_requests.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmRequestEntry {
    pub id: String,
    pub request_id: [u8; 16],
    pub sender_agent_id: String,
    pub sender_machine_id: String,
    pub sender_user_id: String,
    pub origin_authenticated: bool,
    pub sender_pubkey: Vec<u8>,
    pub payload: Vec<u8>,
    pub content_type: String,
    pub received_at_ms: u64,
    pub expires_at_ms: u64,
    pub protocol_version: u16,
}

/// A late `Accepted` ACK owed to the sender of an approved request. The wire
/// has no receipt for an ACK, so the row stays until it expires, or until
/// enough publications went out over a live connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwedLateAck {
    pub(crate) sender_agent_id: AgentId,
    pub(crate) sender_machine_id: MachineId,
    pub(crate) request_id: [u8; 16],
    pub(crate) protocol_version: u16,
    pub(crate) binding: DmDurableBindingDigest,
    pub(crate) expires_at_ms: u64,
    pub(crate) attempts: u32,
    pub(crate) connected_publishes: u32,
    pub(crate) last_attempt_ms: u64,
}

/// Whose owed late ACKs to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwedAckPeer {
    Agent(AgentId),
    Machine(MachineId),
}

/// A wake that came inside a sender's retry delay, held for the next tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeferredOwedAck {
    pub(crate) due_ms: u64,
    pub(crate) reconnected: bool,
}

/// Metadata + bounded UTF-8 preview returned by `GET /direct/requests`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmRequestSummary {
    pub id: String,
    pub request_id: String,
    pub sender_agent_id: String,
    pub sender_machine_id: String,
    pub sender_user_id: String,
    pub origin_authenticated: bool,
    pub content_type: String,
    pub payload_bytes: usize,
    pub preview: Option<String>,
    pub received_at_ms: u64,
    pub expires_at_ms: u64,
    pub protocol_version: u16,
}

impl Serialize for DmRequestSummary {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self {
            id,
            request_id,
            sender_agent_id,
            sender_machine_id,
            sender_user_id,
            origin_authenticated,
            content_type,
            payload_bytes,
            preview,
            received_at_ms,
            expires_at_ms,
            protocol_version,
        } = self;

        #[derive(Serialize)]
        struct View<'a> {
            id: &'a str,
            request_id: &'a str,
            sender_agent_id: &'a str,
            sender_machine_id: &'a str,
            sender_user_id: &'a str,
            origin_authenticated: bool,
            content_type: &'a str,
            payload_bytes: usize,
            preview: &'a Option<String>,
            received_at_ms: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            received_at_utc: Option<String>,
            expires_at_ms: u64,
            protocol_version: u16,
        }
        View {
            id,
            request_id,
            sender_agent_id,
            sender_machine_id,
            sender_user_id,
            origin_authenticated: *origin_authenticated,
            content_type,
            payload_bytes: *payload_bytes,
            preview,
            received_at_ms: *received_at_ms,
            received_at_utc: x0x_api::timestamp::try_format_utc_rfc3339_ms(*received_at_ms),
            expires_at_ms: *expires_at_ms,
            protocol_version: *protocol_version,
        }
        .serialize(serializer)
    }
}

impl DmRequestEntry {
    #[must_use]
    pub fn to_summary(&self) -> DmRequestSummary {
        DmRequestSummary {
            id: self.id.clone(),
            request_id: hex::encode(self.request_id),
            sender_agent_id: self.sender_agent_id.clone(),
            sender_machine_id: self.sender_machine_id.clone(),
            sender_user_id: self.sender_user_id.clone(),
            origin_authenticated: self.origin_authenticated,
            content_type: self.content_type.clone(),
            payload_bytes: self.payload.len(),
            preview: request_preview(&self.payload),
            received_at_ms: self.received_at_ms,
            expires_at_ms: self.expires_at_ms,
            protocol_version: self.protocol_version,
        }
    }
}

/// Summaries reach browser session tokens, so an `a2a/1` envelope gets no
/// preview.
fn request_preview(payload: &[u8]) -> Option<String> {
    if crate::history::classify::is_a2a_dm_payload(payload) {
        return None;
    }
    utf8_preview(payload, PREVIEW_MAX_BYTES)
}

fn utf8_preview(payload: &[u8], max_bytes: usize) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    if text.len() <= max_bytes {
        return Some(text.to_string());
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    Some(text[..end].to_string())
}

/// Outcome of attempting to persist a pending request into `dm_requests.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// Newly committed row id (32-char lowercase hex).
    Inserted(String),
    /// Existing row id matching `(sender_agent_id, request_id)`.
    Duplicate(String),
    /// Per-owner (64) or global (512) cap reached; dropped silently.
    DroppedAtCap,
    /// Payload exceeded [`MAX_REQUEST_PAYLOAD_BYTES`]; caller refuses.
    PayloadTooLarge,
}

/// Persistent SQLite store for pending inbound DM requests.
pub struct DmRequestsStore {
    conn: Mutex<Connection>,
    inserted_tx: broadcast::Sender<DmRequestSummary>,
    /// Rows in `owed_late_acks`, so a wake with nothing owed runs no query.
    owed_count: AtomicUsize,
    owed_deferred: Mutex<HashMap<AgentId, DeferredOwedAck>>,
    #[cfg(test)]
    fail_writes: AtomicBool,
}

impl std::fmt::Debug for DmRequestsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmRequestsStore").finish_non_exhaustive()
    }
}

impl DmRequestsStore {
    /// Open or create `<path>` (`0600` on Unix) with WAL + `synchronous = FULL`.
    ///
    /// # Errors
    /// Returns a human-readable error if the directory, file, or schema fails.
    pub fn open(path: &Path) -> Result<Self, String> {
        crate::secret_file::prepare_sqlite_secret_file(path)
            .map_err(|e| format!("create dm_requests {}: {e}", path.display()))?;
        let conn = Connection::open(path)
            .map_err(|e| format!("open dm_requests.db {}: {e}", path.display()))?;
        crate::secret_file::tighten_sqlite_sidecars(path);
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("init dm_requests.db schema: {e}"))?;
        crate::secret_file::tighten_sqlite_sidecars(path);
        let (inserted_tx, _) = broadcast::channel(256);
        let owed_count = query_count(&conn, "SELECT COUNT(*) FROM owed_late_acks", [])?;
        Ok(Self {
            conn: Mutex::new(conn),
            inserted_tx,
            owed_count: AtomicUsize::new(owed_count),
            owed_deferred: Mutex::new(HashMap::new()),
            #[cfg(test)]
            fail_writes: AtomicBool::new(false),
        })
    }

    /// Open an in-memory SQLite store (for tests and ephemeral embeds).
    ///
    /// # Errors
    /// Returns a human-readable error if SQLite initialization fails.
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|e| format!("open in-memory dm_requests.db: {e}"))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("init in-memory dm_requests schema: {e}"))?;
        let (inserted_tx, _) = broadcast::channel(256);
        let owed_count = query_count(&conn, "SELECT COUNT(*) FROM owed_late_acks", [])?;
        Ok(Self {
            conn: Mutex::new(conn),
            inserted_tx,
            owed_count: AtomicUsize::new(owed_count),
            owed_deferred: Mutex::new(HashMap::new()),
            #[cfg(test)]
            fail_writes: AtomicBool::new(false),
        })
    }

    /// Subscribe to live notifications of newly inserted DM requests.
    ///
    /// Events are sent only after the SQLite transaction commits. Duplicate,
    /// oversized, or cap-dropped requests never emit.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<DmRequestSummary> {
        self.inserted_tx.subscribe()
    }

    /// Test seam: force subsequent `enqueue` writes to return an error before
    /// committing, to verify ACK withholding and dedupe ordering.
    #[cfg(test)]
    pub fn set_fail_writes_for_test(&self, fail: bool) {
        self.fail_writes.store(fail, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub fn notify_inserted_for_test(&self, summary: DmRequestSummary) {
        let _ = self.inserted_tx.send(summary);
    }

    /// Persist a pending DM request inside an atomic transaction.
    ///
    /// - Sweeps expired rows first.
    /// - Rejects payloads larger than [`MAX_REQUEST_PAYLOAD_BYTES`].
    /// - Deduplicates by `(sender_agent_id, request_id)`.
    /// - Enforces [`MAX_PER_SENDER_REQUESTS`] by dropping the sender's oldest
    ///   row(s) before inserting.
    /// - Enforces [`MAX_PER_OWNER_REQUESTS`] and [`MAX_TOTAL_REQUESTS`] by
    ///   dropping silently (`EnqueueOutcome::DroppedAtCap`).
    ///
    /// # Errors
    /// Returns an error if the SQLite transaction fails to commit.
    pub fn enqueue(&self, req: NewDmRequest, now_ms: u64) -> Result<EnqueueOutcome, String> {
        if req.payload.len() > MAX_REQUEST_PAYLOAD_BYTES {
            return Ok(EnqueueOutcome::PayloadTooLarge);
        }
        #[cfg(test)]
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err("simulated dm_requests.db write failure".to_string());
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("begin dm_requests tx: {e}"))?;

        let now_i64 = u64_to_i64(now_ms);
        tx.execute(
            "DELETE FROM dm_requests WHERE expires_at_ms <= ?1",
            params![now_i64],
        )
        .map_err(|e| format!("sweep expired dm_requests: {e}"))?;

        if let Some(existing_id) = tx
            .query_row(
                "SELECT id FROM dm_requests WHERE sender_agent_id = ?1 AND request_id = ?2",
                params![req.sender_agent_id, req.request_id.as_slice()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| format!("lookup duplicate dm_request: {e}"))?
        {
            tx.commit()
                .map_err(|e| format!("commit duplicate dm_request tx: {e}"))?;
            return Ok(EnqueueOutcome::Duplicate(existing_id));
        }

        let sender_count: usize = query_count(
            &tx,
            "SELECT COUNT(*) FROM dm_requests WHERE sender_agent_id = ?1",
            params![req.sender_agent_id],
        )?;
        if sender_count >= MAX_PER_SENDER_REQUESTS {
            let to_drop = sender_count - MAX_PER_SENDER_REQUESTS + 1;
            tx.execute(
                "DELETE FROM dm_requests WHERE id IN (
                    SELECT id FROM dm_requests
                    WHERE sender_agent_id = ?1
                    ORDER BY received_at_ms ASC, rowid ASC
                    LIMIT ?2
                )",
                params![req.sender_agent_id, u64_to_i64(to_drop as u64)],
            )
            .map_err(|e| format!("evict oldest sender dm_request: {e}"))?;
        }

        let owner_count: usize = query_count(
            &tx,
            "SELECT COUNT(*) FROM dm_requests WHERE sender_user_id = ?1",
            params![req.sender_user_id],
        )?;
        if owner_count >= MAX_PER_OWNER_REQUESTS {
            tx.commit()
                .map_err(|e| format!("commit owner-cap dm_request tx: {e}"))?;
            return Ok(EnqueueOutcome::DroppedAtCap);
        }

        let total_count: usize = query_count(&tx, "SELECT COUNT(*) FROM dm_requests", [])?;
        if total_count >= MAX_TOTAL_REQUESTS {
            // Prevent queue starvation by throwaway owners filling the global
            // cap: evict the oldest row of the owner holding strictly more rows
            // than the incoming owner. If no owner holds more, drop silently.
            let largest_owner: Option<(String, usize)> = tx
                .query_row(
                    "SELECT sender_user_id, COUNT(*) AS cnt
                     FROM dm_requests
                     GROUP BY sender_user_id
                     ORDER BY cnt DESC, MIN(received_at_ms) ASC, MIN(rowid) ASC
                     LIMIT 1",
                    [],
                    |row| {
                        let owner: String = row.get(0)?;
                        let cnt: i64 = row.get(1)?;
                        Ok((owner, usize::try_from(cnt).unwrap_or(0)))
                    },
                )
                .optional()
                .map_err(|e| format!("query largest dm_requests owner: {e}"))?;
            match largest_owner {
                Some((evict_owner, max_cnt)) if max_cnt > owner_count => {
                    tx.execute(
                        "DELETE FROM dm_requests WHERE id IN (
                            SELECT id FROM dm_requests
                            WHERE sender_user_id = ?1
                            ORDER BY received_at_ms ASC, rowid ASC
                            LIMIT 1
                        )",
                        params![evict_owner],
                    )
                    .map_err(|e| format!("evict oldest row of largest dm_requests owner: {e}"))?;
                }
                _ => {
                    tx.commit()
                        .map_err(|e| format!("commit global-cap dm_request tx: {e}"))?;
                    return Ok(EnqueueOutcome::DroppedAtCap);
                }
            }
        }

        let id = random_request_row_id();
        let received_at_ms = req.received_at_ms;
        let expires_at_ms = received_at_ms.saturating_add(REQUEST_TTL_MS);
        tx.execute(
            "INSERT INTO dm_requests (
                id, request_id, sender_agent_id, sender_machine_id, sender_user_id,
                origin_authenticated, sender_pubkey, payload, content_type,
                received_at_ms, expires_at_ms, protocol_version
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                &id,
                req.request_id.as_slice(),
                &req.sender_agent_id,
                &req.sender_machine_id,
                &req.sender_user_id,
                i64::from(req.origin_authenticated),
                &req.sender_pubkey,
                &req.payload,
                &req.content_type,
                u64_to_i64(received_at_ms),
                u64_to_i64(expires_at_ms),
                i64::from(req.protocol_version),
            ],
        )
        .map_err(|e| format!("insert dm_request: {e}"))?;

        tx.commit()
            .map_err(|e| format!("commit dm_request tx: {e}"))?;
        let summary = DmRequestSummary {
            id: id.clone(),
            request_id: hex::encode(req.request_id),
            sender_agent_id: req.sender_agent_id,
            sender_machine_id: req.sender_machine_id,
            sender_user_id: req.sender_user_id,
            origin_authenticated: req.origin_authenticated,
            content_type: req.content_type,
            payload_bytes: req.payload.len(),
            preview: request_preview(&req.payload),
            received_at_ms,
            expires_at_ms,
            protocol_version: req.protocol_version,
        };
        let _ = self.inserted_tx.send(summary);
        Ok(EnqueueOutcome::Inserted(id))
    }

    /// Async wrapper running [`Self::enqueue`] on a blocking worker thread.
    ///
    /// # Errors
    /// Propagates SQLite or blocking-task join errors.
    pub async fn enqueue_async(
        self: &Arc<Self>,
        req: NewDmRequest,
        now_ms: u64,
    ) -> Result<EnqueueOutcome, String> {
        let store = Arc::clone(self);
        crate::history::run_blocking(move || store.enqueue(req, now_ms))
            .await
            .map_err(|e| format!("dm_requests enqueue join failed: {e}"))?
    }

    /// Sweep expired rows and return pending requests matching optional filters
    /// (newest first, bounded by `limit`).
    ///
    /// # Errors
    /// Returns an error if the SQLite query fails.
    pub fn list(
        &self,
        sender_agent_id: Option<&str>,
        sender_user_id: Option<&str>,
        limit: usize,
        now_ms: u64,
    ) -> Result<Vec<DmRequestEntry>, String> {
        let clamped_limit = limit.min(MAX_TOTAL_REQUESTS);
        let conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        let now_i64 = u64_to_i64(now_ms);
        let _ = conn.execute(
            "DELETE FROM dm_requests WHERE expires_at_ms <= ?1",
            params![now_i64],
        );
        let mut stmt = conn
            .prepare_cached(
                "SELECT id, request_id, sender_agent_id, sender_machine_id, sender_user_id,
                        origin_authenticated, sender_pubkey, payload, content_type,
                        received_at_ms, expires_at_ms, protocol_version
                 FROM dm_requests
                 WHERE (?1 IS NULL OR sender_agent_id = ?1)
                   AND (?2 IS NULL OR sender_user_id = ?2)
                 ORDER BY received_at_ms DESC, rowid DESC
                 LIMIT ?3",
            )
            .map_err(|e| format!("prepare list dm_requests: {e}"))?;
        let rows = stmt
            .query_map(
                params![
                    sender_agent_id,
                    sender_user_id,
                    u64_to_i64(clamped_limit as u64)
                ],
                row_to_entry,
            )
            .map_err(|e| format!("query list dm_requests: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("decode dm_request row: {e}"))?);
        }
        Ok(out)
    }

    /// Fetch one non-expired request by row `id`.
    ///
    /// # Errors
    /// Returns an error if the SQLite query fails.
    pub fn get(&self, id: &str, now_ms: u64) -> Result<Option<DmRequestEntry>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        let now_i64 = u64_to_i64(now_ms);
        let _ = conn.execute(
            "DELETE FROM dm_requests WHERE expires_at_ms <= ?1",
            params![now_i64],
        );
        conn.query_row(
            "SELECT id, request_id, sender_agent_id, sender_machine_id, sender_user_id,
                    origin_authenticated, sender_pubkey, payload, content_type,
                    received_at_ms, expires_at_ms, protocol_version
             FROM dm_requests WHERE id = ?1",
            params![id],
            row_to_entry,
        )
        .optional()
        .map_err(|e| format!("get dm_request {id}: {e}"))
    }

    /// Fetch all non-expired requests from `sender_agent_id` in oldest-first
    /// order (for `accept_all_from_sender`).
    ///
    /// # Errors
    /// Returns an error if the SQLite query fails.
    pub fn list_for_sender_oldest_first(
        &self,
        sender_agent_id: &str,
        now_ms: u64,
    ) -> Result<Vec<DmRequestEntry>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        let now_i64 = u64_to_i64(now_ms);
        let _ = conn.execute(
            "DELETE FROM dm_requests WHERE expires_at_ms <= ?1",
            params![now_i64],
        );
        let mut stmt = conn
            .prepare_cached(
                "SELECT id, request_id, sender_agent_id, sender_machine_id, sender_user_id,
                        origin_authenticated, sender_pubkey, payload, content_type,
                        received_at_ms, expires_at_ms, protocol_version
                 FROM dm_requests
                 WHERE sender_agent_id = ?1
                 ORDER BY received_at_ms ASC, rowid ASC",
            )
            .map_err(|e| format!("prepare list_for_sender dm_requests: {e}"))?;
        let rows = stmt
            .query_map(params![sender_agent_id], row_to_entry)
            .map_err(|e| format!("query list_for_sender dm_requests: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("decode dm_request row: {e}"))?);
        }
        Ok(out)
    }

    /// Atomically sweep expired rows, claim, and delete one pending request by
    /// `id`. Prevents concurrent accept calls from replaying the same row twice.
    ///
    /// # Errors
    /// Returns an error if the SQLite transaction fails.
    pub fn take_by_id(&self, id: &str, now_ms: u64) -> Result<Option<DmRequestEntry>, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("begin take_by_id dm_request tx: {e}"))?;
        tx.execute(
            "DELETE FROM dm_requests WHERE expires_at_ms <= ?1",
            params![u64_to_i64(now_ms)],
        )
        .map_err(|e| format!("sweep expired dm_requests: {e}"))?;
        let existing = tx
            .query_row(
                "SELECT id, request_id, sender_agent_id, sender_machine_id, sender_user_id,
                        origin_authenticated, sender_pubkey, payload, content_type,
                        received_at_ms, expires_at_ms, protocol_version
                 FROM dm_requests WHERE id = ?1",
                params![id],
                row_to_entry,
            )
            .optional()
            .map_err(|e| format!("lookup take_by_id dm_request {id}: {e}"))?;
        if existing.is_some() {
            tx.execute("DELETE FROM dm_requests WHERE id = ?1", params![id])
                .map_err(|e| format!("delete take_by_id dm_request {id}: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("commit take_by_id dm_request tx: {e}"))?;
        Ok(existing)
    }

    /// Atomically sweep expired rows, verify `id` is still present, and claim
    /// + delete every non-expired request from that row's `sender_agent_id` in
    ///   oldest-first order. Returns `None` if `id` does not exist or expired.
    ///
    /// # Errors
    /// Returns an error if the SQLite transaction fails.
    pub fn take_for_sender_by_id(
        &self,
        id: &str,
        now_ms: u64,
    ) -> Result<Option<(DmRequestEntry, Vec<DmRequestEntry>)>, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("begin take_for_sender_by_id tx: {e}"))?;
        tx.execute(
            "DELETE FROM dm_requests WHERE expires_at_ms <= ?1",
            params![u64_to_i64(now_ms)],
        )
        .map_err(|e| format!("sweep expired dm_requests: {e}"))?;
        let Some(target) = tx
            .query_row(
                "SELECT id, request_id, sender_agent_id, sender_machine_id, sender_user_id,
                        origin_authenticated, sender_pubkey, payload, content_type,
                        received_at_ms, expires_at_ms, protocol_version
                 FROM dm_requests WHERE id = ?1",
                params![id],
                row_to_entry,
            )
            .optional()
            .map_err(|e| format!("lookup take_for_sender_by_id {id}: {e}"))?
        else {
            tx.commit()
                .map_err(|e| format!("commit missing take_for_sender_by_id tx: {e}"))?;
            return Ok(None);
        };
        let entries = {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT id, request_id, sender_agent_id, sender_machine_id, sender_user_id,
                            origin_authenticated, sender_pubkey, payload, content_type,
                            received_at_ms, expires_at_ms, protocol_version
                     FROM dm_requests
                     WHERE sender_agent_id = ?1
                     ORDER BY received_at_ms ASC, rowid ASC",
                )
                .map_err(|e| format!("prepare take_for_sender_by_id: {e}"))?;
            let rows = stmt
                .query_map(params![target.sender_agent_id], row_to_entry)
                .map_err(|e| format!("query take_for_sender_by_id: {e}"))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| format!("decode dm_request row: {e}"))?);
            }
            out
        };
        tx.execute(
            "DELETE FROM dm_requests WHERE sender_agent_id = ?1",
            params![target.sender_agent_id],
        )
        .map_err(|e| format!("delete take_for_sender_by_id: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit take_for_sender_by_id tx: {e}"))?;
        Ok(Some((target, entries)))
    }

    /// Atomically sweep expired rows, claim, and delete every non-expired
    /// request from `sender_agent_id` in oldest-first order.
    ///
    /// # Errors
    /// Returns an error if the SQLite transaction fails.
    pub fn take_for_sender(
        &self,
        sender_agent_id: &str,
        now_ms: u64,
    ) -> Result<Vec<DmRequestEntry>, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("begin take_for_sender tx: {e}"))?;
        tx.execute(
            "DELETE FROM dm_requests WHERE expires_at_ms <= ?1",
            params![u64_to_i64(now_ms)],
        )
        .map_err(|e| format!("sweep expired dm_requests: {e}"))?;
        let entries = {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT id, request_id, sender_agent_id, sender_machine_id, sender_user_id,
                            origin_authenticated, sender_pubkey, payload, content_type,
                            received_at_ms, expires_at_ms, protocol_version
                     FROM dm_requests
                     WHERE sender_agent_id = ?1
                     ORDER BY received_at_ms ASC, rowid ASC",
                )
                .map_err(|e| format!("prepare take_for_sender: {e}"))?;
            let rows = stmt
                .query_map(params![sender_agent_id], row_to_entry)
                .map_err(|e| format!("query take_for_sender: {e}"))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| format!("decode dm_request row: {e}"))?);
            }
            out
        };
        if !entries.is_empty() {
            tx.execute(
                "DELETE FROM dm_requests WHERE sender_agent_id = ?1",
                params![sender_agent_id],
            )
            .map_err(|e| format!("delete take_for_sender: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("commit take_for_sender tx: {e}"))?;
        Ok(entries)
    }

    /// Re-insert a previously claimed row verbatim (preserving `id`, timestamps,
    /// and `request_id`) when downstream commit fails so the owner can retry.
    ///
    /// # Errors
    /// Returns an error if the SQLite insert fails.
    pub fn restore(&self, entry: &DmRequestEntry) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        conn.execute(
            "INSERT OR IGNORE INTO dm_requests (
                id, request_id, sender_agent_id, sender_machine_id, sender_user_id,
                origin_authenticated, sender_pubkey, payload, content_type,
                received_at_ms, expires_at_ms, protocol_version
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                entry.id,
                entry.request_id.as_slice(),
                entry.sender_agent_id,
                entry.sender_machine_id,
                entry.sender_user_id,
                i64::from(entry.origin_authenticated),
                entry.sender_pubkey,
                entry.payload,
                entry.content_type,
                u64_to_i64(entry.received_at_ms),
                u64_to_i64(entry.expires_at_ms),
                i64::from(entry.protocol_version),
            ],
        )
        .map_err(|e| format!("restore dm_request {}: {e}", entry.id))?;
        Ok(())
    }

    /// Delete one request by `id`, returning the removed row if present.
    ///
    /// # Errors
    /// Returns an error if the SQLite transaction fails.
    pub fn delete_by_id(&self, id: &str) -> Result<Option<DmRequestEntry>, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("begin delete dm_request tx: {e}"))?;
        let existing = tx
            .query_row(
                "SELECT id, request_id, sender_agent_id, sender_machine_id, sender_user_id,
                        origin_authenticated, sender_pubkey, payload, content_type,
                        received_at_ms, expires_at_ms, protocol_version
                 FROM dm_requests WHERE id = ?1",
                params![id],
                row_to_entry,
            )
            .optional()
            .map_err(|e| format!("lookup delete dm_request {id}: {e}"))?;
        if existing.is_some() {
            tx.execute("DELETE FROM dm_requests WHERE id = ?1", params![id])
                .map_err(|e| format!("delete dm_request {id}: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("commit delete dm_request tx: {e}"))?;
        Ok(existing)
    }

    /// Delete every pending request from, and every late ACK owed to,
    /// `sender_agent_id` (used when blocking). Returns the requests removed.
    ///
    /// # Errors
    /// Returns an error if the SQLite delete fails.
    pub fn delete_for_sender(&self, sender_agent_id: &str) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        conn.execute(
            "DELETE FROM owed_late_acks WHERE sender_agent_id = ?1",
            params![sender_agent_id],
        )
        .map_err(|e| format!("delete_for_sender owed_late_acks: {e}"))?;
        self.refresh_owed_count(&conn)?;
        conn.execute(
            "DELETE FROM dm_requests WHERE sender_agent_id = ?1",
            params![sender_agent_id],
        )
        .map_err(|e| format!("delete_for_sender dm_requests: {e}"))
    }

    fn refresh_owed_count(&self, conn: &Connection) -> Result<(), String> {
        let count = query_count(conn, "SELECT COUNT(*) FROM owed_late_acks", [])?;
        self.owed_count.store(count, Ordering::Release);
        Ok(())
    }

    pub(crate) fn has_owed_late_acks(&self) -> bool {
        self.owed_count.load(Ordering::Acquire) > 0
    }

    /// Persist a late ACK owed to `ack.sender_agent_id`, dropping the oldest
    /// rows past the per-sender and total caps.
    pub(crate) fn record_owed_late_ack(
        &self,
        ack: &OwedLateAck,
        now_ms: u64,
    ) -> Result<(), String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("begin owed_late_acks tx: {e}"))?;
        let sender = hex::encode(ack.sender_agent_id.0);
        tx.execute(
            "DELETE FROM owed_late_acks WHERE expires_at_ms <= ?1",
            params![u64_to_i64(now_ms)],
        )
        .map_err(|e| format!("sweep owed_late_acks: {e}"))?;
        tx.execute(
            "INSERT OR REPLACE INTO owed_late_acks (
                sender_agent_id, request_id, sender_machine_id, protocol_version,
                binding, expires_at_ms, attempts, connected_publishes, last_attempt_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                &sender,
                ack.request_id.as_slice(),
                hex::encode(ack.sender_machine_id.0),
                i64::from(ack.protocol_version),
                ack.binding.as_bytes().as_slice(),
                u64_to_i64(ack.expires_at_ms),
                i64::from(ack.attempts),
                i64::from(ack.connected_publishes),
                u64_to_i64(ack.last_attempt_ms),
            ],
        )
        .map_err(|e| format!("insert owed_late_ack: {e}"))?;
        tx.execute(
            "DELETE FROM owed_late_acks WHERE rowid IN (
                SELECT rowid FROM owed_late_acks WHERE sender_agent_id = ?1
                ORDER BY rowid DESC LIMIT -1 OFFSET ?2)",
            params![&sender, usize_to_i64(MAX_OWED_LATE_ACKS_PER_SENDER)],
        )
        .map_err(|e| format!("cap owed_late_acks per sender: {e}"))?;
        tx.execute(
            "DELETE FROM owed_late_acks WHERE rowid IN (
                SELECT rowid FROM owed_late_acks ORDER BY rowid DESC LIMIT -1 OFFSET ?1)",
            params![usize_to_i64(MAX_OWED_LATE_ACKS)],
        )
        .map_err(|e| format!("cap owed_late_acks: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit owed_late_acks tx: {e}"))?;
        self.refresh_owed_count(&conn)
    }

    /// The unexpired late ACKs owed to `peer`, oldest first.
    pub(crate) fn owed_late_acks_for(
        &self,
        peer: OwedAckPeer,
        now_ms: u64,
    ) -> Result<Vec<OwedLateAck>, String> {
        let (column, id) = match peer {
            OwedAckPeer::Agent(agent) => ("sender_agent_id", hex::encode(agent.0)),
            OwedAckPeer::Machine(machine) => ("sender_machine_id", hex::encode(machine.0)),
        };
        let conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT sender_agent_id, sender_machine_id, request_id, protocol_version,
                        binding, expires_at_ms, attempts, connected_publishes, last_attempt_ms
                 FROM owed_late_acks WHERE {column} = ?1 AND expires_at_ms > ?2
                 ORDER BY rowid ASC"
            ))
            .map_err(|e| format!("prepare owed_late_acks: {e}"))?;
        let rows = stmt
            .query_map(params![id, u64_to_i64(now_ms)], row_to_owed_late_ack)
            .map_err(|e| format!("query owed_late_acks: {e}"))?;
        rows.filter_map(Result::transpose)
            .collect::<Result<_, _>>()
            .map_err(|e| format!("read owed_late_acks: {e}"))
    }

    /// Store the publication counters of `ack`. Changes nothing when the row
    /// is gone.
    pub(crate) fn update_owed_late_ack(&self, ack: &OwedLateAck) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        conn.execute(
            "UPDATE owed_late_acks
             SET attempts = ?1, connected_publishes = ?2, last_attempt_ms = ?3
             WHERE sender_agent_id = ?4 AND request_id = ?5",
            params![
                i64::from(ack.attempts),
                i64::from(ack.connected_publishes),
                u64_to_i64(ack.last_attempt_ms),
                hex::encode(ack.sender_agent_id.0),
                ack.request_id.as_slice(),
            ],
        )
        .map_err(|e| format!("update owed_late_ack: {e}"))?;
        Ok(())
    }

    pub(crate) fn forget_owed_late_ack(&self, ack: &OwedLateAck) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        conn.execute(
            "DELETE FROM owed_late_acks WHERE sender_agent_id = ?1 AND request_id = ?2",
            params![
                hex::encode(ack.sender_agent_id.0),
                ack.request_id.as_slice()
            ],
        )
        .map_err(|e| format!("delete owed_late_ack: {e}"))?;
        self.refresh_owed_count(&conn)
    }

    /// Keep one deferred wake for `sender`: the earliest due time wins.
    pub(crate) fn defer_owed_late_acks(&self, sender: AgentId, wake: DeferredOwedAck) {
        let mut deferred = self
            .owed_deferred
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        deferred
            .entry(sender)
            .and_modify(|held| {
                held.due_ms = held.due_ms.min(wake.due_ms);
                held.reconnected |= wake.reconnected;
            })
            .or_insert(wake);
    }

    /// Remove and return the deferred wakes due at `now_ms`, with whether
    /// each came from a reconnect.
    pub(crate) fn take_due_owed_wakes(&self, now_ms: u64) -> Vec<(AgentId, bool)> {
        let mut deferred = self
            .owed_deferred
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let due: Vec<(AgentId, bool)> = deferred
            .iter()
            .filter(|(_, wake)| wake.due_ms <= now_ms)
            .map(|(sender, wake)| (*sender, wake.reconnected))
            .collect();
        for (sender, _) in &due {
            deferred.remove(sender);
        }
        due
    }

    /// Delete expired requests and owed late ACKs (`expires_at_ms <= now_ms`)
    /// and return the count of requests removed.
    ///
    /// # Errors
    /// Returns an error if the SQLite delete fails.
    pub fn sweep_expired(&self, now_ms: u64) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        conn.execute(
            "DELETE FROM owed_late_acks WHERE expires_at_ms <= ?1",
            params![u64_to_i64(now_ms)],
        )
        .map_err(|e| format!("sweep_expired owed_late_acks: {e}"))?;
        self.refresh_owed_count(&conn)?;
        conn.execute(
            "DELETE FROM dm_requests WHERE expires_at_ms <= ?1",
            params![u64_to_i64(now_ms)],
        )
        .map_err(|e| format!("sweep_expired dm_requests: {e}"))
    }

    /// Count non-expired rows currently held.
    ///
    /// # Errors
    /// Returns an error if the SQLite query fails.
    pub fn count(&self, now_ms: u64) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "dm_requests mutex poisoned".to_string())?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM dm_requests WHERE expires_at_ms > ?1",
                params![u64_to_i64(now_ms)],
                |row| row.get(0),
            )
            .map_err(|e| format!("count dm_requests: {e}"))?;
        Ok(usize::try_from(count).unwrap_or(0))
    }
}

fn query_count<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> Result<usize, String> {
    let count: i64 = conn
        .query_row(sql, params, |row| row.get(0))
        .map_err(|e| format!("count query failed: {e}"))?;
    Ok(usize::try_from(count).unwrap_or(0))
}

fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<DmRequestEntry> {
    let req_bytes: Vec<u8> = row.get(1)?;
    let mut request_id = [0u8; 16];
    let copy_len = req_bytes.len().min(16);
    request_id[..copy_len].copy_from_slice(&req_bytes[..copy_len]);
    let origin_int: i64 = row.get(5)?;
    let received_i64: i64 = row.get(9)?;
    let expires_i64: i64 = row.get(10)?;
    let proto_i64: i64 = row.get(11)?;
    Ok(DmRequestEntry {
        id: row.get(0)?,
        request_id,
        sender_agent_id: row.get(2)?,
        sender_machine_id: row.get(3)?,
        sender_user_id: row.get(4)?,
        origin_authenticated: origin_int != 0,
        sender_pubkey: row.get(6)?,
        payload: row.get(7)?,
        content_type: row.get(8)?,
        received_at_ms: u64::try_from(received_i64).unwrap_or(0),
        expires_at_ms: u64::try_from(expires_i64).unwrap_or(0),
        protocol_version: u16::try_from(proto_i64).unwrap_or(0),
    })
}

/// `None` for a row whose ids or binding do not decode.
fn row_to_owed_late_ack(row: &rusqlite::Row<'_>) -> rusqlite::Result<Option<OwedLateAck>> {
    fn id32(text: &str) -> Option<[u8; 32]> {
        hex::decode(text).ok()?.try_into().ok()
    }
    let agent = id32(&row.get::<_, String>(0)?);
    let machine = id32(&row.get::<_, String>(1)?);
    let request_id = <[u8; 16]>::try_from(row.get::<_, Vec<u8>>(2)?).ok();
    let binding = <[u8; 32]>::try_from(row.get::<_, Vec<u8>>(4)?).ok();
    let (Some(agent), Some(machine), Some(request_id), Some(binding)) =
        (agent, machine, request_id, binding)
    else {
        return Ok(None);
    };
    Ok(Some(OwedLateAck {
        sender_agent_id: AgentId(agent),
        sender_machine_id: MachineId(machine),
        request_id,
        protocol_version: u16::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
        binding: DmDurableBindingDigest::from_bytes(binding),
        expires_at_ms: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
        attempts: u32::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
        connected_publishes: u32::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
        last_attempt_ms: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
    }))
}

fn u64_to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn usize_to_i64(v: usize) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn random_request_row_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_req(sender_idx: u8, owner_idx: u8, req_idx: u32, now_ms: u64) -> NewDmRequest {
        let mut request_id = [0u8; 16];
        request_id[..4].copy_from_slice(&req_idx.to_be_bytes());
        request_id[4] = sender_idx;
        request_id[5] = owner_idx;
        NewDmRequest {
            request_id,
            sender_agent_id: hex::encode([sender_idx; 32]),
            sender_machine_id: hex::encode([sender_idx.wrapping_add(1); 32]),
            sender_user_id: hex::encode([owner_idx; 32]),
            origin_authenticated: true,
            sender_pubkey: vec![0xAA; 32],
            payload: format!("hello-{sender_idx}-{req_idx}").into_bytes(),
            content_type: "text/plain".to_string(),
            received_at_ms: now_ms,
            protocol_version: 2,
        }
    }

    fn owed(sender: u8, request: u32, expires_at_ms: u64) -> OwedLateAck {
        let mut request_id = [0u8; 16];
        request_id[..4].copy_from_slice(&request.to_be_bytes());
        OwedLateAck {
            sender_agent_id: AgentId([sender; 32]),
            sender_machine_id: MachineId([sender.wrapping_add(1); 32]),
            request_id,
            protocol_version: 2,
            binding: DmDurableBindingDigest::accepted(2, &request.to_be_bytes()),
            expires_at_ms,
            attempts: 0,
            connected_publishes: 0,
            last_attempt_ms: 0,
        }
    }

    #[test]
    fn owed_late_acks_survive_reopen_expire_and_go_with_a_blocked_sender() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(DM_REQUESTS_DB_FILE);
        let mut first = owed(1, 1, 5_000);
        {
            let store = DmRequestsStore::open(&path).expect("open");
            assert!(!store.has_owed_late_acks());
            store.record_owed_late_ack(&first, 1_000).expect("record");
            store
                .record_owed_late_ack(&owed(2, 2, 9_000), 1_000)
                .expect("record");
            first.attempts = 3;
            first.connected_publishes = 1;
            first.last_attempt_ms = 1_500;
            store.update_owed_late_ack(&first).expect("update");
        }
        let store = DmRequestsStore::open(&path).expect("reopen");
        assert!(store.has_owed_late_acks());
        for peer in [
            OwedAckPeer::Agent(first.sender_agent_id),
            OwedAckPeer::Machine(first.sender_machine_id),
        ] {
            assert_eq!(
                store.owed_late_acks_for(peer, 2_000).expect("read"),
                vec![first.clone()]
            );
            assert!(store
                .owed_late_acks_for(peer, 5_000)
                .expect("read")
                .is_empty());
        }
        store.sweep_expired(5_000).expect("sweep");
        assert!(store.has_owed_late_acks());
        store
            .delete_for_sender(&hex::encode([2u8; 32]))
            .expect("block purge");
        assert!(!store.has_owed_late_acks());
    }

    #[test]
    fn owed_late_acks_drop_the_oldest_past_the_sender_cap() {
        let store = DmRequestsStore::open_in_memory().expect("open");
        let cap = u32::try_from(MAX_OWED_LATE_ACKS_PER_SENDER).expect("cap");
        store
            .record_owed_late_ack(&owed(9, 0, 5_000), 1_000)
            .expect("other sender");
        for request in 0..=cap {
            store
                .record_owed_late_ack(&owed(1, request, 5_000), 1_000)
                .expect("record");
        }
        let rows = store
            .owed_late_acks_for(OwedAckPeer::Agent(AgentId([1; 32])), 1_000)
            .expect("read");
        assert_eq!(rows.len(), MAX_OWED_LATE_ACKS_PER_SENDER);
        assert_eq!(rows[0], owed(1, 1, 5_000));
        assert_eq!(
            store
                .owed_late_acks_for(OwedAckPeer::Agent(AgentId([9; 32])), 1_000)
                .expect("read")
                .len(),
            1
        );
    }

    #[test]
    fn dedupes_by_sender_and_request_id() {
        let store = DmRequestsStore::open_in_memory().expect("open");
        let now = 1_700_000_000_000;
        let first = store
            .enqueue(sample_req(1, 10, 1, now), now)
            .expect("enqueue 1");
        let EnqueueOutcome::Inserted(id1) = first else {
            panic!("expected Inserted, got {first:?}");
        };
        let second = store
            .enqueue(sample_req(1, 10, 1, now + 500), now + 500)
            .expect("enqueue dup");
        assert_eq!(second, EnqueueOutcome::Duplicate(id1));
        assert_eq!(store.count(now + 500).expect("count"), 1);
    }

    #[test]
    fn per_sender_cap_drops_oldest_within_sender() {
        let store = DmRequestsStore::open_in_memory().expect("open");
        let base = 1_700_000_000_000;
        for i in 0..(MAX_PER_SENDER_REQUESTS as u32 + 3) {
            let outcome = store
                .enqueue(
                    sample_req(1, 10, i, base + u64::from(i)),
                    base + u64::from(i),
                )
                .expect("enqueue");
            assert!(matches!(outcome, EnqueueOutcome::Inserted(_)));
        }
        let rows = store
            .list_for_sender_oldest_first(&hex::encode([1u8; 32]), base + 100)
            .expect("list");
        assert_eq!(rows.len(), MAX_PER_SENDER_REQUESTS);
        assert_eq!(rows[0].payload, b"hello-1-3");
        assert_eq!(
            rows.last().expect("last").payload,
            format!("hello-1-{}", MAX_PER_SENDER_REQUESTS + 2).into_bytes()
        );
    }

    #[test]
    fn per_owner_cap_drops_silently_without_evicting_other_senders() {
        let store = DmRequestsStore::open_in_memory().expect("open");
        let base = 1_700_000_000_000;
        // 4 senders * 16 requests each = 64 (per-owner cap).
        for sender in 1..=4u8 {
            for i in 0..MAX_PER_SENDER_REQUESTS as u32 {
                let ts = base + u64::from(sender) * 100 + u64::from(i);
                let out = store
                    .enqueue(sample_req(sender, 99, i, ts), ts)
                    .expect("enq");
                assert!(matches!(out, EnqueueOutcome::Inserted(_)));
            }
        }
        assert_eq!(
            store.count(base + 1000).expect("count"),
            MAX_PER_OWNER_REQUESTS
        );
        // A 5th sender under the same owner hits the per-owner cap -> silent drop.
        let overflow = store
            .enqueue(sample_req(5, 99, 0, base + 2000), base + 2000)
            .expect("overflow");
        assert_eq!(overflow, EnqueueOutcome::DroppedAtCap);
        assert_eq!(
            store.count(base + 2000).expect("count"),
            MAX_PER_OWNER_REQUESTS
        );
        // A sender under a DIFFERENT owner still fits.
        let other_owner = store
            .enqueue(sample_req(6, 100, 0, base + 2001), base + 2001)
            .expect("other owner");
        assert!(matches!(other_owner, EnqueueOutcome::Inserted(_)));
    }

    #[test]
    fn global_cap_evicts_largest_owner_and_drops_at_parity() {
        let store = DmRequestsStore::open_in_memory().expect("open");
        let base = 1_700_000_000_000;
        // 8 owners * 4 senders * 16 requests = 512.
        for owner in 0..8u8 {
            for s in 0..4u8 {
                let sender = owner * 10 + s + 1;
                for i in 0..MAX_PER_SENDER_REQUESTS as u32 {
                    let ts = base + u64::from(sender) * 100 + u64::from(i);
                    let out = store
                        .enqueue(sample_req(sender, owner + 1, i, ts), ts)
                        .expect("enq");
                    assert!(matches!(out, EnqueueOutcome::Inserted(_)));
                }
            }
        }
        assert_eq!(
            store.count(base + 50_000).expect("count"),
            MAX_TOTAL_REQUESTS
        );
        // A fresh owner (0 rows < 64) evicts the oldest row of the largest
        // owner instead of being starved for the 7-day TTL.
        let fresh = store
            .enqueue(sample_req(250, 250, 0, base + 60_000), base + 60_000)
            .expect("fresh owner");
        assert!(matches!(fresh, EnqueueOutcome::Inserted(_)));
        assert_eq!(
            store.count(base + 60_000).expect("count"),
            MAX_TOTAL_REQUESTS
        );

        // When 512 distinct owners each hold 1 row, an existing owner sending a
        // 2nd row is at parity (1 == max 1) and drops silently at the global cap.
        let parity_store = DmRequestsStore::open_in_memory().expect("open parity");
        for i in 0..MAX_TOTAL_REQUESTS as u32 {
            let mut req = sample_req(1, 1, i, base + u64::from(i));
            let mut owner_bytes = [0u8; 32];
            owner_bytes[..4].copy_from_slice(&i.to_be_bytes());
            req.sender_user_id = hex::encode(owner_bytes);
            req.sender_agent_id = hex::encode(owner_bytes);
            let out = parity_store.enqueue(req, base + u64::from(i)).expect("enq");
            assert!(matches!(out, EnqueueOutcome::Inserted(_)));
        }
        let mut second_from_owner0 = sample_req(1, 1, 999, base + 10_000);
        second_from_owner0.sender_user_id = hex::encode([0u8; 32]);
        second_from_owner0.sender_agent_id = hex::encode([0u8; 32]);
        assert_eq!(
            parity_store
                .enqueue(second_from_owner0, base + 10_000)
                .expect("parity drop"),
            EnqueueOutcome::DroppedAtCap
        );
    }

    #[test]
    fn rejects_payload_over_64_kib_and_sweeps_7_day_ttl() {
        let store = DmRequestsStore::open_in_memory().expect("open");
        let now = 1_700_000_000_000;
        let mut oversized = sample_req(1, 10, 1, now);
        oversized.payload = vec![0x42; MAX_REQUEST_PAYLOAD_BYTES + 1];
        assert_eq!(
            store.enqueue(oversized, now).expect("oversized"),
            EnqueueOutcome::PayloadTooLarge
        );
        assert_eq!(store.count(now).expect("count"), 0);

        let inserted = store
            .enqueue(sample_req(1, 10, 2, now), now)
            .expect("valid");
        assert!(matches!(inserted, EnqueueOutcome::Inserted(_)));
        assert_eq!(
            store.count(now + REQUEST_TTL_MS - 1).expect("before ttl"),
            1
        );
        assert_eq!(store.sweep_expired(now + REQUEST_TTL_MS).expect("sweep"), 1);
        assert_eq!(store.count(now + REQUEST_TTL_MS).expect("after ttl"), 0);
    }

    #[test]
    fn dual_token_bucket_enforces_per_sender_global_and_lru_bounds() {
        let limiter = DualTokenBucketLimiter::new(RateLimitConfig {
            per_sender_per_sec: 1.0,
            per_sender_burst: 2.0,
            global_per_sec: 1.0,
            global_burst: 3.0,
            max_senders: 2,
        });
        let base = Instant::now();
        let a = AgentId([1; 32]);
        let b = AgentId([2; 32]);
        let c = AgentId([3; 32]);

        assert!(limiter.check_and_consume_at(a, base));
        assert!(limiter.check_and_consume_at(a, base));
        // Per-sender burst (2) exhausted; does not drain global's 3rd token.
        assert!(!limiter.check_and_consume_at(a, base));
        // Second sender consumes the 3rd global token.
        assert!(limiter.check_and_consume_at(b, base));
        // Global exhausted; second request from b is dropped.
        assert!(!limiter.check_and_consume_at(b, base));
        assert_eq!(limiter.tracked_senders_for_test(), 2);

        // After 2 seconds, tokens refill and inserting a 3rd sender evicts LRU (a).
        let later = base + std::time::Duration::from_secs(2);
        assert!(limiter.check_and_consume_at(c, later));
        assert_eq!(limiter.tracked_senders_for_test(), 2);
    }

    #[test]
    fn restore_preserves_id_and_allows_reclaim() {
        let store = DmRequestsStore::open_in_memory().expect("open");
        let now = 1_700_000_000_000;
        let EnqueueOutcome::Inserted(id) = store
            .enqueue(sample_req(1, 10, 7, now), now)
            .expect("enqueue")
        else {
            panic!("expected Inserted");
        };
        let claimed = store
            .take_by_id(&id, now + 5)
            .expect("take")
            .expect("present");
        assert_eq!(store.count(now + 5).expect("count"), 0);
        store.restore(&claimed).expect("restore");
        assert_eq!(store.count(now + 5).expect("count"), 1);
        let reclaimed = store
            .take_by_id(&id, now + 10)
            .expect("reclaim")
            .expect("restored row present");
        assert_eq!(reclaimed, claimed);
    }

    #[tokio::test(start_paused = true)]
    async fn dual_token_bucket_refills_under_paused_tokio_clock() {
        let limiter = DualTokenBucketLimiter::new(RateLimitConfig {
            per_sender_per_sec: 1.0,
            per_sender_burst: 2.0,
            global_per_sec: 1.0,
            global_burst: 5.0,
            max_senders: 4,
        });
        let sender = AgentId([0x42; 32]);
        assert!(limiter.check_and_consume(sender));
        assert!(limiter.check_and_consume(sender));
        assert!(!limiter.check_and_consume(sender));

        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        assert!(limiter.check_and_consume(sender));
        assert!(limiter.check_and_consume(sender));
        assert!(!limiter.check_and_consume(sender));
    }

    #[test]
    fn stranger_plumbing_default_is_looser_than_dm_and_bounds_per_sender_and_global_floods() {
        let dm = RateLimitConfig::stranger_dm_default();
        let plumbing = RateLimitConfig::stranger_plumbing_default();
        assert!(plumbing.per_sender_per_sec > dm.per_sender_per_sec);
        assert!(plumbing.per_sender_burst > dm.per_sender_burst);
        assert!(plumbing.global_per_sec > dm.global_per_sec);
        assert!(plumbing.global_burst > dm.global_burst);

        let limiter = DualTokenBucketLimiter::stranger_plumbing_default();
        let now = Instant::now();
        let flooder = AgentId([0x91; 32]);
        for i in 0..(STRANGER_PLUMBING_PER_SENDER_BURST as usize) {
            assert!(
                limiter.check_and_consume_at(flooder, now),
                "plumbing burst frame {i} should pass"
            );
        }
        assert!(
            !limiter.check_and_consume_at(flooder, now),
            "plumbing frame past per-sender burst must be dropped"
        );

        // Drain the remaining global plumbing burst across distinct strangers.
        let remaining_global =
            (STRANGER_PLUMBING_GLOBAL_BURST - STRANGER_PLUMBING_PER_SENDER_BURST) as usize;
        for idx in 0..remaining_global {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(idx as u64 + 1).to_le_bytes());
            assert!(
                limiter.check_and_consume_at(AgentId(id), now),
                "global plumbing frame {idx} within global burst should pass"
            );
        }
        assert!(
            !limiter.check_and_consume_at(AgentId([0xFE; 32]), now),
            "distinct stranger past global plumbing burst must be dropped"
        );
    }

    #[test]
    fn stranger_file_continuation_default_bounds_per_sender_and_global_floods() {
        let cfg = RateLimitConfig::stranger_file_continuation_default();
        assert_eq!(cfg.per_sender_per_sec, 2_000.0);
        assert_eq!(cfg.per_sender_burst, 256.0);
        assert_eq!(cfg.global_per_sec, 4_000.0);
        assert_eq!(cfg.global_burst, 512.0);
        assert_eq!(cfg.max_senders, STRANGER_RATE_LIMIT_MAX_SENDERS);

        let limiter = DualTokenBucketLimiter::stranger_file_continuation_default();
        let now = Instant::now();
        let flooder = AgentId([0x92; 32]);
        for i in 0..(STRANGER_FILE_CONTINUATION_PER_SENDER_BURST as usize) {
            assert!(
                limiter.check_and_consume_at(flooder, now),
                "file-continuation burst frame {i} should pass"
            );
        }
        assert!(
            !limiter.check_and_consume_at(flooder, now),
            "file-continuation frame past per-sender burst must be dropped"
        );

        let remaining_global = (STRANGER_FILE_CONTINUATION_GLOBAL_BURST
            - STRANGER_FILE_CONTINUATION_PER_SENDER_BURST) as usize;
        for idx in 0..remaining_global {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(idx as u64 + 1).to_le_bytes());
            assert!(
                limiter.check_and_consume_at(AgentId(id), now),
                "global file-continuation frame {idx} within global burst should pass"
            );
        }
        assert!(
            !limiter.check_and_consume_at(AgentId([0xFD; 32]), now),
            "distinct stranger past global file-continuation burst must be dropped"
        );

        let after_refill = now + std::time::Duration::from_millis(10);
        assert!(
            limiter.check_and_consume_at(flooder, after_refill),
            "file-continuation bucket must refill after elapsed time"
        );
    }

    #[test]
    fn take_for_sender_claims_oldest_first_and_leaves_other_senders() {
        let store = DmRequestsStore::open_in_memory().expect("open");
        let base = 1_700_000_000_000;
        let sender_a = hex::encode([1u8; 32]);
        let sender_b = hex::encode([2u8; 32]);

        // Enqueue an expired row for sender A, two live rows for sender A, and one for sender B.
        assert!(matches!(
            store
                .enqueue(sample_req(1, 10, 1, base), base)
                .expect("enqueue expired"),
            EnqueueOutcome::Inserted(_)
        ));
        let live_now = base + REQUEST_TTL_MS;
        assert!(matches!(
            store
                .enqueue(sample_req(1, 10, 2, live_now + 10), live_now + 10)
                .expect("enqueue a1"),
            EnqueueOutcome::Inserted(_)
        ));
        assert!(matches!(
            store
                .enqueue(sample_req(1, 10, 3, live_now + 20), live_now + 20)
                .expect("enqueue a2"),
            EnqueueOutcome::Inserted(_)
        ));
        assert!(matches!(
            store
                .enqueue(sample_req(2, 10, 4, live_now + 15), live_now + 15)
                .expect("enqueue b1"),
            EnqueueOutcome::Inserted(_)
        ));

        let claimed = store
            .take_for_sender(&sender_a, live_now + 30)
            .expect("take_for_sender");
        let payloads: Vec<&[u8]> = claimed.iter().map(|e| e.payload.as_slice()).collect();
        assert_eq!(payloads, vec![b"hello-1-2", b"hello-1-3"]);

        // Second claim is empty, preventing double delivery.
        assert!(store
            .take_for_sender(&sender_a, live_now + 31)
            .expect("second take")
            .is_empty());

        // Sender B's row remains intact.
        let remaining_b = store
            .list_for_sender_oldest_first(&sender_b, live_now + 31)
            .expect("list b");
        assert_eq!(remaining_b.len(), 1);
        assert_eq!(remaining_b[0].payload, b"hello-2-4");
    }

    #[test]
    fn a2a_requests_have_no_preview() {
        let store = DmRequestsStore::open_in_memory().expect("open");
        let mut rx = store.subscribe();
        let now = 1_700_000_000_000;
        let frame = br#"{"x0xBinding":"a2a/1","corrId":"p1","kind":"push","jsonrpc":{"token":"push-secret"}}"#;
        for (seq, whitespace) in [(1, ""), (2, " \n\t\r")] {
            let mut req = sample_req(7, 7, seq, now);
            req.payload = [whitespace.as_bytes(), frame].concat();
            store.enqueue(req, now).expect("enqueue");
            assert_eq!(rx.try_recv().expect("inserted event").preview, None);
        }

        let listed = store.list(None, None, 10, now).expect("list");
        assert_eq!(listed.len(), 2);
        for request in listed {
            assert_eq!(request.to_summary().preview, None);
        }
    }

    #[test]
    fn subscribe_emits_only_on_committed_insert() {
        let store = DmRequestsStore::open_in_memory().expect("open");
        let mut rx = store.subscribe();
        let now = 1_700_000_000_000;

        let req = sample_req(7, 7, 1, now);
        let id = match store.enqueue(req.clone(), now).expect("enqueue") {
            EnqueueOutcome::Inserted(id) => id,
            other => panic!("expected Inserted, got {other:?}"),
        };
        let summary = rx.try_recv().expect("inserted event");
        assert_eq!(summary.id, id);
        assert_eq!(summary.sender_agent_id, hex::encode([7u8; 32]));
        assert_eq!(summary.preview.as_deref(), Some("hello-7-1"));

        // Duplicate does not re-emit.
        assert_eq!(
            store.enqueue(req, now + 1).expect("dup"),
            EnqueueOutcome::Duplicate(id)
        );
        assert!(rx.try_recv().is_err());

        // Oversized payload does not emit.
        let mut big = sample_req(7, 7, 2, now + 2);
        big.payload = vec![b'x'; MAX_REQUEST_PAYLOAD_BYTES + 1];
        assert_eq!(
            store.enqueue(big, now + 2).expect("oversize"),
            EnqueueOutcome::PayloadTooLarge
        );
        assert!(rx.try_recv().is_err());

        // Failed SQLite write does not emit.
        store.set_fail_writes_for_test(true);
        assert!(store
            .enqueue(sample_req(7, 7, 3, now + 3), now + 3)
            .is_err());
        store.set_fail_writes_for_test(false);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn xx318_dm_request_summary_serializes_all_fields_and_matching_received_at_utc() {
        const VECTOR_MS: u64 = 1_798_645_440_123;
        const VECTOR_UTC: &str = "2026-12-30T15:44:00.123Z";

        let store = DmRequestsStore::open_in_memory().expect("open");
        let mut rx = store.subscribe();
        let req = sample_req(9, 4, 1, VECTOR_MS);
        let EnqueueOutcome::Inserted(id) = store.enqueue(req, VECTOR_MS).expect("enqueue") else {
            panic!("expected Inserted");
        };
        let summary = rx.try_recv().expect("inserted summary");
        let val = serde_json::to_value(&summary).expect("serialize summary");
        assert_eq!(val["id"], id);
        assert_eq!(val["request_id"], summary.request_id);
        assert_eq!(val["sender_agent_id"], summary.sender_agent_id);
        assert_eq!(val["sender_machine_id"], summary.sender_machine_id);
        assert_eq!(val["sender_user_id"], summary.sender_user_id);
        assert_eq!(val["origin_authenticated"], summary.origin_authenticated);
        assert_eq!(val["content_type"], summary.content_type);
        assert_eq!(val["payload_bytes"], summary.payload_bytes);
        assert_eq!(val["preview"], "hello-9-1");
        assert_eq!(val["received_at_ms"], VECTOR_MS);
        assert_eq!(val["received_at_utc"], VECTOR_UTC);
        assert_eq!(val["expires_at_ms"], summary.expires_at_ms);
        assert_eq!(val["protocol_version"], summary.protocol_version);
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(val["received_at_utc"].as_str().unwrap()),
            Some(VECTOR_MS)
        );
    }
}
