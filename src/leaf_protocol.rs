//! Waku-style Leaf Filter and LightPush protocol for Wave 4 (`#2188`, P6).
//!
//! Enables `ParticipationMode::Leaf` daemons to attach to
//! [`TARGET_LEAF_FILTER_RELAYS`] (`2`) `Full` relay peers via bounded topic
//! content filters (`X0XFLT`) and origin-signed LightPush publication
//! (`X0XLTP`), stopping global pass-through gossip relay on constrained leaf
//! nodes while keeping relays strictly as verbatim carriers (`A06`).
//!
//! All frames fit inside the typed-DM carrier cap
//! ([`crate::dm::BASELINE_MAX_PAYLOAD_BYTES`], 49,152 bytes) and enforce ADR 0085
//! exact-body consumption (`prefix || version=1 || postcard(body)` with zero
//! trailing bytes allowed). Unknown wire versions and unknown `postcard` enum
//! discriminants route through `wire_compat::note_unknown`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::gossip::ParticipationMode;
use crate::identity::AgentId;

/// Wire prefix for Leaf Filter control and push frames.
pub const LEAF_FILTER_PREFIX: &[u8] = b"X0XFLT";

/// Wire prefix for Leaf LightPush request and response frames.
pub const LEAF_LIGHTPUSH_PREFIX: &[u8] = b"X0XLTP";

/// Current wire version for `X0XFLT` and `X0XLTP` frames.
pub const LEAF_PROTOCOL_VERSION: u8 = 1;

/// Maximum serialized wire size of an `X0XFLT` frame (matches typed-DM
/// [`crate::dm::BASELINE_MAX_PAYLOAD_BYTES`] = 49,152 B so every encoded frame is
/// guaranteed deliverable over the typed-DM carrier).
pub const MAX_LEAF_FILTER_WIRE_BYTES: usize = crate::dm::BASELINE_MAX_PAYLOAD_BYTES;

/// Maximum serialized wire size of an `X0XLTP` frame (matches typed-DM
/// [`crate::dm::BASELINE_MAX_PAYLOAD_BYTES`] = 49,152 B).
pub const MAX_LEAF_LIGHTPUSH_WIRE_BYTES: usize = crate::dm::BASELINE_MAX_PAYLOAD_BYTES;

/// Maximum topic name length accepted in a LightPush request.
pub const MAX_LIGHTPUSH_TOPIC_LEN: usize = 256;

/// Target number of attached Full filter relays required before a Leaf node
/// suppresses global pass-through gossip relay.
pub const TARGET_LEAF_FILTER_RELAYS: usize = 2;

/// Maximum concurrent Leaf subscribers tracked by one Full relay.
pub const MAX_LEAF_SUBSCRIBERS: usize = 256;

/// Maximum subscribed 32-byte topic IDs per Leaf subscriber.
pub const MAX_TOPICS_PER_LEAF: usize = 64;

/// Minimum allowed filter lease duration in seconds.
pub const MIN_LEAF_LEASE_SECS: u32 = 10;

/// Default filter lease duration in seconds.
pub const DEFAULT_LEAF_LEASE_SECS: u32 = 300;

/// Maximum allowed filter lease duration in seconds.
pub const MAX_LEAF_LEASE_SECS: u32 = 600;

/// Maximum LightPush requests admitted per Leaf peer per 60-second window.
pub const MAX_LIGHTPUSH_PER_PEER_PER_MIN: usize = 120;

/// Maximum aggregate LightPush requests admitted relay-wide per 60-second window.
pub const MAX_LIGHTPUSH_GLOBAL_PER_MIN: usize = 2_048;

/// Maximum distinct peer entries retained in the LightPush rate-limit table.
pub const MAX_LIGHTPUSH_TRACKED_PEERS: usize = 512;

/// Maximum in-flight correlated outbound requests retained by [`LeafRelayClient`].
pub const MAX_PENDING_LEAF_REQUESTS: usize = 32;

const LIGHTPUSH_WINDOW: Duration = Duration::from_secs(60);

/// Result of [`crate::Agent::send_leaf_filter_push`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeafPushSendOutcome {
    /// Sent over raw QUIC.
    Sent,
    /// The Leaf had no live direct connection; nothing was sent.
    NoDirectConnection,
    /// The raw-QUIC send failed; no fallback ran.
    Failed,
}

/// Per-reason counters for leaf filter pushes that were not delivered.
#[derive(Debug, Default)]
pub struct LeafPushSkippedCounters {
    pub dm_excluded: AtomicU64,
    pub guard_drop_or_deliver_only: AtomicU64,
    pub withheld_by_roster: AtomicU64,
    pub queue_full: AtomicU64,
    pub semaphore_full: AtomicU64,
    pub oversize: AtomicU64,
    pub no_direct_conn: AtomicU64,
}

impl LeafPushSkippedCounters {
    /// Snapshot every skip-reason counter with relaxed ordering.
    #[must_use]
    pub fn snapshot(&self) -> LeafPushSkippedByReasonSnapshot {
        LeafPushSkippedByReasonSnapshot {
            dm_excluded: self.dm_excluded.load(Ordering::Relaxed),
            guard_drop_or_deliver_only: self.guard_drop_or_deliver_only.load(Ordering::Relaxed),
            withheld_by_roster: self.withheld_by_roster.load(Ordering::Relaxed),
            queue_full: self.queue_full.load(Ordering::Relaxed),
            semaphore_full: self.semaphore_full.load(Ordering::Relaxed),
            oversize: self.oversize.load(Ordering::Relaxed),
            no_direct_conn: self.no_direct_conn.load(Ordering::Relaxed),
        }
    }
}

/// Serialisable per-reason leaf push skip counts for `GET /diagnostics/gossip`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LeafPushSkippedByReasonSnapshot {
    pub dm_excluded: u64,
    pub guard_drop_or_deliver_only: u64,
    pub withheld_by_roster: u64,
    pub queue_full: u64,
    pub semaphore_full: u64,
    pub oversize: u64,
    pub no_direct_conn: u64,
}

impl LeafPushSkippedByReasonSnapshot {
    /// Combine two disjoint skip snapshots (e.g. tap-side and worker-side).
    #[must_use]
    pub const fn merge(&self, other: &Self) -> Self {
        Self {
            dm_excluded: self.dm_excluded.saturating_add(other.dm_excluded),
            guard_drop_or_deliver_only: self
                .guard_drop_or_deliver_only
                .saturating_add(other.guard_drop_or_deliver_only),
            withheld_by_roster: self
                .withheld_by_roster
                .saturating_add(other.withheld_by_roster),
            queue_full: self.queue_full.saturating_add(other.queue_full),
            semaphore_full: self.semaphore_full.saturating_add(other.semaphore_full),
            oversize: self.oversize.saturating_add(other.oversize),
            no_direct_conn: self.no_direct_conn.saturating_add(other.no_direct_conn),
        }
    }
}

/// Live counters for the leaf-protocol subsystem.
#[derive(Debug, Default)]
pub struct LeafProtocolMetrics {
    pub push_forwarded: AtomicU64,
    pub push_send_failed: AtomicU64,
    pub push_skipped_no_direct: AtomicU64,
    pub push_dropped_full: std::sync::Arc<AtomicU64>,
    pub push_skipped_by_reason: LeafPushSkippedCounters,
    pub push_received: AtomicU64,
    pub push_deduped: AtomicU64,
    pub lightpush_admitted: AtomicU64,
    pub lightpush_rejected: AtomicU64,
}

/// Serialisable snapshot for `GET /diagnostics/gossip` (`leaf_protocol`).
#[derive(Debug, Clone, Serialize)]
pub struct LeafProtocolDiagnostics {
    pub capability_advertised: bool,
    pub active_leaf_subscribers: usize,
    pub attached_filter_relays: usize,
    pub suppressing_global_relay: bool,
    pub push_forwarded: u64,
    pub push_send_failed: u64,
    pub push_skipped_no_direct: u64,
    pub push_dropped_full: u64,
    pub leaf_push_skipped_by_reason: LeafPushSkippedByReasonSnapshot,
    pub push_received: u64,
    pub push_deduped: u64,
    pub lightpush_admitted: u64,
    pub lightpush_rejected: u64,
}

/// Shared handle to live leaf-protocol state for daemon diagnostics and routing.
#[derive(Debug)]
pub struct LeafProtocolHandle {
    pub registry: std::sync::Arc<std::sync::Mutex<LeafFilterRegistry>>,
    pub client: std::sync::Arc<std::sync::Mutex<LeafRelayClient>>,
    pub metrics: std::sync::Arc<LeafProtocolMetrics>,
    pub capability_advertised: std::sync::atomic::AtomicBool,
    pub has_leaf_subscribers: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Default for LeafProtocolHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl LeafProtocolHandle {
    /// Create a fresh empty handle.
    #[must_use]
    pub fn new() -> Self {
        Self {
            registry: std::sync::Arc::new(std::sync::Mutex::new(LeafFilterRegistry::new())),
            client: std::sync::Arc::new(std::sync::Mutex::new(LeafRelayClient::new())),
            metrics: std::sync::Arc::new(LeafProtocolMetrics::default()),
            capability_advertised: std::sync::atomic::AtomicBool::new(false),
            has_leaf_subscribers: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Synchronise `has_leaf_subscribers` from the current registry count.
    pub fn sync_has_subscribers(&self, now: Instant) {
        let reg = self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = reg.active_subscriber_count(now);
        self.has_leaf_subscribers
            .store(active > 0, Ordering::Release);
    }

    /// Snapshot current gauges and counters for `GET /diagnostics/gossip`.
    #[must_use]
    pub fn snapshot(
        &self,
        participation: ParticipationMode,
        now: Instant,
    ) -> LeafProtocolDiagnostics {
        let active_leaf_subscribers = self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active_subscriber_count(now);
        let (attached_filter_relays, suppressing_global_relay) = {
            let client = self
                .client
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                client.active_relays(now).len(),
                client.should_suppress_global_relay(participation, now),
            )
        };
        let push_skipped_no_direct = self.metrics.push_skipped_no_direct.load(Ordering::Relaxed);
        let mut leaf_push_skipped_by_reason = self.metrics.push_skipped_by_reason.snapshot();
        leaf_push_skipped_by_reason.no_direct_conn = leaf_push_skipped_by_reason
            .no_direct_conn
            .saturating_add(push_skipped_no_direct);
        LeafProtocolDiagnostics {
            capability_advertised: self.capability_advertised.load(Ordering::Relaxed),
            active_leaf_subscribers,
            attached_filter_relays,
            suppressing_global_relay,
            push_forwarded: self.metrics.push_forwarded.load(Ordering::Relaxed),
            push_send_failed: self.metrics.push_send_failed.load(Ordering::Relaxed),
            push_skipped_no_direct,
            push_dropped_full: self.metrics.push_dropped_full.load(Ordering::Relaxed),
            leaf_push_skipped_by_reason,
            push_received: self.metrics.push_received.load(Ordering::Relaxed),
            push_deduped: self.metrics.push_deduped.load(Ordering::Relaxed),
            lightpush_admitted: self.metrics.lightpush_admitted.load(Ordering::Relaxed),
            lightpush_rejected: self.metrics.lightpush_rejected.load(Ordering::Relaxed),
        }
    }
}

/// Maximum entries retained in [`LeafPushDedupeCache`].
pub const MAX_PUSH_DEDUPE_ENTRIES: usize = 2_048;

/// TTL for entries in [`LeafPushDedupeCache`].
pub const PUSH_DEDUPE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryOrigin {
    Plumtree,
    LeafPush,
}

/// Bounded symmetric recent-envelope deduplication cache shared between
/// PlumTree local delivery and Leaf `X0XFLT` Push receipt.
///
/// Keyed by BLAKE3 hash of the verbatim origin-signed envelope so a message
/// arriving over both gossip and one or more attached filter relays is
/// delivered locally at most once in either arrival order, while consecutive
/// PlumTree-only publishes with identical bytes are unaffected.
#[derive(Debug, Default)]
pub struct LeafPushDedupeCache {
    seen: HashMap<[u8; 32], (Instant, DeliveryOrigin)>,
    order: VecDeque<([u8; 32], Instant)>,
}

impl LeafPushDedupeCache {
    /// Create an empty dedupe cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn evict_expired(&mut self, now: Instant) {
        while let Some((oldest_key, ts)) = self.order.front().copied() {
            if now.saturating_duration_since(ts) < PUSH_DEDUPE_TTL {
                break;
            }
            self.order.pop_front();
            if self.seen.get(&oldest_key).is_some_and(|(t, _)| *t == ts) {
                self.seen.remove(&oldest_key);
            }
        }
    }

    fn insert_entry(&mut self, digest: [u8; 32], now: Instant, origin: DeliveryOrigin) {
        while self.seen.len() >= MAX_PUSH_DEDUPE_ENTRIES {
            let Some((oldest_key, ts)) = self.order.pop_front() else {
                self.seen.clear();
                break;
            };
            if self.seen.get(&oldest_key).is_some_and(|(t, _)| *t == ts) {
                self.seen.remove(&oldest_key);
            }
        }
        self.seen.insert(digest, (now, origin));
        self.order.push_back((digest, now));
    }

    /// Record a PlumTree local delivery. Returns `true` if `digest` was already
    /// delivered by a Leaf Push within [`PUSH_DEDUPE_TTL`] (caller should skip
    /// duplicate local delivery), otherwise records the PlumTree delivery and
    /// returns `false`.
    pub fn mark_plumtree_delivered(&mut self, digest: [u8; 32], now: Instant) -> bool {
        self.evict_expired(now);
        if let Some(&(prev, origin)) = self.seen.get(&digest) {
            if now.saturating_duration_since(prev) < PUSH_DEDUPE_TTL {
                if origin == DeliveryOrigin::LeafPush {
                    self.seen.insert(digest, (prev, DeliveryOrigin::Plumtree));
                    return true;
                }
                self.insert_entry(digest, now, DeliveryOrigin::Plumtree);
                return false;
            }
            self.seen.remove(&digest);
        }
        self.insert_entry(digest, now, DeliveryOrigin::Plumtree);
        false
    }

    /// Claim local delivery for an inbound Leaf Push envelope. Returns `true`
    /// if `digest` has not yet been delivered by either PlumTree or an earlier
    /// Leaf Push within [`PUSH_DEDUPE_TTL`]; returns `false` on duplicate.
    pub fn claim_leaf_push_delivery(&mut self, digest: [u8; 32], now: Instant) -> bool {
        self.evict_expired(now);
        if let Some(&(prev, _)) = self.seen.get(&digest) {
            if now.saturating_duration_since(prev) < PUSH_DEDUPE_TTL {
                return false;
            }
            self.seen.remove(&digest);
        }
        self.insert_entry(digest, now, DeliveryOrigin::LeafPush);
        true
    }

    /// Release a Leaf Push claim when local terminal delivery did not deliver
    /// to any live subscriber, so a subsequent PlumTree copy is not suppressed.
    pub fn release_leaf_push_claim(&mut self, digest: [u8; 32]) {
        if self
            .seen
            .get(&digest)
            .is_some_and(|(_, origin)| *origin == DeliveryOrigin::LeafPush)
        {
            self.seen.remove(&digest);
        }
    }

    /// Returns `true` if `digest` was already seen within [`PUSH_DEDUPE_TTL`];
    /// otherwise records it and returns `false`.
    pub fn check_and_insert(&mut self, digest: [u8; 32], now: Instant) -> bool {
        !self.claim_leaf_push_delivery(digest, now)
    }
}

/// Default cooldown for peers that replied [`LeafFilterStatus::NotFullRelay`].
pub const NOT_FULL_RELAY_COOLDOWN: Duration = Duration::from_secs(300);

/// Maximum peers retained in [`NotFullRelayCooldown`].
pub const MAX_NOT_FULL_COOLDOWN_PEERS: usize = 512;

/// Bounded cooldown table preventing a Leaf from repeatedly polling peers that
/// responded `NotFullRelay`.
#[derive(Debug, Default)]
pub struct NotFullRelayCooldown {
    entries: HashMap<AgentId, Instant>,
}

impl NotFullRelayCooldown {
    /// Create an empty cooldown table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `peer` as non-Full until `now + NOT_FULL_RELAY_COOLDOWN`.
    pub fn record(&mut self, peer: AgentId, now: Instant) {
        self.prune(now);
        if !self.entries.contains_key(&peer) && self.entries.len() >= MAX_NOT_FULL_COOLDOWN_PEERS {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(peer, now + NOT_FULL_RELAY_COOLDOWN);
    }

    /// Returns `true` while `peer` is in active cooldown at `now`.
    #[must_use]
    pub fn is_cooled_down(&self, peer: &AgentId, now: Instant) -> bool {
        self.entries.get(peer).is_some_and(|exp| *exp > now)
    }

    /// Evict expired cooldown entries.
    pub fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, exp| *exp > now);
    }
}

/// Maximum per-peer `X0XLTP` verification attempts per 60-second window before
/// shedding unverified requests without spending ML-DSA-65 CPU.
pub const MAX_LIGHTPUSH_PREVERIFY_PER_PEER_PER_MIN: usize = 180;

/// Bounded cheap pre-verification rate limiter protecting Full relays from
/// unverified signature-verification DoS on `X0XLTP`.
#[derive(Debug, Default)]
pub struct PreVerifyLightPushLimiter {
    windows: HashMap<AgentId, VecDeque<Instant>>,
}

impl PreVerifyLightPushLimiter {
    /// Create an empty limiter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `peer` is within the cheap pre-verification budget.
    pub fn allow(&mut self, peer: AgentId, now: Instant) -> bool {
        if !self.windows.contains_key(&peer) && self.windows.len() >= MAX_LIGHTPUSH_TRACKED_PEERS {
            self.windows.retain(|_, times| {
                while times
                    .front()
                    .is_some_and(|t| now.saturating_duration_since(*t) >= LIGHTPUSH_WINDOW)
                {
                    times.pop_front();
                }
                !times.is_empty()
            });
            if self.windows.len() >= MAX_LIGHTPUSH_TRACKED_PEERS {
                return false;
            }
        }
        let window = self.windows.entry(peer).or_default();
        while window
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= LIGHTPUSH_WINDOW)
        {
            window.pop_front();
        }
        if window.len() >= MAX_LIGHTPUSH_PREVERIFY_PER_PEER_PER_MIN {
            return false;
        }
        window.push_back(now);
        true
    }
}

/// Errors returned when encoding or decoding `X0XFLT` / `X0XLTP` frames.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LeafProtocolError {
    /// Wire frame exceeds the typed-DM carrier maximum (`49,152` bytes).
    #[error("leaf protocol frame exceeds maximum size ({0} bytes)")]
    FrameTooLarge(usize),

    /// Wire prefix does not match `X0XFLT` or `X0XLTP`.
    #[error("invalid leaf protocol wire prefix")]
    InvalidPrefix,

    /// Wire version byte is unsupported.
    #[error("unsupported leaf protocol wire version {0}")]
    UnsupportedVersion(u8),

    /// Unknown enum variant discriminant from a newer peer (counted via `wire_compat`).
    #[error("unknown leaf protocol enum variant")]
    UnknownVariant,

    /// `postcard` serialization failed.
    #[error("leaf protocol encode failed: {0}")]
    Encode(String),

    /// `postcard` deserialization failed.
    #[error("leaf protocol decode failed: {0}")]
    Decode(String),

    /// Trailing bytes remained after canonical `postcard` body (ADR 0085).
    #[error("leaf protocol frame contains {0} trailing byte(s)")]
    TrailingBytes(usize),

    /// Request failed semantic bounds validation.
    #[error("invalid leaf protocol message: {0}")]
    InvalidMessage(&'static str),
}

/// Filter subscription operation sent by a Leaf to a Full relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeafFilterOp {
    /// Add or refresh topic filters for up to `lease_secs`.
    Subscribe {
        /// 32-byte topic IDs (`blake3(topic_name)`).
        topics: Vec<[u8; 32]>,
        /// Requested lease duration in seconds (clamped to `[10, 600]`).
        lease_secs: u32,
    },
    /// Remove specific topic filters for this Leaf.
    Unsubscribe {
        /// 32-byte topic IDs to remove.
        topics: Vec<[u8; 32]>,
    },
    /// Refresh an active lease without changing topic subscriptions.
    Ping,
    /// Remove all topic filters and release the subscriber slot.
    UnsubscribeAll,
}

/// Outcome returned by a Full relay for a [`LeafFilterOp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeafFilterStatus {
    /// Operation succeeded.
    Accepted,
    /// Subscriber table or per-leaf topic quota was reached.
    QuotaExceeded,
    /// Peer is not running in `ParticipationMode::Full`.
    NotFullRelay,
    /// Request had no active lease for `Ping` or violated semantic bounds.
    InvalidRequest,
}

/// Wire message carried under the `X0XFLT` prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeafFilterMessage {
    /// Leaf → Full relay filter control request.
    Request {
        /// Caller-chosen correlation ID.
        request_id: u64,
        /// Requested filter mutation or keepalive.
        op: LeafFilterOp,
    },
    /// Full relay → Leaf control response.
    Response {
        /// Correlation ID copied from the request.
        request_id: u64,
        /// Outcome status.
        status: LeafFilterStatus,
        /// Number of active topics currently registered for this Leaf.
        active_topic_count: u16,
        /// Effective granted lease duration in seconds (`0` when unsubscribed/rejected).
        lease_secs: u32,
    },
    /// Full relay → Leaf filtered delivery of a complete origin-signed wire payload.
    ///
    /// Carrier contract (`A06`): relays forward the origin-signed payload bytes
    /// verbatim without mutating or re-signing under the relay's key; the Leaf
    /// MUST verify the origin signature and topic binding on receipt.
    Push {
        /// 32-byte topic ID matching one of the Leaf's subscribed filters.
        topic_id: [u8; 32],
        /// Verbatim origin-signed wire payload (never authored/re-signed by relay).
        payload: Vec<u8>,
    },
}

/// Outcome returned by a Full relay for a LightPush request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeafLightPushStatus {
    /// Origin-signed payload admitted for verbatim carrier relay onto gossip.
    Accepted,
    /// Peer is not running in `ParticipationMode::Full`.
    NotFullRelay,
    /// Per-leaf or relay-wide LightPush rate limit exceeded.
    RateLimited,
    /// Topic or payload failed validation.
    PayloadRejected,
}

/// Wire message carried under the `X0XLTP` prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeafLightPushMessage {
    /// Leaf → Full relay request to inject a complete origin-signed payload
    /// onto `topic`.
    ///
    /// Carrier contract (`A06`): `payload` MUST be a complete origin-signed
    /// wire envelope (for example a `V4Envelope` or signed inner gossip frame)
    /// whose signed topic matches `topic`. Wiring callers on a Full relay MUST
    /// verify the origin-signed envelope's topic binding and inject it via a
    /// verbatim carrier/relay path — never re-signing it under the relay's own
    /// identity.
    Request {
        /// Caller-chosen correlation ID.
        request_id: u64,
        /// Target gossip topic name (non-empty, `<= 256` bytes).
        topic: String,
        /// Complete verbatim origin-signed envelope bytes bound to `topic`.
        payload: Vec<u8>,
    },
    /// Full relay → Leaf LightPush acknowledgement.
    Response {
        /// Correlation ID copied from the request.
        request_id: u64,
        /// Admission status.
        status: LeafLightPushStatus,
    },
}

fn encode_versioned<T: Serialize>(
    prefix: &[u8],
    value: &T,
    max_wire_bytes: usize,
) -> Result<Vec<u8>, LeafProtocolError> {
    let body = postcard::to_stdvec(value).map_err(|e| LeafProtocolError::Encode(e.to_string()))?;
    let total = prefix.len().saturating_add(1).saturating_add(body.len());
    if total > max_wire_bytes {
        return Err(LeafProtocolError::FrameTooLarge(total));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(prefix);
    out.push(LEAF_PROTOCOL_VERSION);
    out.extend_from_slice(&body);
    Ok(out)
}

fn detect_leaf_filter_unknown_variant(body: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let msg_tag = crate::wire_compat::read_varint(body, &mut pos)?;
    if msg_tag >= 3 {
        return Some(format!("LeafFilterMessage variant {msg_tag}"));
    }
    if msg_tag == 0 {
        crate::wire_compat::read_varint(body, &mut pos)?;
        let op_tag = crate::wire_compat::read_varint(body, &mut pos)?;
        if op_tag >= 4 {
            return Some(format!("LeafFilterOp variant {op_tag}"));
        }
    } else if msg_tag == 1 {
        crate::wire_compat::read_varint(body, &mut pos)?;
        let status_tag = crate::wire_compat::read_varint(body, &mut pos)?;
        if status_tag >= 4 {
            return Some(format!("LeafFilterStatus variant {status_tag}"));
        }
    }
    None
}

fn detect_leaf_lightpush_unknown_variant(body: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let msg_tag = crate::wire_compat::read_varint(body, &mut pos)?;
    if msg_tag >= 2 {
        return Some(format!("LeafLightPushMessage variant {msg_tag}"));
    }
    if msg_tag == 1 {
        crate::wire_compat::read_varint(body, &mut pos)?;
        let status_tag = crate::wire_compat::read_varint(body, &mut pos)?;
        if status_tag >= 4 {
            return Some(format!("LeafLightPushStatus variant {status_tag}"));
        }
    }
    None
}

fn decode_versioned<T: for<'de> Deserialize<'de>>(
    wire_type: &'static str,
    prefix: &[u8],
    bytes: &[u8],
    max_wire_bytes: usize,
    detect_unknown: fn(&[u8]) -> Option<String>,
    report_unknown: bool,
) -> Result<T, LeafProtocolError> {
    if bytes.len() > max_wire_bytes {
        return Err(LeafProtocolError::FrameTooLarge(bytes.len()));
    }
    if bytes.len() < prefix.len() + 1 || !bytes.starts_with(prefix) {
        return Err(LeafProtocolError::InvalidPrefix);
    }
    let version = bytes[prefix.len()];
    if version != LEAF_PROTOCOL_VERSION {
        if report_unknown {
            let _ =
                crate::wire_compat::note_unknown(wire_type, format!("leaf wire version {version}"));
        }
        return Err(LeafProtocolError::UnsupportedVersion(version));
    }
    let body = &bytes[prefix.len() + 1..];
    let (decoded, remainder) = postcard::take_from_bytes::<T>(body).map_err(|e| {
        if let Some(detail) = detect_unknown(body) {
            if report_unknown {
                let _ = crate::wire_compat::note_unknown(wire_type, detail);
            }
            LeafProtocolError::UnknownVariant
        } else {
            LeafProtocolError::Decode(e.to_string())
        }
    })?;
    if !remainder.is_empty() {
        return Err(LeafProtocolError::TrailingBytes(remainder.len()));
    }
    Ok(decoded)
}

impl LeafFilterMessage {
    /// Encode this message into a versioned `X0XFLT` frame capped at
    /// [`MAX_LEAF_FILTER_WIRE_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, LeafProtocolError> {
        self.validate()?;
        encode_versioned(LEAF_FILTER_PREFIX, self, MAX_LEAF_FILTER_WIRE_BYTES)
    }

    /// Strictly decode a versioned `X0XFLT` frame (ADR 0085 exact body consumption).
    pub fn decode(bytes: &[u8]) -> Result<Self, LeafProtocolError> {
        let msg: Self = decode_versioned(
            "LeafFilterMessage",
            LEAF_FILTER_PREFIX,
            bytes,
            MAX_LEAF_FILTER_WIRE_BYTES,
            detect_leaf_filter_unknown_variant,
            true,
        )?;
        msg.validate()?;
        Ok(msg)
    }

    /// Decode a versioned `X0XFLT` frame without logging or incrementing
    /// `wire_compat` unknown-variant counters.
    ///
    /// Use in local/speculative classifiers where user text starting with
    /// `X0XFLT` may be probed alongside real Leaf frames.
    pub fn decode_quiet(bytes: &[u8]) -> Result<Self, LeafProtocolError> {
        let msg: Self = decode_versioned(
            "LeafFilterMessage",
            LEAF_FILTER_PREFIX,
            bytes,
            MAX_LEAF_FILTER_WIRE_BYTES,
            detect_leaf_filter_unknown_variant,
            false,
        )?;
        msg.validate()?;
        Ok(msg)
    }

    fn validate(&self) -> Result<(), LeafProtocolError> {
        match self {
            Self::Request { op, .. } => match op {
                LeafFilterOp::Subscribe { topics, .. } => {
                    if topics.is_empty() || topics.len() > MAX_TOPICS_PER_LEAF {
                        return Err(LeafProtocolError::InvalidMessage(
                            "subscribe topics must be 1..=MAX_TOPICS_PER_LEAF",
                        ));
                    }
                }
                LeafFilterOp::Unsubscribe { topics } => {
                    if topics.is_empty() || topics.len() > MAX_TOPICS_PER_LEAF {
                        return Err(LeafProtocolError::InvalidMessage(
                            "unsubscribe topics must be 1..=MAX_TOPICS_PER_LEAF",
                        ));
                    }
                }
                LeafFilterOp::Ping | LeafFilterOp::UnsubscribeAll => {}
            },
            Self::Push { payload, .. } => {
                if payload.is_empty() {
                    return Err(LeafProtocolError::InvalidMessage(
                        "filter push payload must be non-empty",
                    ));
                }
            }
            Self::Response { .. } => {}
        }
        Ok(())
    }
}

impl LeafLightPushMessage {
    /// Encode this message into a versioned `X0XLTP` frame capped at
    /// [`MAX_LEAF_LIGHTPUSH_WIRE_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, LeafProtocolError> {
        self.validate()?;
        encode_versioned(LEAF_LIGHTPUSH_PREFIX, self, MAX_LEAF_LIGHTPUSH_WIRE_BYTES)
    }

    /// Strictly decode a versioned `X0XLTP` frame (ADR 0085 exact body consumption).
    pub fn decode(bytes: &[u8]) -> Result<Self, LeafProtocolError> {
        let msg: Self = decode_versioned(
            "LeafLightPushMessage",
            LEAF_LIGHTPUSH_PREFIX,
            bytes,
            MAX_LEAF_LIGHTPUSH_WIRE_BYTES,
            detect_leaf_lightpush_unknown_variant,
            true,
        )?;
        msg.validate()?;
        Ok(msg)
    }

    /// Decode a versioned `X0XLTP` frame without logging or incrementing
    /// `wire_compat` unknown-variant counters.
    ///
    /// Use in local/speculative classifiers where user text starting with
    /// `X0XLTP` may be probed alongside real Leaf frames.
    pub fn decode_quiet(bytes: &[u8]) -> Result<Self, LeafProtocolError> {
        let msg: Self = decode_versioned(
            "LeafLightPushMessage",
            LEAF_LIGHTPUSH_PREFIX,
            bytes,
            MAX_LEAF_LIGHTPUSH_WIRE_BYTES,
            detect_leaf_lightpush_unknown_variant,
            false,
        )?;
        msg.validate()?;
        Ok(msg)
    }

    fn validate(&self) -> Result<(), LeafProtocolError> {
        if let Self::Request { topic, payload, .. } = self {
            if topic.is_empty() || topic.len() > MAX_LIGHTPUSH_TOPIC_LEN {
                return Err(LeafProtocolError::InvalidMessage(
                    "lightpush topic length must be 1..=256",
                ));
            }
            if payload.is_empty() {
                return Err(LeafProtocolError::InvalidMessage(
                    "lightpush payload must be non-empty",
                ));
            }
        }
        Ok(())
    }
}

/// Canonical 32-byte topic identifier for Leaf Filter matching.
#[must_use]
pub fn leaf_topic_id(topic: &str) -> [u8; 32] {
    *blake3::hash(topic.as_bytes()).as_bytes()
}

#[derive(Debug, Clone)]
struct LeafSubscription {
    topics: HashSet<[u8; 32]>,
    expires_at: Instant,
    lease_secs: u32,
}

/// Bounded Full-relay registry tracking Leaf Filter subscriptions and
/// fail-closed per-peer + relay-wide LightPush rate limits.
#[derive(Debug, Default)]
pub struct LeafFilterRegistry {
    subscribers: HashMap<AgentId, LeafSubscription>,
    lightpush_windows: HashMap<AgentId, VecDeque<Instant>>,
    lightpush_global: VecDeque<Instant>,
}

impl LeafFilterRegistry {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop expired Leaf subscriptions and expired rate-limit samples.
    pub fn evict_expired(&mut self, now: Instant) {
        self.subscribers.retain(|_, sub| sub.expires_at > now);
        self.lightpush_windows.retain(|_, times| {
            while times
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= LIGHTPUSH_WINDOW)
            {
                times.pop_front();
            }
            !times.is_empty()
        });
        while self
            .lightpush_global
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= LIGHTPUSH_WINDOW)
        {
            self.lightpush_global.pop_front();
        }
    }

    /// Current number of active (non-expired) Leaf subscribers.
    #[must_use]
    pub fn active_subscriber_count(&self, now: Instant) -> usize {
        self.subscribers
            .values()
            .filter(|sub| sub.expires_at > now)
            .count()
    }

    /// Process a [`LeafFilterOp`] from `peer` on a node with `participation`.
    pub fn handle_filter_request(
        &mut self,
        participation: ParticipationMode,
        peer: AgentId,
        request_id: u64,
        op: LeafFilterOp,
        now: Instant,
    ) -> LeafFilterMessage {
        if participation != ParticipationMode::Full {
            return LeafFilterMessage::Response {
                request_id,
                status: LeafFilterStatus::NotFullRelay,
                active_topic_count: 0,
                lease_secs: 0,
            };
        }

        self.subscribers.retain(|_, sub| sub.expires_at > now);

        match op {
            LeafFilterOp::Subscribe { topics, lease_secs } => {
                if topics.is_empty() || topics.len() > MAX_TOPICS_PER_LEAF {
                    return LeafFilterMessage::Response {
                        request_id,
                        status: LeafFilterStatus::InvalidRequest,
                        active_topic_count: self
                            .subscribers
                            .get(&peer)
                            .map_or(0, |s| s.topics.len() as u16),
                        lease_secs: 0,
                    };
                }
                if !self.subscribers.contains_key(&peer)
                    && self.subscribers.len() >= MAX_LEAF_SUBSCRIBERS
                {
                    return LeafFilterMessage::Response {
                        request_id,
                        status: LeafFilterStatus::QuotaExceeded,
                        active_topic_count: 0,
                        lease_secs: 0,
                    };
                }
                let effective_lease = if lease_secs == 0 {
                    DEFAULT_LEAF_LEASE_SECS
                } else {
                    lease_secs.clamp(MIN_LEAF_LEASE_SECS, MAX_LEAF_LEASE_SECS)
                };
                let existing_count = self
                    .subscribers
                    .get(&peer)
                    .map_or(0, |sub| sub.topics.len());
                let new_unique = topics
                    .iter()
                    .copied()
                    .collect::<HashSet<_>>()
                    .into_iter()
                    .filter(|t| {
                        self.subscribers
                            .get(&peer)
                            .is_none_or(|sub| !sub.topics.contains(t))
                    })
                    .count();
                if existing_count.saturating_add(new_unique) > MAX_TOPICS_PER_LEAF {
                    return LeafFilterMessage::Response {
                        request_id,
                        status: LeafFilterStatus::QuotaExceeded,
                        active_topic_count: existing_count as u16,
                        lease_secs: 0,
                    };
                }

                let sub = self
                    .subscribers
                    .entry(peer)
                    .or_insert_with(|| LeafSubscription {
                        topics: HashSet::new(),
                        expires_at: now + Duration::from_secs(u64::from(effective_lease)),
                        lease_secs: effective_lease,
                    });
                for topic in topics {
                    sub.topics.insert(topic);
                }
                sub.lease_secs = effective_lease;
                sub.expires_at = now + Duration::from_secs(u64::from(effective_lease));

                LeafFilterMessage::Response {
                    request_id,
                    status: LeafFilterStatus::Accepted,
                    active_topic_count: sub.topics.len() as u16,
                    lease_secs: effective_lease,
                }
            }
            LeafFilterOp::Unsubscribe { topics } => {
                if topics.is_empty() || topics.len() > MAX_TOPICS_PER_LEAF {
                    return LeafFilterMessage::Response {
                        request_id,
                        status: LeafFilterStatus::InvalidRequest,
                        active_topic_count: self
                            .subscribers
                            .get(&peer)
                            .map_or(0, |s| s.topics.len() as u16),
                        lease_secs: 0,
                    };
                }
                let (remaining, lease) = if let Some(sub) = self.subscribers.get_mut(&peer) {
                    for topic in topics {
                        sub.topics.remove(&topic);
                    }
                    let count = sub.topics.len();
                    let lease = sub.lease_secs;
                    if count == 0 {
                        self.subscribers.remove(&peer);
                        (0u16, 0u32)
                    } else {
                        sub.expires_at = now + Duration::from_secs(u64::from(lease));
                        (count as u16, lease)
                    }
                } else {
                    (0u16, 0u32)
                };
                LeafFilterMessage::Response {
                    request_id,
                    status: LeafFilterStatus::Accepted,
                    active_topic_count: remaining,
                    lease_secs: lease,
                }
            }
            LeafFilterOp::Ping => {
                let Some(sub) = self.subscribers.get_mut(&peer) else {
                    return LeafFilterMessage::Response {
                        request_id,
                        status: LeafFilterStatus::InvalidRequest,
                        active_topic_count: 0,
                        lease_secs: 0,
                    };
                };
                sub.expires_at = now + Duration::from_secs(u64::from(sub.lease_secs));
                LeafFilterMessage::Response {
                    request_id,
                    status: LeafFilterStatus::Accepted,
                    active_topic_count: sub.topics.len() as u16,
                    lease_secs: sub.lease_secs,
                }
            }
            LeafFilterOp::UnsubscribeAll => {
                self.subscribers.remove(&peer);
                LeafFilterMessage::Response {
                    request_id,
                    status: LeafFilterStatus::Accepted,
                    active_topic_count: 0,
                    lease_secs: 0,
                }
            }
        }
    }

    /// Return all active Leaf subscribers matched by `topic_id`.
    #[must_use]
    pub fn matching_leaves(&self, topic_id: &[u8; 32], now: Instant) -> Vec<AgentId> {
        self.subscribers
            .iter()
            .filter(|(_, sub)| sub.expires_at > now && sub.topics.contains(topic_id))
            .map(|(peer, _)| *peer)
            .collect()
    }

    /// Check role, topic/payload bounds, relay-wide rate budget, and fail-closed
    /// per-peer rate limit for an inbound `X0XLTP` LightPush request.
    ///
    /// Callers MUST still verify the origin-signed envelope's topic binding and
    /// forward `payload` verbatim as a carrier without re-signing (`A06`).
    pub fn admit_lightpush(
        &mut self,
        participation: ParticipationMode,
        peer: AgentId,
        request_id: u64,
        topic: &str,
        payload: &[u8],
        now: Instant,
    ) -> Result<LeafLightPushMessage, LeafLightPushMessage> {
        if participation != ParticipationMode::Full {
            return Err(LeafLightPushMessage::Response {
                request_id,
                status: LeafLightPushStatus::NotFullRelay,
            });
        }
        if topic.is_empty()
            || topic.len() > MAX_LIGHTPUSH_TOPIC_LEN
            || payload.is_empty()
            || payload.len() > MAX_LEAF_LIGHTPUSH_WIRE_BYTES
        {
            return Err(LeafLightPushMessage::Response {
                request_id,
                status: LeafLightPushStatus::PayloadRejected,
            });
        }

        while self
            .lightpush_global
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= LIGHTPUSH_WINDOW)
        {
            self.lightpush_global.pop_front();
        }
        if self.lightpush_global.len() >= MAX_LIGHTPUSH_GLOBAL_PER_MIN {
            return Err(LeafLightPushMessage::Response {
                request_id,
                status: LeafLightPushStatus::RateLimited,
            });
        }

        if !self.lightpush_windows.contains_key(&peer)
            && self.lightpush_windows.len() >= MAX_LIGHTPUSH_TRACKED_PEERS
        {
            self.evict_expired(now);
            // Fail closed when all tracked peer windows are still active so a
            // Sybil burst cannot evict a rate-limited peer to reset its quota.
            if self.lightpush_windows.len() >= MAX_LIGHTPUSH_TRACKED_PEERS {
                return Err(LeafLightPushMessage::Response {
                    request_id,
                    status: LeafLightPushStatus::RateLimited,
                });
            }
        }

        let window = self.lightpush_windows.entry(peer).or_default();
        while window
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= LIGHTPUSH_WINDOW)
        {
            window.pop_front();
        }
        if window.len() >= MAX_LIGHTPUSH_PER_PEER_PER_MIN {
            return Err(LeafLightPushMessage::Response {
                request_id,
                status: LeafLightPushStatus::RateLimited,
            });
        }
        window.push_back(now);
        self.lightpush_global.push_back(now);
        Ok(LeafLightPushMessage::Response {
            request_id,
            status: LeafLightPushStatus::Accepted,
        })
    }
}

#[derive(Debug, Clone)]
enum PendingLeafOp {
    Subscribe(Vec<[u8; 32]>),
    Unsubscribe(Vec<[u8; 32]>),
    Ping,
    UnsubscribeAll,
    Opaque,
}

/// Leaf-side attachment state tracking [`TARGET_LEAF_FILTER_RELAYS`] (`2`)
/// correlated Full filter relay leases and relay-confirmed topic sets.
#[derive(Debug, Default)]
pub struct LeafRelayClient {
    attached_relays: HashMap<AgentId, Instant>,
    confirmed_topics: HashMap<AgentId, HashSet<[u8; 32]>>,
    pending_requests: HashMap<u64, (AgentId, Instant, PendingLeafOp)>,
}

impl LeafRelayClient {
    /// Create a new empty Leaf relay attachment tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an outbound filter control request so only a correlated
    /// `Accepted` response from `relay` can mutate attachment state.
    pub fn register_pending_request(&mut self, request_id: u64, relay: AgentId, now: Instant) {
        self.insert_pending(request_id, relay, PendingLeafOp::Opaque, now);
    }

    /// Record an outbound filter control operation so its topic mutations are
    /// applied to confirmed relay state only when `Accepted` arrives.
    pub fn register_pending_op(
        &mut self,
        request_id: u64,
        relay: AgentId,
        op: &LeafFilterOp,
        now: Instant,
    ) {
        let tracked = match op {
            LeafFilterOp::Subscribe { topics, .. } => PendingLeafOp::Subscribe(topics.clone()),
            LeafFilterOp::Unsubscribe { topics } => PendingLeafOp::Unsubscribe(topics.clone()),
            LeafFilterOp::Ping => PendingLeafOp::Ping,
            LeafFilterOp::UnsubscribeAll => PendingLeafOp::UnsubscribeAll,
        };
        self.insert_pending(request_id, relay, tracked, now);
    }

    fn insert_pending(&mut self, request_id: u64, relay: AgentId, op: PendingLeafOp, now: Instant) {
        self.pending_requests
            .retain(|_, (_, at, _)| now.saturating_duration_since(*at) < LIGHTPUSH_WINDOW);
        if !self.pending_requests.contains_key(&request_id)
            && self.pending_requests.len() >= MAX_PENDING_LEAF_REQUESTS
        {
            if let Some(oldest) = self
                .pending_requests
                .iter()
                .min_by_key(|(_, (_, at, _))| *at)
                .map(|(id, _)| *id)
            {
                self.pending_requests.remove(&oldest);
            }
        }
        self.pending_requests.insert(request_id, (relay, now, op));
    }

    /// Apply a correlated `LeafFilterMessage::Response` from `relay`.
    ///
    /// Ignores unsolicited responses, mismatched senders, and non-`Accepted`
    /// statuses (so `QuotaExceeded`/`InvalidRequest` with `lease_secs == 0`
    /// never detach an already-active relay). Never displaces a live relay
    /// when already at [`TARGET_LEAF_FILTER_RELAYS`].
    pub fn handle_response(
        &mut self,
        relay: AgentId,
        request_id: u64,
        status: LeafFilterStatus,
        active_topic_count: u16,
        lease_secs: u32,
        now: Instant,
    ) -> bool {
        let Some((expected_relay, _, _)) = self.pending_requests.get(&request_id) else {
            return false;
        };
        if *expected_relay != relay {
            return false;
        }
        let Some((_, _, op)) = self.pending_requests.remove(&request_id) else {
            return false;
        };
        if status != LeafFilterStatus::Accepted {
            if matches!(op, PendingLeafOp::Ping) && status == LeafFilterStatus::InvalidRequest {
                self.attached_relays.remove(&relay);
                self.confirmed_topics.remove(&relay);
            }
            return false;
        }
        self.prune_expired(now);
        if active_topic_count == 0 || lease_secs == 0 {
            self.attached_relays.remove(&relay);
            self.confirmed_topics.remove(&relay);
            return false;
        }
        if !self.attached_relays.contains_key(&relay)
            && self.attached_relays.len() >= TARGET_LEAF_FILTER_RELAYS
        {
            return false;
        }
        let clamped = lease_secs.clamp(MIN_LEAF_LEASE_SECS, MAX_LEAF_LEASE_SECS);
        self.attached_relays
            .insert(relay, now + Duration::from_secs(u64::from(clamped)));
        match op {
            PendingLeafOp::Subscribe(topics) => {
                let set = self.confirmed_topics.entry(relay).or_default();
                for t in topics {
                    set.insert(t);
                }
            }
            PendingLeafOp::Unsubscribe(topics) => {
                if let Some(set) = self.confirmed_topics.get_mut(&relay) {
                    for t in topics {
                        set.remove(&t);
                    }
                }
            }
            PendingLeafOp::UnsubscribeAll => {
                self.confirmed_topics.remove(&relay);
            }
            PendingLeafOp::Ping | PendingLeafOp::Opaque => {}
        }
        true
    }

    /// Compute the next filter control operation required to reconcile `relay`'s
    /// confirmed topic set with `desired` (or renew an expiring lease).
    ///
    /// Emits `Unsubscribe` before `Subscribe` so removed topics free relay
    /// quota before new topics are added.
    #[must_use]
    pub fn next_sync_op(
        &self,
        relay: &AgentId,
        desired: &[[u8; 32]],
        now: Instant,
        renew_before: Duration,
    ) -> Option<LeafFilterOp> {
        let exp = *self.attached_relays.get(relay)?;
        if exp <= now {
            return None;
        }
        if desired.is_empty() {
            return Some(LeafFilterOp::UnsubscribeAll);
        }
        let desired_set: HashSet<[u8; 32]> = desired.iter().copied().collect();
        let confirmed = self.confirmed_topics.get(relay);
        let mut removed: Vec<[u8; 32]> = confirmed
            .into_iter()
            .flat_map(|s| s.iter().copied())
            .filter(|t| !desired_set.contains(t))
            .collect();
        if !removed.is_empty() {
            removed.sort_unstable();
            removed.truncate(MAX_TOPICS_PER_LEAF);
            return Some(LeafFilterOp::Unsubscribe { topics: removed });
        }
        let mut added: Vec<[u8; 32]> = desired
            .iter()
            .copied()
            .filter(|t| confirmed.is_none_or(|s| !s.contains(t)))
            .collect();
        if !added.is_empty() {
            added.sort_unstable();
            added.truncate(MAX_TOPICS_PER_LEAF);
            return Some(LeafFilterOp::Subscribe {
                topics: added,
                lease_secs: DEFAULT_LEAF_LEASE_SECS,
            });
        }
        if exp.saturating_duration_since(now) <= renew_before {
            return Some(LeafFilterOp::Ping);
        }
        None
    }

    /// Cancel a pending request registered before a send attempt that failed to dispatch.
    pub fn cancel_pending_request(&mut self, request_id: u64) {
        self.pending_requests.remove(&request_id);
    }

    /// Remove a detached or unreachable relay and drop its pending requests.
    pub fn remove_relay(&mut self, relay: &AgentId) {
        self.attached_relays.remove(relay);
        self.confirmed_topics.remove(relay);
        self.pending_requests.retain(|_, (r, _, _)| r != relay);
    }

    pub(crate) fn retain_pending_relays<F>(&mut self, mut keep: F)
    where
        F: FnMut(&AgentId) -> bool,
    {
        self.pending_requests.retain(|_, (r, _, _)| keep(r));
    }

    /// Clear all attached relays and pending requests, returning the previously
    /// attached relay IDs (used when a Leaf promotes to Full so it can send
    /// `UnsubscribeAll` cleanly).
    pub fn clear_relays(&mut self) -> Vec<AgentId> {
        self.pending_requests.clear();
        self.confirmed_topics.clear();
        self.attached_relays.drain().map(|(id, _)| id).collect()
    }

    /// Attached relays whose leases expire within `renew_before` of `now`.
    #[must_use]
    pub fn relays_needing_renewal(&self, now: Instant, renew_before: Duration) -> Vec<AgentId> {
        self.attached_relays
            .iter()
            .filter(|(_, exp)| **exp > now && exp.saturating_duration_since(now) <= renew_before)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Prune expired relay leases.
    pub fn prune_expired(&mut self, now: Instant) {
        self.attached_relays.retain(|id, exp| {
            let keep = *exp > now;
            if !keep {
                self.confirmed_topics.remove(id);
            }
            keep
        });
    }

    /// Active attached Full filter relays at `now`.
    #[must_use]
    pub fn active_relays(&self, now: Instant) -> Vec<AgentId> {
        self.attached_relays
            .iter()
            .filter(|(_, exp)| **exp > now)
            .map(|(id, _)| *id)
            .collect()
    }

    /// `true` when this node is a `Leaf` attached to at least
    /// [`TARGET_LEAF_FILTER_RELAYS`] (`2`) unexpired Full filter relays and
    /// should suppress global pass-through gossip relay.
    #[must_use]
    pub fn should_suppress_global_relay(
        &self,
        participation: ParticipationMode,
        now: Instant,
    ) -> bool {
        participation == ParticipationMode::Leaf
            && self
                .attached_relays
                .values()
                .filter(|exp| **exp > now)
                .count()
                >= TARGET_LEAF_FILTER_RELAYS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(byte: u8) -> AgentId {
        AgentId([byte; 32])
    }

    fn agent_u16(n: u16) -> AgentId {
        let mut id = [0u8; 32];
        id[0..2].copy_from_slice(&n.to_le_bytes());
        AgentId(id)
    }

    #[test]
    fn leaf_filter_and_lightpush_round_trip_and_enforce_adr0085_dm_cap_and_unknown_variants() {
        let _guard = crate::wire_compat::unknown_variant_test_guard();
        let topic_id = leaf_topic_id("x0x.groups.public.v1");
        let req = LeafFilterMessage::Request {
            request_id: 42,
            op: LeafFilterOp::Subscribe {
                topics: vec![topic_id],
                lease_secs: 300,
            },
        };
        let encoded = req.encode().expect("encode filter req");
        assert!(encoded.starts_with(LEAF_FILTER_PREFIX));
        assert!(encoded.len() <= crate::dm::BASELINE_MAX_PAYLOAD_BYTES);
        assert_eq!(LeafFilterMessage::decode(&encoded).expect("decode"), req);

        let mut trailing = encoded.clone();
        trailing.push(0x99);
        assert_eq!(
            LeafFilterMessage::decode(&trailing),
            Err(LeafProtocolError::TrailingBytes(1))
        );

        let mut future_ver = encoded;
        future_ver[LEAF_FILTER_PREFIX.len()] = 9;
        assert_eq!(
            LeafFilterMessage::decode(&future_ver),
            Err(LeafProtocolError::UnsupportedVersion(9))
        );

        let mut bad_enum = Vec::from(LEAF_FILTER_PREFIX);
        bad_enum.push(LEAF_PROTOCOL_VERSION);
        bad_enum.push(99);
        assert_eq!(
            LeafFilterMessage::decode(&bad_enum),
            Err(LeafProtocolError::UnknownVariant)
        );

        let oversized_lp = LeafLightPushMessage::Request {
            request_id: 8,
            topic: "x0x.group.demo.meta".to_string(),
            payload: vec![0xAA; crate::dm::BASELINE_MAX_PAYLOAD_BYTES],
        };
        assert!(matches!(
            oversized_lp.encode(),
            Err(LeafProtocolError::FrameTooLarge(_))
        ));

        let lp = LeafLightPushMessage::Request {
            request_id: 7,
            topic: "x0x.group.demo.meta".to_string(),
            payload: vec![1, 2, 3, 4],
        };
        let lp_bytes = lp.encode().expect("encode lightpush");
        assert!(lp_bytes.starts_with(LEAF_LIGHTPUSH_PREFIX));
        assert_eq!(
            LeafLightPushMessage::decode(&lp_bytes).expect("decode lightpush"),
            lp
        );
        let mut lp_trailing = lp_bytes;
        lp_trailing.push(0x00);
        assert_eq!(
            LeafLightPushMessage::decode(&lp_trailing),
            Err(LeafProtocolError::TrailingBytes(1))
        );
    }

    #[test]
    fn leaf_decode_quiet_never_counts_unknown_variants() {
        let _guard = crate::wire_compat::unknown_variant_test_guard();
        let before_flt = crate::wire_compat::unknown_variant_count("LeafFilterMessage");
        let before_ltp = crate::wire_compat::unknown_variant_count("LeafLightPushMessage");

        let flt = LeafFilterMessage::Request {
            request_id: 1,
            op: LeafFilterOp::Ping,
        };
        let flt_wire = flt.encode().expect("encode filter");
        assert_eq!(
            LeafFilterMessage::decode_quiet(&flt_wire).expect("decode_quiet filter"),
            flt
        );

        let ltp = LeafLightPushMessage::Request {
            request_id: 2,
            topic: "t".to_string(),
            payload: vec![1, 2, 3],
        };
        let ltp_wire = ltp.encode().expect("encode lightpush");
        assert_eq!(
            LeafLightPushMessage::decode_quiet(&ltp_wire).expect("decode_quiet lightpush"),
            ltp
        );

        assert!(matches!(
            LeafFilterMessage::decode_quiet(b"X0XFLT is how my message starts"),
            Err(LeafProtocolError::UnsupportedVersion(_))
        ));
        assert!(matches!(
            LeafLightPushMessage::decode_quiet(b"X0XLTP hello"),
            Err(LeafProtocolError::UnsupportedVersion(_))
        ));
        assert_eq!(
            LeafFilterMessage::decode_quiet(b"X0XFLT\x01\x63"),
            Err(LeafProtocolError::UnknownVariant)
        );
        assert_eq!(
            LeafLightPushMessage::decode_quiet(b"X0XLTP\x01\x63"),
            Err(LeafProtocolError::UnknownVariant)
        );

        assert_eq!(
            crate::wire_compat::unknown_variant_count("LeafFilterMessage"),
            before_flt
        );
        assert_eq!(
            crate::wire_compat::unknown_variant_count("LeafLightPushMessage"),
            before_ltp
        );
    }

    #[test]
    fn full_relay_enforces_role_quotas_expiry_and_matching_leaves() {
        let now = Instant::now();
        let mut reg = LeafFilterRegistry::new();
        let leaf_a = agent(1);
        let topic_a = leaf_topic_id("x0x.group.alpha");

        assert_eq!(
            reg.handle_filter_request(
                ParticipationMode::Leaf,
                leaf_a,
                1,
                LeafFilterOp::Subscribe {
                    topics: vec![topic_a],
                    lease_secs: 120,
                },
                now,
            ),
            LeafFilterMessage::Response {
                request_id: 1,
                status: LeafFilterStatus::NotFullRelay,
                active_topic_count: 0,
                lease_secs: 0,
            }
        );

        let resp = reg.handle_filter_request(
            ParticipationMode::Full,
            leaf_a,
            2,
            LeafFilterOp::Subscribe {
                topics: vec![topic_a],
                lease_secs: 120,
            },
            now,
        );
        assert_eq!(
            resp,
            LeafFilterMessage::Response {
                request_id: 2,
                status: LeafFilterStatus::Accepted,
                active_topic_count: 1,
                lease_secs: 120,
            }
        );
        assert_eq!(reg.matching_leaves(&topic_a, now), vec![leaf_a]);
        assert!(reg
            .matching_leaves(&topic_a, now + Duration::from_secs(121))
            .is_empty());

        let ping_resp = reg.handle_filter_request(
            ParticipationMode::Full,
            leaf_a,
            3,
            LeafFilterOp::Ping,
            now + Duration::from_secs(60),
        );
        assert_eq!(
            ping_resp,
            LeafFilterMessage::Response {
                request_id: 3,
                status: LeafFilterStatus::Accepted,
                active_topic_count: 1,
                lease_secs: 120,
            }
        );
        assert_eq!(
            reg.matching_leaves(&topic_a, now + Duration::from_secs(150)),
            vec![leaf_a]
        );

        let mut too_many = Vec::new();
        for i in 0..MAX_TOPICS_PER_LEAF {
            too_many.push([i as u8; 32]);
        }
        let quota_resp = reg.handle_filter_request(
            ParticipationMode::Full,
            leaf_a,
            4,
            LeafFilterOp::Subscribe {
                topics: too_many,
                lease_secs: 120,
            },
            now + Duration::from_secs(60),
        );
        assert_eq!(
            quota_resp,
            LeafFilterMessage::Response {
                request_id: 4,
                status: LeafFilterStatus::QuotaExceeded,
                active_topic_count: 1,
                lease_secs: 0,
            }
        );
    }

    #[test]
    fn lightpush_enforces_full_role_per_peer_and_fail_closed_table_and_global_budget() {
        let now = Instant::now();
        let mut reg = LeafFilterRegistry::new();
        let leaf = agent(9);

        assert_eq!(
            reg.admit_lightpush(
                ParticipationMode::Leaf,
                leaf,
                1,
                "x0x.topic",
                b"signed-envelope",
                now,
            ),
            Err(LeafLightPushMessage::Response {
                request_id: 1,
                status: LeafLightPushStatus::NotFullRelay,
            })
        );

        for i in 0..MAX_LIGHTPUSH_PER_PEER_PER_MIN {
            assert!(reg
                .admit_lightpush(
                    ParticipationMode::Full,
                    leaf,
                    i as u64,
                    "x0x.topic",
                    b"signed-envelope",
                    now,
                )
                .is_ok());
        }
        assert_eq!(
            reg.admit_lightpush(
                ParticipationMode::Full,
                leaf,
                999,
                "x0x.topic",
                b"signed-envelope",
                now,
            ),
            Err(LeafLightPushMessage::Response {
                request_id: 999,
                status: LeafLightPushStatus::RateLimited,
            })
        );

        let mut full_reg = LeafFilterRegistry::new();
        for peer_idx in 0..MAX_LIGHTPUSH_TRACKED_PEERS {
            assert!(full_reg
                .admit_lightpush(
                    ParticipationMode::Full,
                    agent_u16(peer_idx as u16),
                    peer_idx as u64,
                    "x0x.topic",
                    b"signed-envelope",
                    now,
                )
                .is_ok());
        }
        assert_eq!(
            full_reg.admit_lightpush(
                ParticipationMode::Full,
                agent_u16(9_999),
                9_999,
                "x0x.topic",
                b"signed-envelope",
                now,
            ),
            Err(LeafLightPushMessage::Response {
                request_id: 9_999,
                status: LeafLightPushStatus::RateLimited,
            })
        );
        assert!(full_reg
            .admit_lightpush(
                ParticipationMode::Full,
                agent_u16(9_999),
                10_000,
                "x0x.topic",
                b"signed-envelope",
                now + Duration::from_secs(61),
            )
            .is_ok());

        let mut global_reg = LeafFilterRegistry::new();
        for i in 0..MAX_LIGHTPUSH_GLOBAL_PER_MIN {
            let p = agent_u16((i / MAX_LIGHTPUSH_PER_PEER_PER_MIN) as u16);
            assert!(global_reg
                .admit_lightpush(
                    ParticipationMode::Full,
                    p,
                    i as u64,
                    "x0x.topic",
                    b"signed-envelope",
                    now,
                )
                .is_ok());
        }
        assert_eq!(
            global_reg.admit_lightpush(
                ParticipationMode::Full,
                agent_u16(400),
                99_999,
                "x0x.topic",
                b"signed-envelope",
                now,
            ),
            Err(LeafLightPushMessage::Response {
                request_id: 99_999,
                status: LeafLightPushStatus::RateLimited,
            })
        );
    }

    #[test]
    fn leaf_relay_client_requires_correlation_two_live_relays_and_resists_hostile_displacement() {
        let now = Instant::now();
        let mut client = LeafRelayClient::new();
        let r1 = agent(1);
        let r2 = agent(2);
        let hostile = agent(3);

        assert!(!client.handle_response(r1, 999, LeafFilterStatus::Accepted, 1, 120, now));
        assert!(!client.should_suppress_global_relay(ParticipationMode::Leaf, now));

        client.register_pending_request(1, r1, now);
        assert!(!client.handle_response(hostile, 1, LeafFilterStatus::Accepted, 1, 120, now));
        assert!(client.handle_response(r1, 1, LeafFilterStatus::Accepted, 1, 120, now));
        assert!(!client.should_suppress_global_relay(ParticipationMode::Leaf, now));

        client.register_pending_request(2, r1, now);
        assert!(!client.handle_response(r1, 2, LeafFilterStatus::QuotaExceeded, 1, 0, now));
        assert_eq!(client.active_relays(now), vec![r1]);

        client.register_pending_request(3, r2, now);
        assert!(client.handle_response(r2, 3, LeafFilterStatus::Accepted, 1, 120, now));
        assert!(client.should_suppress_global_relay(ParticipationMode::Leaf, now));
        assert!(!client.should_suppress_global_relay(ParticipationMode::Full, now));

        client.register_pending_request(4, hostile, now);
        assert!(!client.handle_response(hostile, 4, LeafFilterStatus::Accepted, 1, 600, now));
        let active = client.active_relays(now);
        assert_eq!(active.len(), TARGET_LEAF_FILTER_RELAYS);
        assert!(active.contains(&r1));
        assert!(active.contains(&r2));
        assert!(!active.contains(&hostile));

        assert!(!client
            .should_suppress_global_relay(ParticipationMode::Leaf, now + Duration::from_secs(121)));
    }

    #[test]
    fn leaf_push_dedupe_cooldown_preverify_renewal_and_handle_snapshot() {
        let now = Instant::now();

        let mut dedupe = LeafPushDedupeCache::new();
        let digest = [0x42u8; 32];
        assert!(!dedupe.check_and_insert(digest, now));
        assert!(dedupe.check_and_insert(digest, now + Duration::from_secs(10)));
        assert!(!dedupe.check_and_insert(digest, now + PUSH_DEDUPE_TTL + Duration::from_secs(1)));

        let mut cooldown = NotFullRelayCooldown::new();
        let leaf_peer = agent(9);
        assert!(!cooldown.is_cooled_down(&leaf_peer, now));
        cooldown.record(leaf_peer, now);
        assert!(cooldown.is_cooled_down(&leaf_peer, now + Duration::from_secs(60)));
        assert!(!cooldown.is_cooled_down(
            &leaf_peer,
            now + NOT_FULL_RELAY_COOLDOWN + Duration::from_secs(1)
        ));

        let mut pre = PreVerifyLightPushLimiter::new();
        for _ in 0..MAX_LIGHTPUSH_PREVERIFY_PER_PEER_PER_MIN {
            assert!(pre.allow(leaf_peer, now));
        }
        assert!(!pre.allow(leaf_peer, now));
        assert!(pre.allow(leaf_peer, now + Duration::from_secs(61)));

        let handle = LeafProtocolHandle::new();
        handle.capability_advertised.store(true, Ordering::Relaxed);
        let r1 = agent(1);
        let r2 = agent(2);
        {
            let mut client = handle.client.lock().expect("client");
            client.register_pending_request(1, r1, now);
            client.cancel_pending_request(1);
            assert!(!client.handle_response(r1, 1, LeafFilterStatus::Accepted, 1, 300, now));

            client.register_pending_request(2, r1, now);
            assert!(client.handle_response(r1, 2, LeafFilterStatus::Accepted, 1, 300, now));
            assert!(client
                .relays_needing_renewal(now + Duration::from_secs(100), Duration::from_secs(90))
                .is_empty());
            assert_eq!(
                client.relays_needing_renewal(
                    now + Duration::from_secs(220),
                    Duration::from_secs(90)
                ),
                vec![r1]
            );

            client.register_pending_request(3, r2, now);
            assert!(client.handle_response(r2, 3, LeafFilterStatus::Accepted, 1, 300, now));
        }
        let snap = handle.snapshot(ParticipationMode::Leaf, now);
        assert!(snap.capability_advertised);
        assert_eq!(snap.attached_filter_relays, 2);
        assert!(snap.suppressing_global_relay);

        let cleared = handle.client.lock().expect("client").clear_relays();
        assert_eq!(cleared.len(), 2);
        let after = handle.snapshot(ParticipationMode::Full, now);
        assert_eq!(after.attached_filter_relays, 0);
        assert!(!after.suppressing_global_relay);
    }

    #[test]
    fn leaf_relay_client_topic_sync_emits_unsubscribe_before_subscribe_and_confirms_only_on_accept()
    {
        let now = Instant::now();
        let r1 = agent(1);
        let t1 = leaf_topic_id("topic-1");
        let t2 = leaf_topic_id("topic-2");
        let t3 = leaf_topic_id("topic-3");
        let mut client = LeafRelayClient::new();

        let initial_sub = LeafFilterOp::Subscribe {
            topics: vec![t1, t2],
            lease_secs: DEFAULT_LEAF_LEASE_SECS,
        };
        client.register_pending_op(1, r1, &initial_sub, now);
        assert!(client.handle_response(r1, 1, LeafFilterStatus::Accepted, 2, 300, now));
        assert!(client
            .next_sync_op(&r1, &[t1, t2], now, Duration::from_secs(90))
            .is_none());

        let first_op = client
            .next_sync_op(&r1, &[t1, t3], now, Duration::from_secs(90))
            .expect("unsubscribe first");
        assert_eq!(first_op, LeafFilterOp::Unsubscribe { topics: vec![t2] });

        client.register_pending_op(2, r1, &first_op, now);
        assert!(!client.handle_response(r1, 2, LeafFilterStatus::QuotaExceeded, 2, 0, now));
        assert_eq!(
            client.next_sync_op(&r1, &[t1, t3], now, Duration::from_secs(90)),
            Some(LeafFilterOp::Unsubscribe { topics: vec![t2] })
        );

        client.register_pending_op(3, r1, &first_op, now);
        assert!(client.handle_response(r1, 3, LeafFilterStatus::Accepted, 1, 300, now));
        let second_op = client
            .next_sync_op(&r1, &[t1, t3], now, Duration::from_secs(90))
            .expect("subscribe t3 next");
        assert_eq!(
            second_op,
            LeafFilterOp::Subscribe {
                topics: vec![t3],
                lease_secs: DEFAULT_LEAF_LEASE_SECS,
            }
        );
        client.register_pending_op(4, r1, &second_op, now);
        assert!(client.handle_response(r1, 4, LeafFilterStatus::Accepted, 2, 300, now));
        assert!(client
            .next_sync_op(&r1, &[t1, t3], now, Duration::from_secs(90))
            .is_none());

        assert_eq!(
            client.next_sync_op(
                &r1,
                &[t1, t3],
                now + Duration::from_secs(220),
                Duration::from_secs(90)
            ),
            Some(LeafFilterOp::Ping)
        );
    }

    #[test]
    fn leaf_push_dedupe_is_symmetric_across_plumtree_and_push_without_dropping_plumtree_repeats() {
        let now = Instant::now();
        let mut cache = LeafPushDedupeCache::new();

        let d_pt = [0x10; 32];
        assert!(!cache.mark_plumtree_delivered(d_pt, now));
        assert!(!cache.mark_plumtree_delivered(d_pt, now + Duration::from_secs(1)));
        assert!(!cache.claim_leaf_push_delivery(d_pt, now + Duration::from_secs(2)));

        let d_push = [0x20; 32];
        assert!(cache.claim_leaf_push_delivery(d_push, now));
        assert!(!cache.claim_leaf_push_delivery(d_push, now + Duration::from_secs(1)));
        assert!(cache.mark_plumtree_delivered(d_push, now + Duration::from_secs(2)));

        let d_release = [0x30; 32];
        assert!(cache.claim_leaf_push_delivery(d_release, now));
        cache.release_leaf_push_claim(d_release);
        assert!(!cache.mark_plumtree_delivered(d_release, now + Duration::from_secs(1)));
    }

    #[test]
    fn unsubscribe_renews_remaining_lease_and_invalid_ping_detaches_relay() {
        let t0 = Instant::now();
        let r1 = agent(1);
        let leaf = agent(2);
        let topic_a = leaf_topic_id("lease-a");
        let topic_b = leaf_topic_id("lease-b");
        let mut reg = LeafFilterRegistry::new();
        let mut client = LeafRelayClient::new();

        let sub_op = LeafFilterOp::Subscribe {
            topics: vec![topic_a, topic_b],
            lease_secs: 300,
        };
        client.register_pending_op(1, r1, &sub_op, t0);
        let LeafFilterMessage::Response {
            request_id,
            status,
            active_topic_count,
            lease_secs,
        } = reg.handle_filter_request(ParticipationMode::Full, leaf, 1, sub_op, t0)
        else {
            panic!("expected subscribe response");
        };
        assert!(client.handle_response(r1, request_id, status, active_topic_count, lease_secs, t0));

        let t_unsub = t0 + Duration::from_secs(150);
        let unsub_op = LeafFilterOp::Unsubscribe {
            topics: vec![topic_b],
        };
        client.register_pending_op(2, r1, &unsub_op, t_unsub);
        let LeafFilterMessage::Response {
            request_id,
            status,
            active_topic_count,
            lease_secs,
        } = reg.handle_filter_request(ParticipationMode::Full, leaf, 2, unsub_op, t_unsub)
        else {
            panic!("expected unsubscribe response");
        };
        assert_eq!(status, LeafFilterStatus::Accepted);
        assert_eq!(active_topic_count, 1);
        assert_eq!(lease_secs, 300);
        assert!(client.handle_response(
            r1,
            request_id,
            status,
            active_topic_count,
            lease_secs,
            t_unsub,
        ));

        let t_past_original = t0 + Duration::from_secs(350);
        assert_eq!(reg.matching_leaves(&topic_a, t_past_original), vec![leaf]);
        assert!(reg.matching_leaves(&topic_b, t_past_original).is_empty());

        let t_ping = t_unsub + Duration::from_secs(220);
        assert_eq!(
            client.next_sync_op(&r1, &[topic_a], t_ping, Duration::from_secs(90)),
            Some(LeafFilterOp::Ping)
        );
        client.register_pending_op(3, r1, &LeafFilterOp::Ping, t_ping);
        assert!(!client.handle_response(r1, 3, LeafFilterStatus::InvalidRequest, 0, 0, t_ping));
        assert!(client.active_relays(t_ping).is_empty());
    }

    #[test]
    fn leaf_push_skipped_by_reason_default_increment_merge_and_json_shape() {
        let handle = LeafProtocolHandle::new();
        let now = Instant::now();
        let initial = handle.snapshot(ParticipationMode::Full, now);
        assert_eq!(
            initial.leaf_push_skipped_by_reason,
            LeafPushSkippedByReasonSnapshot::default()
        );

        handle
            .metrics
            .push_skipped_by_reason
            .withheld_by_roster
            .fetch_add(1, Ordering::Relaxed);
        handle
            .metrics
            .push_skipped_by_reason
            .queue_full
            .fetch_add(2, Ordering::Relaxed);
        handle
            .metrics
            .push_skipped_by_reason
            .semaphore_full
            .fetch_add(3, Ordering::Relaxed);
        handle
            .metrics
            .push_skipped_by_reason
            .oversize
            .fetch_add(4, Ordering::Relaxed);
        handle
            .metrics
            .push_skipped_no_direct
            .fetch_add(5, Ordering::Relaxed);

        let tap_skips = LeafPushSkippedByReasonSnapshot {
            dm_excluded: 6,
            guard_drop_or_deliver_only: 7,
            withheld_by_roster: 2,
            queue_full: 1,
            semaphore_full: 0,
            oversize: 0,
            no_direct_conn: 0,
        };
        let mut snap = handle.snapshot(ParticipationMode::Full, now);
        snap.leaf_push_skipped_by_reason = snap.leaf_push_skipped_by_reason.merge(&tap_skips);

        let json = serde_json::to_value(&snap).expect("leaf protocol diagnostics json");
        let reasons = &json["leaf_push_skipped_by_reason"];
        assert_eq!(reasons["dm_excluded"], 6);
        assert_eq!(reasons["guard_drop_or_deliver_only"], 7);
        assert_eq!(reasons["withheld_by_roster"], 3);
        assert_eq!(reasons["queue_full"], 3);
        assert_eq!(reasons["semaphore_full"], 3);
        assert_eq!(reasons["oversize"], 4);
        assert_eq!(reasons["no_direct_conn"], 5);
    }
}
