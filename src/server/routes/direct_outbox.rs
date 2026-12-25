//! #1109 slice S1: the durable `POST /direct/send` outbox.
//!
//! A send with `deliver_until_ms` is not attempted inside the HTTP call.
//! The route checks the request, writes an obligation to
//! `<data_dir>/direct_send_outbox.db` and answers 202. A worker then
//! sends the obligation with the durable (v2) config under its
//! `logical_id`, until one of these occurs:
//!
//! - the send returns `Ok` (the recipient's durable ACK): delivered;
//! - the receipt ledger already shows `delivered` or `delivered_late` for
//!   the request id (a late ACK of an earlier attempt): delivered, and
//!   nothing is sent again;
//! - the deadline passes: dropped as `expired`;
//! - the send fails with an error that a retry cannot repair: dropped as
//!   `failed` with the route's error code.
//!
//! A retryable error (a cold recipient with no v2 advert yet, a timeout, a
//! peer that is offline) keeps the obligation and schedules the next
//! attempt. The store survives a restart on SQLite WAL (`synchronous=FULL`,
//! mode 0600).
//!
//! The terminal outcomes (`delivered`, `expired`, `failed`, `cancelled`)
//! are kept with the same TTL and cap as the DM receipt ledger,
//! so `GET /direct/receipts/{logical_id}` can report them. Every receipt
//! names the BLAKE3 digest of the bytes it proves delivered: a receipt for
//! other bytes under the same `logical_id` never settles an obligation.
//!
//! Before each attempt the worker checks the recipient again: a blocked or
//! revoked contact ends the obligation as `failed` (`recipient_blocked`).
//!
//! The retry schedule runs on a monotonic clock in memory; only the
//! deadline and `first_seen_ms` use the wall clock. At load held
//! obligations are spread deterministically over 0–30 s.
//!
//! The database holds payloads unsealed, created with owner-only
//! permissions (0600).

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

use crate::dm::{DmError, DmReceiptStatus, DmSendConfig, RECEIPT_LEDGER_CAP};
use crate::identity::{AgentId, MachineId};
use crate::storage::outbox::{OutboxCaps, OutboxMap, OutboxRecord};

#[path = "direct_outbox_store.rs"]
mod store;

use crate::dm_requests::OwedAckPeer;
use store::{OutcomeRow, RescheduleRow, SqliteOutboxStore};

pub(in crate::server) const DIRECT_SEND_OUTBOX_FILE: &str = "direct_send_outbox.db";
pub(in crate::server) const DIRECT_SEND_OUTBOX_LEGACY_FILE: &str = "direct_send_outbox.json";
pub(in crate::server) const DIRECT_SEND_DELIVERED_EVENT: &str = "direct_send.delivered";
pub(in crate::server) const DIRECT_SEND_FAILED_EVENT: &str = "direct_send.failed";
pub(in crate::server) const DIRECT_SEND_CANCELLED_EVENT: &str = "direct_send.cancelled";
pub(in crate::server) const DIRECT_SEND_EXPIRED_EVENT: &str = "direct_send.expired";

pub(in crate::server) fn is_direct_send_event(event_type: &str) -> bool {
    matches!(
        event_type,
        DIRECT_SEND_DELIVERED_EVENT
            | DIRECT_SEND_FAILED_EVENT
            | DIRECT_SEND_CANCELLED_EVENT
            | DIRECT_SEND_EXPIRED_EVENT
    )
}

/// Sidecar format version.
const DIRECT_SEND_OUTBOX_VERSION: u32 = 1;

/// Caps: 64 entries / 4 MiB per recipient, 1024 entries / 32 MiB in all.
pub(in crate::server) const DIRECT_SEND_OUTBOX_CAPS: OutboxCaps = OutboxCaps {
    per_partition: 64,
    per_partition_bytes: 4 * 1024 * 1024,
    total: 1024,
    total_bytes: 32 * 1024 * 1024,
};

/// The part of [`DIRECT_SEND_OUTBOX_CAPS`] one rider sub-agent may hold.
const RIDER_DM_SENDER_CAPS: OutboxCaps = OutboxCaps {
    per_partition: 32,
    per_partition_bytes: 2 * 1024 * 1024,
    total: 128,
    total_bytes: 4 * 1024 * 1024,
};

/// The part of [`DIRECT_SEND_OUTBOX_CAPS`] all riders together may hold. The
/// rest is reserved for the owner.
const RIDER_DM_ALL_CAPS: OutboxCaps = OutboxCaps {
    per_partition: 48,
    per_partition_bytes: 3 * 1024 * 1024,
    total: 768,
    total_bytes: 24 * 1024 * 1024,
};

/// Queued sends, held or ended in the last [`DIRECT_SEND_OUTCOMES_KEEP_MS`],
/// that one rider and all riders may keep in the terminal ledger. An ended
/// send still uses a ledger slot, and a full ledger refuses the owner too.
const RIDER_DM_SENDER_LEDGER_CAP: usize = DIRECT_SEND_OUTCOMES_CAP / 8;
const RIDER_DM_ALL_LEDGER_CAP: usize = DIRECT_SEND_OUTCOMES_CAP / 2;

pub(in crate::server) const DIRECT_SEND_RETRY_SECS: &[u64] = &[2, 5, 15, 45, 120, 300, 900, 1800];

pub(in crate::server) const DIRECT_SEND_OFFLINE_PROBE_MS: u64 = 1_800_000;

pub(in crate::server) const DIRECT_SEND_RESTART_SPREAD_MS: u64 = 30_000;

pub(in crate::server) fn retry_delay_ms(request_id: &[u8; 16], retry_count: u32) -> u64 {
    let base_ms = crate::storage::outbox::retry_delay_secs(DIRECT_SEND_RETRY_SECS, retry_count)
        .saturating_mul(1000);
    let min_ms = base_ms.saturating_mul(80) / 100;
    let max_ms = base_ms.saturating_mul(120) / 100;
    let span = max_ms.saturating_sub(min_ms);
    if span == 0 {
        return min_ms;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"x0x-outbox-retry-jitter-v1");
    hasher.update(request_id);
    hasher.update(&retry_count.to_le_bytes());
    let hash = hasher.finalize();
    let raw = u64::from_le_bytes(hash.as_bytes()[..8].try_into().unwrap_or([0; 8]));
    min_ms.saturating_add(raw % span.saturating_add(1))
}

fn schedule_next_retry_at_ms(now: DirectSendNow, deliver_until_ms: u64, delay_ms: u64) -> u64 {
    let remaining_ms = deliver_until_ms.saturating_sub(now.wall_ms);
    now.mono_ms.saturating_add(delay_ms.min(remaining_ms))
}

pub(in crate::server) fn restart_spread_ms(request_id: &str) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"x0x-outbox-restart-spread-v1");
    hasher.update(request_id.as_bytes());
    let hash = hasher.finalize();
    let raw = u64::from_le_bytes(hash.as_bytes()[..8].try_into().unwrap_or([0; 8]));
    raw % DIRECT_SEND_RESTART_SPREAD_MS.saturating_add(1)
}

/// Matches the `DmError::PeerLikelyOffline` code in `routes::direct::dm_error_status_code`.
const PEER_LIKELY_OFFLINE_CODE: &str = "peer_likely_offline";

const DIRECT_SEND_PEER_CONNECTED_WAKE_LIMIT: usize = 32;

/// How often the worker runs a pass.
pub(in crate::server) const DIRECT_SEND_TICK: Duration = Duration::from_secs(2);

/// The latest `deliver_until_ms` the route accepts, relative to now.
pub(in crate::server) const DIRECT_SEND_MAX_HORIZON_MS: u64 = 24 * 60 * 60 * 1000;

/// The longest one worker attempt may take (sets both `timeout_per_attempt`
/// and the outer worker deadline; a smaller remaining `deliver_until_ms`
/// shortens both).
/// #2378: raised from 10 s to 15 s so one worker attempt gives a ~3 s publish
/// plus ACK wait 15 s total before the outer worker deadline fires (`deadline`).
const DIRECT_SEND_ATTEMPT_BUDGET: Duration = Duration::from_secs(15);

/// The most sends one worker pass starts. The others stay due.
const DIRECT_SEND_PASS_BUDGET: usize = 16;

/// The shortest time between two advert nudges for one recipient
/// (monotonic ms). A flood of adverts runs at most one extra pass per
/// recipient in this time, and never resends faster than the first retry.
pub(in crate::server) const DIRECT_SEND_NUDGE_MIN_MS: u64 = 2_000;

/// Maximum backoff delay after the first post-wake failure in a cycle.
/// A returning peer's transport link often opens before its gossip inbox
/// and capability adverts converge, so the first post-wake attempt can fail
/// fast while an existing `retry_count` would otherwise wait 120–1800 s;
/// capping one follow-up per non-woken backoff cycle bounds convergence lag
/// without letting wake churn pin `retry_count` at step 1.
pub(in crate::server) const DIRECT_SEND_WAKE_FOLLOWUP_CAP_MS: u64 = 15_000;

/// Unix time in ms (0 if the clock is before the epoch).
pub(in crate::server) fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

/// The two clocks a worker pass reads.
#[derive(Debug, Clone, Copy)]
pub(in crate::server) struct DirectSendNow {
    /// Unix ms: compared with `deliver_until_ms`.
    pub(in crate::server) wall_ms: u64,
    /// Monotonic ms since this process first read it: the retry schedule.
    pub(in crate::server) mono_ms: u64,
}

impl DirectSendNow {
    /// The current wall and monotonic time.
    pub(in crate::server) fn current() -> Self {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let start = START.get_or_init(Instant::now);
        Self {
            wall_ms: now_unix_ms(),
            mono_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }
}

/// What the DM receipt ledger knows about one request id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) struct LedgerReceipt {
    pub(in crate::server) status: DmReceiptStatus,
    /// BLAKE3 of the bytes the recorded send carried, when known.
    pub(in crate::server) digest: Option<[u8; 32]>,
    /// #2007: the recipient machine the recorded send was pinned to, when
    /// known.
    pub(in crate::server) machine: Option<MachineId>,
}

impl LedgerReceipt {
    /// Read the agent's ledger for `request_id`.
    pub(in crate::server) fn of(acks: &crate::dm::InFlightAcks, request_id: &[u8; 16]) -> Self {
        Self {
            status: acks.receipt_status(request_id),
            digest: acks.receipt_digest(request_id),
            machine: acks
                .receipt_machine(request_id)
                .or_else(|| acks.queued_approval_machine(request_id)),
        }
    }

    fn delivered(&self) -> bool {
        matches!(
            self.status,
            DmReceiptStatus::Delivered | DmReceiptStatus::DeliveredLate
        )
    }

    /// The ledger proves delivery of exactly the bytes with `digest`.
    pub(in crate::server) fn delivered_bytes(&self, digest: &[u8; 32]) -> bool {
        self.delivered() && self.digest.as_ref() == Some(digest)
    }

    /// The ledger proves delivery of exactly the bytes with `digest`, by an
    /// ACK that arrived after the send gave up.
    fn delivered_late_bytes(&self, digest: &[u8; 32]) -> bool {
        self.status == DmReceiptStatus::DeliveredLate && self.delivered_bytes(digest)
    }

    /// The ledger proves delivery of other bytes than `digest`.
    pub(in crate::server) fn delivered_other_bytes(&self, digest: &[u8; 32]) -> bool {
        self.delivered() && self.digest.is_some_and(|d| d != *digest)
    }
}

/// The request options of `POST /direct/send` that shape the send config.
/// The worker builds the same config the route would build from them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::server) struct DirectSendOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) prefer_raw_quic_if_connected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) raw_quic_receive_ack_ms: Option<u64>,
    #[serde(default)]
    pub(in crate::server) stop_fallback_on_raw_error: bool,
    #[serde(default)]
    pub(in crate::server) require_gossip: bool,
    /// Set only on a rider's own `POST /rider/dm/send`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) rider_dm: Option<RiderDmSender>,
}

/// The rider on whose authority a queued DM is sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::server) struct RiderDmSender {
    pub(in crate::server) sub_agent_id: String,
    pub(in crate::server) token_id: u64,
    pub(in crate::server) target_sub_agent_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::server) struct DirectSendObligation {
    /// Recipient agent id (64 hex). The outbox partition.
    pub(in crate::server) recipient: String,
    /// The caller's `logical_id`.
    pub(in crate::server) logical_id: String,
    /// The derived DM request id (32 hex). The entry id.
    pub(in crate::server) request_id: String,
    /// The payload bytes (stored as a SQLite BLOB; base64 serde is used only
    /// when decoding legacy JSON sidecars).
    #[serde(with = "payload_b64")]
    pub(in crate::server) payload: Vec<u8>,
    /// Unix ms after which the obligation is dropped as `expired`.
    pub(in crate::server) deliver_until_ms: u64,
    /// Unix ms when the obligation was accepted.
    pub(in crate::server) first_seen_ms: u64,
    /// Backoff steps taken so far (failed attempts and offline-gated skips).
    pub(in crate::server) retry_count: u32,
    /// When the next attempt is due, in ms of this process's monotonic
    /// clock ([`DirectSendNow::mono_ms`]). Spread deterministically over
    /// `0..=DIRECT_SEND_RESTART_SPREAD_MS` from load time at startup.
    pub(in crate::server) next_retry_at_ms: u64,
    /// The route error code of the last failed attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) last_error: Option<String>,
    /// Request options that shape the send config.
    #[serde(default)]
    pub(in crate::server) options: DirectSendOptions,
}

impl DirectSendObligation {
    /// The request id as bytes, if the stored hex is valid.
    pub(in crate::server) fn request_id_bytes(&self) -> Option<[u8; 16]> {
        let bytes = hex::decode(&self.request_id).ok()?;
        bytes.try_into().ok()
    }

    /// BLAKE3 of the payload: the bytes a receipt must name.
    pub(in crate::server) fn payload_digest(&self) -> [u8; 32] {
        blake3::hash(&self.payload).into()
    }
}

#[derive(Default)]
struct OutboxUsage {
    partition: usize,
    partition_bytes: usize,
    total: usize,
    total_bytes: usize,
}

impl OutboxUsage {
    fn of<'a>(
        held: impl Iterator<Item = &'a DirectSendObligation>,
        recipient: &str,
    ) -> OutboxUsage {
        let mut usage = Self::default();
        for obligation in held {
            let size = obligation.byte_size();
            usage.total += 1;
            usage.total_bytes = usage.total_bytes.saturating_add(size);
            if obligation.recipient == recipient {
                usage.partition += 1;
                usage.partition_bytes = usage.partition_bytes.saturating_add(size);
            }
        }
        usage
    }

    fn admits(&self, size: usize, caps: &OutboxCaps) -> bool {
        self.partition < caps.per_partition
            && self.partition_bytes.saturating_add(size) <= caps.per_partition_bytes
            && self.total < caps.total
            && self.total_bytes.saturating_add(size) <= caps.total_bytes
    }
}

mod payload_b64 {
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .map_err(serde::de::Error::custom)
    }
}

/// Sidecar shape: version + obligations grouped by recipient.
#[derive(Debug, Serialize, Deserialize)]
struct DirectSendOutboxFile {
    version: u32,
    #[serde(default)]
    by_recipient: HashMap<String, Vec<DirectSendObligation>>,
}

impl OutboxRecord for DirectSendObligation {
    const LABEL: &'static str = "direct send outbox";

    fn partition(&self) -> &str {
        &self.recipient
    }

    fn id(&self) -> &str {
        &self.request_id
    }

    /// A logical id can be queued again with other bytes after the first
    /// obligation left; an attempt's outcome belongs only to the bytes it
    /// sent.
    fn same_entry(&self, other: &Self) -> bool {
        self.request_id == other.request_id && self.payload == other.payload
    }

    fn first_seen_ms(&self) -> u64 {
        self.first_seen_ms
    }

    fn byte_size(&self) -> usize {
        self.payload.len()
    }

    fn next_retry_at_ms(&self) -> u64 {
        self.next_retry_at_ms
    }

    fn retry_count(&self) -> u32 {
        self.retry_count
    }

    fn set_schedule(&mut self, retry_count: u32, next_retry_at_ms: u64) {
        self.retry_count = retry_count;
        self.next_retry_at_ms = next_retry_at_ms;
    }

    fn record_attempt(&mut self, attempted: &Self) {
        self.last_error.clone_from(&attempted.last_error);
    }

    fn check(&self) -> Result<(), String> {
        if self.request_id_bytes().is_none() {
            return Err(format!("invalid request_id {}", self.request_id));
        }
        if crate::server::parse_agent_id_hex(&self.recipient).is_err() {
            return Err(format!("invalid recipient on {}", self.request_id));
        }
        if crate::dm::DmLogicalId::parse(&self.logical_id).is_err() {
            return Err(format!("invalid logical_id on {}", self.request_id));
        }
        if self.payload.len() > crate::dm::MAX_PAYLOAD_BYTES {
            return Err(format!("payload over the DM limit on {}", self.request_id));
        }
        Ok(())
    }

    fn encode(map: &OutboxMap<Self>) -> Result<Vec<u8>, String> {
        let file = DirectSendOutboxFile {
            version: DIRECT_SEND_OUTBOX_VERSION,
            by_recipient: map.clone(),
        };
        serde_json::to_vec(&file).map_err(|e| format!("failed to encode direct send outbox: {e}"))
    }

    fn decode(bytes: &[u8], path: &Path) -> Result<OutboxMap<Self>, String> {
        let file: DirectSendOutboxFile = serde_json::from_slice(bytes)
            .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
        if file.version != DIRECT_SEND_OUTBOX_VERSION {
            return Err(format!(
                "{}: unsupported direct send outbox version {} (expected {DIRECT_SEND_OUTBOX_VERSION})",
                path.display(),
                file.version
            ));
        }
        Ok(file.by_recipient)
    }
}

/// What became of an obligation that left the outbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::server) enum DirectSendTerminal {
    /// A send returned `Ok`, or an ACK proved delivery of the same bytes.
    Delivered,
    /// The deadline passed before a delivery.
    Expired,
    /// A send failed with an error a retry cannot repair, or the recipient
    /// is blocked (route code, plus optional recipient policy reason).
    Failed {
        code: String,
        reason: Option<String>,
    },
    /// The caller cancelled the queued send.
    Cancelled,
    /// The recipient queued the DM in `dm_requests.db` pending owner approval.
    PendingApproval,
    /// A recipient ACK for the only bytes ever attempted arrived after the
    /// send ended as `expired`, `failed`, `cancelled` or `pending` (#1109 S2).
    DeliveredLate,
}

impl DirectSendTerminal {
    pub(in crate::server) fn failed(code: impl Into<String>) -> Self {
        Self::Failed {
            code: code.into(),
            reason: None,
        }
    }

    pub(in crate::server) fn failed_with_reason(
        code: impl Into<String>,
        reason: Option<String>,
    ) -> Self {
        Self::Failed {
            code: code.into(),
            reason,
        }
    }

    pub(in crate::server) fn wire(&self) -> (&'static str, Option<String>, Option<String>) {
        match self {
            Self::Delivered => ("delivered", None, None),
            Self::Expired => ("expired", None, None),
            Self::Failed { code, reason } => ("failed", Some(code.clone()), reason.clone()),
            Self::Cancelled => ("cancelled", None, None),
            Self::PendingApproval => (
                "pending",
                None,
                Some(crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string()),
            ),
            Self::DeliveredLate => ("delivered_late", None, None),
        }
    }

    fn from_wire(status: &str, error: Option<String>, reason: Option<String>) -> Option<Self> {
        match (status, error, reason) {
            ("delivered", None, None) => Some(Self::Delivered),
            ("expired", None, None) => Some(Self::Expired),
            ("cancelled", None, None) => Some(Self::Cancelled),
            ("delivered_late", None, None) => Some(Self::DeliveredLate),
            ("pending", None, Some(reason))
                if reason == crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL =>
            {
                Some(Self::PendingApproval)
            }
            ("failed", Some(code), reason) => Some(Self::Failed { code, reason }),
            _ => None,
        }
    }

    fn delivered(&self) -> bool {
        matches!(self, Self::Delivered | Self::DeliveredLate)
    }

    /// #2454: the history delivery state this outcome reads as. A cancelled
    /// send reads `failed`; the receipt keeps the `cancelled` detail.
    fn history_state(&self) -> crate::history::DmDeliveryState {
        use crate::history::DmDeliveryState;
        match self {
            Self::Delivered | Self::DeliveredLate => DmDeliveryState::Delivered,
            Self::PendingApproval => DmDeliveryState::PendingApproval,
            Self::Expired => DmDeliveryState::Expired,
            Self::Failed { .. } | Self::Cancelled => DmDeliveryState::Failed,
        }
    }

    /// The receipt this outcome reads as.
    fn receipt(self, payload_digest: [u8; 32]) -> DirectSendReceipt {
        let (status, error, reason) = self.wire();
        DirectSendReceipt {
            status,
            error,
            reason,
            payload_digest: Some(payload_digest),
        }
    }
}

/// Sidecar file name of the persisted terminal outcomes (#1109 S2).
pub(in crate::server) const DIRECT_SEND_OUTCOMES_FILE: &str = "direct_send_outcomes.json";

/// Outcomes sidecar format version.
const DIRECT_SEND_OUTCOMES_VERSION: u32 = 1;

/// How long a terminal outcome or attempt record is kept (wall clock),
/// across restarts.
pub(in crate::server) const DIRECT_SEND_OUTCOMES_KEEP_MS: u64 = 24 * 60 * 60 * 1000;

/// Retention window for a `queued_pending_approval` entry, matching the
/// recipient's `dm_requests.db` TTL (7 days).
pub(in crate::server) const DIRECT_SEND_PENDING_APPROVAL_KEEP_MS: u64 =
    crate::dm_requests::REQUEST_TTL_MS;

/// `direct_send.expired` reasons for a send that waited for approval.
const PENDING_APPROVAL_TIMED_OUT: &str = "approval_timeout";
const PENDING_APPROVAL_EVICTED: &str = "approval_evicted";

/// How long the database keeps a pending approval past its expiry. A daemon
/// that stopped before it announced the expiry does it after the next load.
const DIRECT_SEND_PENDING_APPROVAL_DB_GRACE_MS: u64 = 24 * 60 * 60 * 1000;

/// The most terminal outcomes (and, separately, attempt records) kept; the
/// oldest goes first.
pub(in crate::server) const DIRECT_SEND_OUTCOMES_CAP: usize = RECEIPT_LEDGER_CAP;

/// The most distinct payload digests remembered for one request id. The
/// enqueue rules keep it at one; more only means "not exactly one".
const DIRECT_SEND_ATTEMPT_DIGESTS_CAP: usize = 4;

/// #2007: the most distinct recipient machines remembered for one request
/// id. An attempt pinned to a machine past the cap is not remembered, so a
/// late ACK from that machine changes nothing.
const DIRECT_SEND_ATTEMPT_MACHINES_CAP: usize = 4;

/// A sidecar over this size is corrupt (an entry is well under 300 bytes).
const DIRECT_SEND_OUTCOMES_MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
struct TerminalEntry {
    outcome: DirectSendTerminal,
    /// BLAKE3 of the obligation's payload.
    digest: [u8; 32],
    /// Unix ms when the outcome was recorded.
    recorded_at_ms: u64,
    seq: u64,
    recipient: Option<String>,
    expired_reason: Option<&'static str>,
}

impl TerminalEntry {
    fn is_pending(&self) -> bool {
        matches!(self.outcome, DirectSendTerminal::PendingApproval)
    }
}

/// A pending approval that ended without an ACK. `seq` names the `expired`
/// entry that replaced it, so a newer outcome cancels the announcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExpiredApproval {
    request_id: [u8; 16],
    seq: u64,
    reason: &'static str,
}

/// The payloads ever attempted under one request id (#1109 S2). Written
/// before the send, so a late ACK after a restart can be matched to the
/// only bytes it can acknowledge.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AttemptEntry {
    /// Recipient agent id (64 hex).
    recipient: String,
    /// Caller or auto-generated logical id when known.
    logical_id: Option<String>,
    /// Distinct payload digests attempted, oldest first.
    digests: Vec<[u8; 32]>,
    /// #2007: distinct recipient machines the attempts were pinned to,
    /// oldest first. Written after each attempt from the DM receipt
    /// ledger; empty means no machine is known.
    machines: Vec<MachineId>,
    /// Unix ms of the latest attempt.
    last_ms: u64,
    /// Unix ms when the recipient first held the current request for
    /// approval.
    approval_since_ms: Option<u64>,
}

/// One persisted outcome.
#[derive(Debug, Serialize, Deserialize)]
struct OutcomeRecord {
    request_id: String,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    payload_digest: String,
    recorded_at_ms: u64,
}

/// One persisted attempt record.
#[derive(Debug, Serialize, Deserialize)]
struct AttemptRecord {
    request_id: String,
    recipient: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    logical_id: Option<String>,
    digests: Vec<String>,
    /// #2007: absent in records written before #2007; read as empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    machines: Vec<String>,
    last_ms: u64,
}

/// Outcomes sidecar shape: version, outcomes oldest first, attempts.
#[derive(Debug, Serialize, Deserialize)]
struct OutcomesFile {
    version: u32,
    #[serde(default)]
    outcomes: Vec<OutcomeRecord>,
    #[serde(default)]
    attempts: Vec<AttemptRecord>,
}

/// Terminal outcomes and attempt records, bounded by
/// [`DIRECT_SEND_OUTCOMES_KEEP_MS`] and [`DIRECT_SEND_OUTCOMES_CAP`],
/// persisted so a receipt answers the same after a restart. The order
/// queue is capped too: a stale pair (an entry rewritten or removed since)
/// still counts against the cap.
#[derive(Debug, Default, Clone)]
struct TerminalLedger {
    entries: HashMap<[u8; 16], TerminalEntry>,
    order: VecDeque<([u8; 16], u64)>,
    /// Live pending approvals by (recorded ms, seq, id): the first is the
    /// next to expire. They have their own cap, so other outcomes never push
    /// one out.
    pending_order: BTreeSet<(u64, u64, [u8; 16])>,
    /// Pending approvals that ended without an ACK, not yet announced.
    expired_approvals: Vec<ExpiredApproval>,
    next_seq: u64,
    attempts: HashMap<[u8; 16], AttemptEntry>,
    logical_ids: HashMap<[u8; 16], (String, u64)>,
    rider_owners: HashMap<[u8; 16], (Option<String>, u64)>,
    emitted_sync_delivered: HashMap<[u8; 16], ([u8; 32], u64)>,
    sync_sends: HashMap<[u8; 16], (SyncSend, u64)>,
}

/// What a `direct_send.delivered` event needs to name a synchronous durable
/// send, which has no outbox obligation.
#[derive(Debug, Clone)]
pub(in crate::server) struct SyncSend {
    pub(in crate::server) request_id: [u8; 16],
    pub(in crate::server) logical_id: Option<String>,
    pub(in crate::server) recipient: AgentId,
    /// BLAKE3 of the payload sent.
    pub(in crate::server) payload_digest: [u8; 32],
    /// The verified rider that authored the payload, if any.
    pub(in crate::server) sub_agent_id: Option<String>,
}

fn evict_over_cap<V>(map: &mut HashMap<[u8; 16], (V, u64)>) {
    evict_over_cap_except(map, |_| false);
}

/// As [`evict_over_cap`], but an id `keep` names is neither dropped nor
/// counted.
fn evict_over_cap_except<V>(
    map: &mut HashMap<[u8; 16], (V, u64)>,
    keep: impl Fn(&[u8; 16]) -> bool,
) {
    if map.len() <= DIRECT_SEND_OUTCOMES_CAP {
        return;
    }
    let mut capped = map.keys().filter(|id| !keep(id)).count();
    while capped > DIRECT_SEND_OUTCOMES_CAP {
        let Some(oldest) = map
            .iter()
            .filter(|(id, _)| !keep(id))
            .min_by_key(|(_, (_, ts))| *ts)
            .map(|(id, _)| *id)
        else {
            break;
        };
        map.remove(&oldest);
        capped -= 1;
    }
}

fn decode_hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    hex::decode(text).ok()?.try_into().ok()
}

fn kept(recorded_ms: u64, now_ms: u64) -> bool {
    recorded_ms.saturating_add(DIRECT_SEND_OUTCOMES_KEEP_MS) > now_ms
}

fn kept_outcome(outcome: &DirectSendTerminal, recorded_ms: u64, now_ms: u64) -> bool {
    let window = match outcome {
        DirectSendTerminal::PendingApproval => DIRECT_SEND_PENDING_APPROVAL_KEEP_MS,
        _ => DIRECT_SEND_OUTCOMES_KEEP_MS,
    };
    recorded_ms.saturating_add(window) > now_ms
}

impl TerminalLedger {
    fn prune(&mut self, now_ms: u64) {
        while let Some(&(recorded_ms, _, id)) = self.pending_order.first() {
            if kept_outcome(&DirectSendTerminal::PendingApproval, recorded_ms, now_ms) {
                break;
            }
            self.expire_approval(id, PENDING_APPROVAL_TIMED_OUT, now_ms);
        }
        while let Some(&(id, seq)) = self.order.front() {
            if let Some(entry) = self.entries.get(&id).filter(|e| e.seq == seq) {
                if kept(entry.recorded_at_ms, now_ms) {
                    break;
                }
                self.entries.remove(&id);
            }
            self.order.pop_front();
        }
        let entries = &self.entries;
        self.attempts.retain(|id, a| {
            kept(a.last_ms, now_ms) || entries.get(id).is_some_and(TerminalEntry::is_pending)
        });
        // A pending approval lives up to 7 days, so its logical id and rider
        // attribution stay as long as it does.
        self.logical_ids
            .retain(|id, (_, ts)| kept(*ts, now_ms) || Self::pending_in(entries, id));
        self.rider_owners
            .retain(|id, (_, ts)| kept(*ts, now_ms) || Self::pending_in(entries, id));
        self.emitted_sync_delivered
            .retain(|_, (_, ts)| kept(*ts, now_ms));
        self.sync_sends.retain(|_, (_, ts)| kept(*ts, now_ms));
    }

    fn pending_in(entries: &HashMap<[u8; 16], TerminalEntry>, id: &[u8; 16]) -> bool {
        entries.get(id).is_some_and(TerminalEntry::is_pending)
    }

    /// Is `request_id` a live pending approval?
    fn is_pending_id(&self, request_id: &[u8; 16]) -> bool {
        Self::pending_in(&self.entries, request_id)
    }

    /// Is metadata noted at `ts` for `request_id` still kept? It is kept
    /// while the approval is pending, even past the 24-hour window.
    fn meta_kept(&self, request_id: &[u8; 16], ts: u64, now_ms: u64) -> bool {
        kept(ts, now_ms) || self.is_pending_id(request_id)
    }

    fn note_sync_send(&mut self, send: SyncSend, now_ms: u64) {
        self.prune(now_ms);
        self.sync_sends.insert(send.request_id, (send, now_ms));
        evict_over_cap(&mut self.sync_sends);
    }

    /// The `/direct/send` send of the bytes with `digest` to `recipient`.
    /// `None` when this ledger has no record of it: the DM ledger also
    /// tracks internal durable sends, which must not emit events.
    fn sync_send_for(
        &self,
        request_id: [u8; 16],
        recipient: AgentId,
        digest: [u8; 32],
        now_ms: u64,
    ) -> Option<SyncSend> {
        if let Some((send, _)) = self.sync_sends.get(&request_id).filter(|(send, ts)| {
            kept(*ts, now_ms) && send.payload_digest == digest && send.recipient == recipient
        }) {
            return Some(send.clone());
        }
        self.entries
            .get(&request_id)
            .filter(|e| kept(e.recorded_at_ms, now_ms) && e.digest == digest)?;
        Some(SyncSend {
            request_id,
            logical_id: self.logical_id_of(&request_id, now_ms),
            recipient,
            payload_digest: digest,
            sub_agent_id: self.rider_owner_of(&request_id, now_ms),
        })
    }

    fn note_obligation_meta(
        &mut self,
        request_id: [u8; 16],
        logical_id: &str,
        rider_owner: Option<String>,
        now_ms: u64,
    ) {
        self.insert_obligation_meta(request_id, logical_id, rider_owner, now_ms);
        self.cap_obligation_meta();
    }

    fn insert_obligation_meta(
        &mut self,
        request_id: [u8; 16],
        logical_id: &str,
        rider_owner: Option<String>,
        now_ms: u64,
    ) {
        self.logical_ids
            .insert(request_id, (logical_id.to_string(), now_ms));
        self.rider_owners.insert(request_id, (rider_owner, now_ms));
    }

    fn cap_obligation_meta(&mut self) {
        let entries = &self.entries;
        let keep = |id: &[u8; 16]| Self::pending_in(entries, id);
        evict_over_cap_except(&mut self.logical_ids, keep);
        evict_over_cap_except(&mut self.rider_owners, keep);
    }

    fn logical_id_of(&self, request_id: &[u8; 16], now_ms: u64) -> Option<String> {
        self.logical_ids
            .get(request_id)
            .filter(|(_, ts)| self.meta_kept(request_id, *ts, now_ms))
            .map(|(id, _)| id.clone())
    }

    fn cached_rider_owner_of(&self, request_id: &[u8; 16], now_ms: u64) -> Option<Option<String>> {
        self.rider_owners
            .get(request_id)
            .filter(|(_, ts)| self.meta_kept(request_id, *ts, now_ms))
            .map(|(sub, _)| sub.clone())
    }

    fn rider_owner_of(&self, request_id: &[u8; 16], now_ms: u64) -> Option<String> {
        self.cached_rider_owner_of(request_id, now_ms).flatten()
    }

    fn note_sync_delivered(&mut self, request_id: [u8; 16], digest: [u8; 32], now_ms: u64) -> bool {
        self.prune(now_ms);
        if self.entries.get(&request_id).is_some_and(|e| {
            kept(e.recorded_at_ms, now_ms) && e.outcome.delivered() && e.digest == digest
        }) {
            return false;
        }
        if self
            .emitted_sync_delivered
            .get(&request_id)
            .is_some_and(|(d, ts)| kept(*ts, now_ms) && *d == digest)
        {
            return false;
        }
        self.emitted_sync_delivered
            .insert(request_id, (digest, now_ms));
        evict_over_cap(&mut self.emitted_sync_delivered);
        true
    }

    /// End a pending approval as `expired`. The attempt record is kept as
    /// long as the outcome, so an approval that comes soon after still
    /// settles the send.
    fn expire_approval(&mut self, request_id: [u8; 16], reason: &'static str, now_ms: u64) {
        let Some((digest, recipient)) = self
            .entries
            .get(&request_id)
            .map(|entry| (entry.digest, entry.recipient.clone()))
        else {
            return;
        };
        if let Some(attempt) = self.attempts.get_mut(&request_id) {
            attempt.last_ms = now_ms;
        }
        // The expired outcome is kept 24 hours from now; keep its logical id
        // and rider attribution as long, so the expiry event and a late ACK
        // in that window still name the rider.
        if let Some((_, ts)) = self.logical_ids.get_mut(&request_id) {
            *ts = now_ms;
        }
        if let Some((_, ts)) = self.rider_owners.get_mut(&request_id) {
            *ts = now_ms;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.expired_approvals.push(ExpiredApproval {
            request_id,
            seq,
            reason,
        });
        self.insert_entry(
            request_id,
            TerminalEntry {
                outcome: DirectSendTerminal::Expired,
                digest,
                recorded_at_ms: now_ms,
                seq,
                recipient,
                expired_reason: Some(reason),
            },
            now_ms,
        );
    }

    /// Store `entry`, then drop the oldest outcomes past the cap and expire
    /// the oldest pending approvals past theirs.
    fn insert_entry(&mut self, request_id: [u8; 16], entry: TerminalEntry, now_ms: u64) {
        let (pending, recorded_at_ms, seq) = (entry.is_pending(), entry.recorded_at_ms, entry.seq);
        self.remove_entry(&request_id);
        self.entries.insert(request_id, entry);
        if pending {
            self.pending_order.insert((recorded_at_ms, seq, request_id));
        } else {
            self.order.push_back((request_id, seq));
        }
        while self.order.len() > DIRECT_SEND_OUTCOMES_CAP {
            let Some((id, old_seq)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&id).is_some_and(|e| e.seq == old_seq) {
                self.entries.remove(&id);
            }
        }
        while self.pending_order.len() > DIRECT_SEND_OUTCOMES_CAP {
            let Some(&(_, _, id)) = self.pending_order.first() else {
                break;
            };
            tracing::warn!(
                request_id = %hex::encode(id),
                cap = DIRECT_SEND_OUTCOMES_CAP,
                "too many direct sends wait for approval; the oldest reads expired"
            );
            self.expire_approval(id, PENDING_APPROVAL_EVICTED, now_ms);
        }
    }

    fn remove_entry(&mut self, request_id: &[u8; 16]) {
        if let Some(old) = self.entries.remove(request_id) {
            self.pending_order
                .remove(&(old.recorded_at_ms, old.seq, *request_id));
        }
    }

    /// Pending approvals that ended without an ACK and have no newer outcome.
    /// They stay listed until [`Self::expired_approvals_announced`].
    fn unannounced_expired_approvals(&mut self, now_ms: u64) -> Vec<ExpiredApproval> {
        self.prune(now_ms);
        let entries = &self.entries;
        self.expired_approvals.retain(|expired| {
            entries
                .get(&expired.request_id)
                .is_some_and(|entry| entry.seq == expired.seq)
        });
        self.expired_approvals.clone()
    }

    fn expired_approvals_announced(&mut self, announced: &[ExpiredApproval]) {
        self.expired_approvals
            .retain(|expired| !announced.contains(expired));
    }

    /// When the approval window of `request_id` began. A resend does not
    /// move the recipient's own request expiry, so it keeps an open window.
    fn approval_since_ms(&self, request_id: &[u8; 16], now_ms: u64) -> u64 {
        self.attempts
            .get(request_id)
            .and_then(|attempt| attempt.approval_since_ms)
            .filter(|since| {
                *since <= now_ms
                    && kept_outcome(&DirectSendTerminal::PendingApproval, *since, now_ms)
            })
            .unwrap_or(now_ms)
    }

    /// The time an `outcome` decided at `now_ms` is recorded under.
    fn recorded_at_ms(
        &self,
        request_id: &[u8; 16],
        outcome: &DirectSendTerminal,
        now_ms: u64,
    ) -> u64 {
        match outcome {
            DirectSendTerminal::PendingApproval => self.approval_since_ms(request_id, now_ms),
            _ => now_ms,
        }
    }

    fn record(
        &mut self,
        request_id: [u8; 16],
        outcome: DirectSendTerminal,
        digest: [u8; 32],
        now_ms: u64,
    ) {
        self.prune(now_ms);
        let recorded_at_ms = self.recorded_at_ms(&request_id, &outcome, now_ms);
        if matches!(outcome, DirectSendTerminal::PendingApproval) {
            if let Some(attempt) = self.attempts.get_mut(&request_id) {
                attempt.approval_since_ms = Some(recorded_at_ms);
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.insert_entry(
            request_id,
            TerminalEntry {
                outcome,
                digest,
                recorded_at_ms,
                seq,
                recipient: None,
                expired_reason: None,
            },
            now_ms,
        );
    }

    /// Note that `digest` is about to be sent under `request_id` to
    /// `recipient`.
    #[cfg(test)]
    fn note_attempt(
        &mut self,
        request_id: [u8; 16],
        recipient: &str,
        digest: [u8; 32],
        now_ms: u64,
    ) {
        self.note_attempt_with_logical_id(request_id, recipient, None, digest, now_ms);
    }

    fn note_attempt_with_logical_id(
        &mut self,
        request_id: [u8; 16],
        recipient: &str,
        logical_id: Option<&str>,
        digest: [u8; 32],
        now_ms: u64,
    ) {
        let entry = self
            .attempts
            .entry(request_id)
            .or_insert_with(|| AttemptEntry {
                recipient: recipient.to_string(),
                logical_id: logical_id.map(str::to_string),
                digests: Vec::new(),
                machines: Vec::new(),
                last_ms: now_ms,
                approval_since_ms: None,
            });
        entry.last_ms = now_ms;
        if entry.logical_id.is_none() {
            entry.logical_id = logical_id.map(str::to_string);
        }
        if !entry.digests.contains(&digest) && entry.digests.len() < DIRECT_SEND_ATTEMPT_DIGESTS_CAP
        {
            entry.digests.push(digest);
        }
        while self.capped_attempts() > DIRECT_SEND_OUTCOMES_CAP {
            let entries = &self.entries;
            let oldest = self
                .attempts
                .iter()
                .filter(|(id, _)| !entries.get(*id).is_some_and(TerminalEntry::is_pending))
                .min_by_key(|(_, a)| a.last_ms)
                .map(|(id, _)| *id);
            match oldest {
                Some(id) => {
                    self.attempts.remove(&id);
                }
                None => break,
            }
        }
    }

    /// Attempt records that count towards the cap. The record of a pending
    /// approval lives as long as the approval, under the approval cap.
    fn capped_attempts(&self) -> usize {
        self.attempts
            .keys()
            .filter(|id| !self.entries.get(*id).is_some_and(TerminalEntry::is_pending))
            .count()
    }

    /// #2007: note that an attempt under `request_id` was pinned to
    /// `machine`. Changes nothing when no attempt is recorded.
    fn note_machine(&mut self, request_id: &[u8; 16], machine: MachineId) {
        if let Some(entry) = self.attempts.get_mut(request_id) {
            if !entry.machines.contains(&machine)
                && entry.machines.len() < DIRECT_SEND_ATTEMPT_MACHINES_CAP
            {
                entry.machines.push(machine);
            }
        }
    }

    /// The single digest ever attempted under `request_id` to `recipient`
    /// on `machine`, or `None` when there is no record, another recipient,
    /// more than one digest, or no attempt pinned to `machine` (#2007).
    fn only_attempted(
        &self,
        request_id: &[u8; 16],
        recipient: &str,
        machine: &MachineId,
    ) -> Option<[u8; 32]> {
        let entry = self.attempts.get(request_id)?;
        match entry.digests.as_slice() {
            [digest] if entry.recipient == recipient && entry.machines.contains(machine) => {
                Some(*digest)
            }
            _ => None,
        }
    }

    /// Was a digest other than `digest` ever attempted under `request_id`?
    fn attempted_other(&self, request_id: &[u8; 16], digest: &[u8; 32]) -> bool {
        self.attempts
            .get(request_id)
            .is_some_and(|a| a.digests.iter().any(|d| d != digest))
    }

    /// Forget the outcome because its send is queued again. The attempt
    /// record of a pending approval can be days old; it starts a new
    /// retention period here instead of going at the next prune.
    fn forget(&mut self, request_id: &[u8; 16], now_ms: u64) {
        self.remove_entry(request_id);
        self.logical_ids.remove(request_id);
        self.rider_owners.remove(request_id);
        self.emitted_sync_delivered.remove(request_id);
        if let Some(attempt) = self.attempts.get_mut(request_id) {
            attempt.last_ms = now_ms;
        }
    }

    fn get(
        &mut self,
        request_id: &[u8; 16],
        now_ms: u64,
    ) -> Option<(DirectSendTerminal, [u8; 32])> {
        self.prune(now_ms);
        self.entries
            .get(request_id)
            .filter(|e| kept_outcome(&e.outcome, e.recorded_at_ms, now_ms))
            .map(|e| (e.outcome.clone(), e.digest))
    }

    fn recipient_of(&self, request_id: &[u8; 16]) -> Option<String> {
        self.entries
            .get(request_id)
            .and_then(|entry| entry.recipient.clone())
            .or_else(|| self.attempts.get(request_id).map(|a| a.recipient.clone()))
    }

    fn pushed_at_ms(&self, request_id: &[u8; 16], entry: &TerminalEntry) -> u64 {
        self.emitted_sync_delivered
            .get(request_id)
            .filter(|(digest, _)| entry.outcome.delivered() && *digest == entry.digest)
            .map_or(entry.recorded_at_ms, |(_, pushed_ms)| *pushed_ms)
    }

    fn expiry_unannounced(&self, request_id: &[u8; 16], entry: &TerminalEntry) -> bool {
        self.expired_approvals
            .iter()
            .any(|expired| expired.request_id == *request_id && expired.seq == entry.seq)
    }

    fn attempt_logical_id(&self, request_id: &[u8; 16]) -> Option<String> {
        self.attempts
            .get(request_id)
            .and_then(|entry| entry.logical_id.clone())
    }

    fn restore_outcome(&mut self, row: OutcomeRow, now_ms: u64) {
        self.next_seq = self.next_seq.max(row.seq.saturating_add(1));
        self.insert_entry(
            row.request_id,
            TerminalEntry {
                outcome: row.outcome,
                digest: row.digest,
                recorded_at_ms: row.recorded_at_ms,
                seq: row.seq,
                recipient: row.recipient,
                expired_reason: None,
            },
            now_ms,
        );
    }

    fn ordered_outcomes(&self) -> Vec<([u8; 16], DirectSendTerminal, [u8; 32], u64)> {
        let mut outcomes: Vec<_> = self.entries.iter().collect();
        outcomes.sort_by_key(|(_, entry)| entry.seq);
        outcomes
            .into_iter()
            .map(|(id, entry)| {
                (
                    *id,
                    entry.outcome.clone(),
                    entry.digest,
                    entry.recorded_at_ms,
                )
            })
            .collect()
    }

    fn prepare_attempt_entry(
        &self,
        request_id: [u8; 16],
        recipient: &str,
        logical_id: Option<&str>,
        digest: [u8; 32],
        now_ms: u64,
    ) -> AttemptEntry {
        let mut entry = self
            .attempts
            .get(&request_id)
            .cloned()
            .unwrap_or_else(|| AttemptEntry {
                recipient: recipient.to_string(),
                logical_id: logical_id.map(str::to_string),
                digests: Vec::new(),
                machines: Vec::new(),
                last_ms: now_ms,
                approval_since_ms: None,
            });
        entry.last_ms = now_ms;
        if entry.logical_id.is_none() {
            entry.logical_id = logical_id.map(str::to_string);
        }
        if !entry.digests.contains(&digest) && entry.digests.len() < DIRECT_SEND_ATTEMPT_DIGESTS_CAP
        {
            entry.digests.push(digest);
        }
        entry
    }

    fn prepare_machine_entry(
        &self,
        request_id: &[u8; 16],
        machine: MachineId,
    ) -> Option<AttemptEntry> {
        let mut entry = self.attempts.get(request_id)?.clone();
        if !entry.machines.contains(&machine)
            && entry.machines.len() < DIRECT_SEND_ATTEMPT_MACHINES_CAP
        {
            entry.machines.push(machine);
            Some(entry)
        } else {
            None
        }
    }

    #[cfg(test)]
    fn to_file(&self) -> OutcomesFile {
        let outcomes = self
            .order
            .iter()
            .filter_map(|(id, seq)| {
                let entry = self.entries.get(id).filter(|e| e.seq == *seq)?;
                let (status, error, reason) = entry.outcome.wire();
                Some(OutcomeRecord {
                    request_id: hex::encode(id),
                    status: status.to_string(),
                    error,
                    reason,
                    payload_digest: hex::encode(entry.digest),
                    recorded_at_ms: entry.recorded_at_ms,
                })
            })
            .collect();
        let mut attempts: Vec<AttemptRecord> = self
            .attempts
            .iter()
            .map(|(id, a)| AttemptRecord {
                request_id: hex::encode(id),
                recipient: a.recipient.clone(),
                logical_id: a.logical_id.clone(),
                digests: a.digests.iter().map(hex::encode).collect(),
                machines: a.machines.iter().map(|m| hex::encode(m.0)).collect(),
                last_ms: a.last_ms,
            })
            .collect();
        attempts.sort_by(|a, b| a.request_id.cmp(&b.request_id));
        OutcomesFile {
            version: DIRECT_SEND_OUTCOMES_VERSION,
            outcomes,
            attempts,
        }
    }

    /// Rebuild from sidecar bytes. Any malformed record fails the whole
    /// file; expired records are dropped.
    fn from_bytes(bytes: &[u8], now_ms: u64) -> Result<Self, String> {
        if bytes.len() > DIRECT_SEND_OUTCOMES_MAX_BYTES {
            return Err(format!(
                "outcomes file is {} bytes, over the guard",
                bytes.len()
            ));
        }
        let file: OutcomesFile =
            serde_json::from_slice(bytes).map_err(|e| format!("failed to parse: {e}"))?;
        if file.version != DIRECT_SEND_OUTCOMES_VERSION {
            return Err(format!("unsupported outcomes version {}", file.version));
        }
        if file.outcomes.len() > DIRECT_SEND_OUTCOMES_CAP
            || file.attempts.len() > DIRECT_SEND_OUTCOMES_CAP
        {
            return Err("over the record cap".to_string());
        }
        let mut ledger = Self::default();
        for record in file.outcomes {
            let request_id = decode_hex_array::<16>(&record.request_id)
                .ok_or_else(|| format!("invalid request_id {}", record.request_id))?;
            let digest = decode_hex_array::<32>(&record.payload_digest)
                .ok_or_else(|| format!("invalid payload_digest on {}", record.request_id))?;
            let outcome =
                DirectSendTerminal::from_wire(&record.status, record.error, record.reason)
                    .ok_or_else(|| {
                        format!("invalid status {} on {}", record.status, record.request_id)
                    })?;
            if kept_outcome(&outcome, record.recorded_at_ms, now_ms) {
                // Keep the file's order; `record` stamps the original time.
                ledger.record(request_id, outcome, digest, record.recorded_at_ms);
            }
        }
        for record in file.attempts {
            let request_id = decode_hex_array::<16>(&record.request_id)
                .ok_or_else(|| format!("invalid attempt request_id {}", record.request_id))?;
            if decode_hex_array::<32>(&record.recipient).is_none() {
                return Err(format!(
                    "invalid attempt recipient on {}",
                    record.request_id
                ));
            }
            let digests = record
                .digests
                .iter()
                .map(|d| decode_hex_array::<32>(d))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| format!("invalid attempt digest on {}", record.request_id))?;
            if digests.is_empty() || digests.len() > DIRECT_SEND_ATTEMPT_DIGESTS_CAP {
                return Err(format!("invalid attempt digests on {}", record.request_id));
            }
            let machines = record
                .machines
                .iter()
                .map(|m| decode_hex_array::<32>(m).map(MachineId))
                .collect::<Option<Vec<_>>>()
                .filter(|m| m.len() <= DIRECT_SEND_ATTEMPT_MACHINES_CAP)
                .ok_or_else(|| format!("invalid attempt machines on {}", record.request_id))?;
            let keep_for_pending = ledger.entries.get(&request_id).is_some_and(|e| {
                matches!(e.outcome, DirectSendTerminal::PendingApproval)
                    && kept_outcome(&e.outcome, e.recorded_at_ms, now_ms)
            });
            if kept(record.last_ms, now_ms) || keep_for_pending {
                ledger.attempts.insert(
                    request_id,
                    AttemptEntry {
                        recipient: record.recipient,
                        logical_id: record.logical_id,
                        digests,
                        machines,
                        last_ms: record.last_ms,
                        approval_since_ms: None,
                    },
                );
            }
        }
        ledger.prune(now_ms);
        Ok(ledger)
    }
}

/// A boxed future the transport returns.
pub(in crate::server) type TransportFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The send a worker pass makes, and the recipient check before it.
/// Production uses the daemon; tests count calls and script the results.
pub(in crate::server) trait DirectSendTransport: Send + Sync {
    /// Is `recipient` blocked or revoked now? Checked before each attempt,
    /// as the route checks it at accept.
    fn recipient_blocked(&self, recipient: AgentId) -> TransportFuture<'_, bool>;

    fn likely_offline(&self, _recipient: AgentId) -> TransportFuture<'_, bool> {
        Box::pin(async { false })
    }

    fn agents_on_machine(
        &self,
        _machine: MachineId,
        _held: &HashSet<AgentId>,
        _limit: usize,
    ) -> TransportFuture<'_, Vec<AgentId>> {
        Box::pin(async { Vec::new() })
    }

    /// `peer` came back: publish the late ACKs owed to it.
    fn wake_owed_acks(&self, _peer: OwedAckPeer, _reconnected: bool) -> TransportFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Publish the owed late ACKs whose deferred wake is due.
    fn flush_owed_acks(&self) -> TransportFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Did the ACK that settles a pending approval arrive already?
    fn approval_accepted(&self, _request_id: &[u8; 16]) -> bool {
        false
    }

    /// Send `payload` to `recipient` once with `config`, taking no longer
    /// than `budget`.
    fn send(
        &self,
        recipient: AgentId,
        payload: Vec<u8>,
        config: DmSendConfig,
        budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>>;

    fn send_with_options(
        &self,
        recipient: AgentId,
        payload: Vec<u8>,
        config: DmSendConfig,
        _options: &DirectSendOptions,
        budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>> {
        self.send(recipient, payload, config, budget)
    }
}

/// The production transport: the daemon's contact store and the agent's
/// durable DM send, the call the route makes.
pub(in crate::server) struct AgentDirectSendTransport<'a>(
    pub(in crate::server) &'a crate::server::state::AppState,
);

impl DirectSendTransport for AgentDirectSendTransport<'_> {
    fn wake_owed_acks(&self, peer: OwedAckPeer, reconnected: bool) -> TransportFuture<'_, ()> {
        Box::pin(super::owed_late_acks::wake(self.0, peer, reconnected))
    }

    fn flush_owed_acks(&self) -> TransportFuture<'_, ()> {
        Box::pin(super::owed_late_acks::flush_deferred(self.0))
    }

    fn approval_accepted(&self, request_id: &[u8; 16]) -> bool {
        self.0
            .agent
            .dm_inflight_acks()
            .queued_approval_accepted(request_id)
    }

    fn recipient_blocked(&self, recipient: AgentId) -> TransportFuture<'_, bool> {
        Box::pin(async move {
            let contacts = self.0.contacts.read().await;
            contacts.trust_level(&recipient) == crate::contacts::TrustLevel::Blocked
                || contacts.is_revoked(&recipient)
        })
    }

    fn likely_offline(&self, recipient: AgentId) -> TransportFuture<'_, bool> {
        Box::pin(async move {
            self.0
                .agent
                .dm_peer_likely_offline(&recipient)
                .await
                .is_some()
        })
    }

    fn agents_on_machine(
        &self,
        machine: MachineId,
        held: &HashSet<AgentId>,
        limit: usize,
    ) -> TransportFuture<'_, Vec<AgentId>> {
        let mut candidates: Vec<AgentId> = held.iter().copied().collect();
        candidates.sort_by_key(|a| a.0);
        Box::pin(async move {
            if limit == 0 {
                return Vec::new();
            }
            let mut matched = Vec::new();
            let mut unresolved = Vec::new();
            {
                let bindings = self.0.agent.authenticated_machine_bindings();
                let cache = bindings.read().await;
                for agent in candidates {
                    match cache.peek(&agent) {
                        Some(binding) if binding.machine_id == machine => matched.push(agent),
                        Some(_) => {}
                        None => unresolved.push(agent),
                    }
                }
            }
            matched.truncate(limit);
            // Cold after a sender restart, authenticated_machine_bindings is
            // empty; fall back to the discovery cache only to select wake
            // candidates (each send still enforces ADR-0043/ADR-0115 gates).
            if matched.len() < limit && !unresolved.is_empty() {
                let discovery = self.0.agent.identity_discovery_cache();
                let cache = discovery.read().await;
                for agent in unresolved {
                    if cache.get(&agent).is_some_and(|d| {
                        d.machine_id != MachineId([0; 32]) && d.machine_id == machine
                    }) {
                        matched.push(agent);
                        if matched.len() == limit {
                            break;
                        }
                    }
                }
            }
            matched
        })
    }

    fn send(
        &self,
        recipient: AgentId,
        payload: Vec<u8>,
        config: DmSendConfig,
        budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>> {
        Box::pin(async move {
            match tokio::time::timeout(
                budget,
                self.0
                    .agent
                    .send_direct_queued_attempt(&recipient, payload, config),
            )
            .await
            {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(DmError::Timeout {
                    retries: 0,
                    elapsed: budget,
                    reason: crate::dm::TimeoutReason::Deadline,
                    stages: None,
                }),
            }
        })
    }

    fn send_with_options(
        &self,
        recipient: AgentId,
        payload: Vec<u8>,
        config: DmSendConfig,
        options: &DirectSendOptions,
        budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>> {
        let Some(sender) = options.rider_dm.clone() else {
            return self.send(recipient, payload, config, budget);
        };
        Box::pin(async move {
            let rejected = |reason: &str| DmError::RecipientRejected {
                reason: reason.to_string(),
            };
            let sender_sub = crate::server::parse_agent_id_hex(&sender.sub_agent_id)
                .map_err(|_| rejected("invalid_sender_sub_agent"))?;
            let target_sub = crate::server::parse_agent_id_hex(&sender.target_sub_agent_id)
                .map_err(|_| rejected("invalid_target_sub_agent"))?;
            {
                let revoked = self.0.agent.revocation_set();
                let r = revoked.read().await;
                if r.revocation_resync_required() {
                    return Err(DmError::LocalGossipUnavailable(
                        "revocation resync required".to_string(),
                    ));
                }
                if r.is_agent_revoked(&sender_sub) {
                    return Err(rejected(SENDER_REVOKED));
                }
            }
            if self.0.agent.revocation_records().await.iter().any(|rec| {
                rec.subject_kind() == "agent"
                    && rec.subject_hex().eq_ignore_ascii_case(&sender.sub_agent_id)
            }) {
                return Err(rejected(SENDER_REVOKED));
            }
            // `DELETE /owner/riders/:id` (`x0x harness remove`) ends the token
            // family and writes no agent revocation.
            let may_send = self
                .0
                .rider_tokens
                .lock()
                .await
                .live_family_head(sender.token_id, crate::server::rider_auth::unix_now_secs())
                .is_some_and(|head| {
                    head.sub_agent_id.eq_ignore_ascii_case(&sender.sub_agent_id)
                        && crate::server::rider_auth::scopes_allow_dm_send(&head.scopes)
                });
            if !may_send {
                return Err(rejected(SENDER_TOKEN_INACTIVE));
            }
            // A token refresh keeps the family live, but the queued bytes still
            // carry the old delegation. The recipient ACKs an envelope before it
            // checks the delegation, so an expired one would read as delivered.
            let provenance = serde_json::from_slice::<super::rider::RiderDmEnvelope>(&payload)
                .map_err(|_| rejected(DELEGATION_INVALID))?
                .rider_provenance;
            let now_secs = crate::server::rider_auth::unix_now_secs();
            if crate::groups::public_message::rider_delegation_expired(
                &provenance.delegation,
                now_secs,
            ) {
                return Err(rejected(DELEGATION_EXPIRED));
            }
            if !crate::groups::verify_rider_provenance(
                &provenance,
                &hex::encode(self.0.agent.agent_id().as_bytes()),
                &format!("dm:{}", sender.target_sub_agent_id),
                false,
                now_secs,
            )
            .is_ok_and(|certified_sub| certified_sub.eq_ignore_ascii_case(&sender.sub_agent_id))
            {
                return Err(rejected(DELEGATION_INVALID));
            }
            let admitted_machine = match super::rider::check_rider_dm_outbound_policy(
                self.0,
                &recipient,
                Some(&target_sub),
            )
            .await
            {
                Ok(machine) => machine,
                Err(super::rider::RiderOutboundPolicyError::Busy) => {
                    return Err(DmError::LocalGossipUnavailable(
                        "owner trust evidence is busy".to_string(),
                    ));
                }
                Err(super::rider::RiderOutboundPolicyError::Denied(reason)) => {
                    return Err(rejected(&reason));
                }
            };
            match tokio::time::timeout(
                budget,
                self.0.agent.send_direct_queued_attempt_bound(
                    &recipient,
                    admitted_machine,
                    payload,
                    config,
                ),
            )
            .await
            {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(DmError::Timeout {
                    retries: 0,
                    elapsed: budget,
                    reason: crate::dm::TimeoutReason::Deadline,
                    stages: None,
                }),
            }
        })
    }
}

/// The terminal code of an obligation whose recipient is blocked.
pub(in crate::server) const RECIPIENT_BLOCKED: &str = "recipient_blocked";

/// The terminal code of an obligation whose harness recipient was removed.
pub(in crate::server) const RECIPIENT_REMOVED: &str = "recipient_removed";

/// The reason a queued rider DM ends with when its sub-agent was revoked.
pub(in crate::server) const SENDER_REVOKED: &str = "sender_revoked";

/// The reason a queued rider DM ends with when its token family was revoked or
/// expired, or no longer has `dm:send`.
pub(in crate::server) const SENDER_TOKEN_INACTIVE: &str = "sender_token_inactive";

/// The reason a queued rider DM ends with when the delegation in its bytes, or
/// the certificate of that delegation, expired.
pub(in crate::server) const DELEGATION_EXPIRED: &str = "delegation_expired";

/// The reason a queued rider DM ends with when the delegation in its bytes does
/// not verify for this daemon, target and sending sub-agent.
pub(in crate::server) const DELEGATION_INVALID: &str = "delegation_invalid";

/// Errors after which the worker keeps the obligation and tries again.
///
/// A missing advert is one of them: the route accepted the payload under the
/// cap of an advert that has since expired, and the next advert restores it.
pub(in crate::server) fn is_retryable(error: &DmError) -> bool {
    matches!(
        error,
        DmError::Timeout { .. }
            | DmError::PeerLikelyOffline { .. }
            | DmError::PeerDisconnected { .. }
            | DmError::ReceiverBackpressured { .. }
            | DmError::LocalGossipUnavailable(_)
            | DmError::RecipientUndiscovered(_)
            | DmError::AckSemanticsUnavailable(_)
            | DmError::RecipientKeyUnavailable(_)
            | DmError::RecipientKeyInvalid(_)
            | DmError::RecipientCapabilityPending { .. }
            | DmError::NoConnectivity(_)
            | DmError::PublishFailed(_)
            | DmError::PayloadTooLarge {
                limit: crate::dm::DmPayloadLimit::PeerAdvertMissing,
                ..
            }
    )
}

/// The answer to one enqueue.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::server) enum EnqueueOutcome {
    /// A new obligation is stored durably.
    Queued,
    /// The same `logical_id`, recipient and payload is already held; its
    /// stored deadline is returned and nothing new is stored.
    AlreadyQueued { deliver_until_ms: u64 },
    /// The same `logical_id` and recipient is held, was delivered, or was
    /// attempted (outcome unknown) with other bytes.
    Conflict,
    /// The recipient's or the daemon's caps are full.
    Full,
    /// The sending rider's share, or the share of all riders, is full.
    RiderQuota,
    /// The durable write failed; nothing is stored.
    WriteFailed(String),
    /// An attempt for this request id is in flight; retry after it ends.
    InFlight,
}

/// The answer to one cancel.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::server) enum CancelOutcome {
    /// The outcome `cancelled` is durable and the obligation was removed.
    Cancelled,
    /// No obligation is held under this key.
    NotHeld,
    /// The outcome could not be written durably; the send is still held.
    NotDurable(String),
    /// An attempt is in flight and cannot be recalled; retry after it ends.
    InFlight,
}

/// What a receipt lookup reports for one request id.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::server) struct DirectSendReceipt {
    pub(in crate::server) status: &'static str,
    pub(in crate::server) error: Option<String>,
    pub(in crate::server) reason: Option<String>,
    /// BLAKE3 of the bytes this status is about, when known. A caller
    /// matches it against the bytes it sent.
    pub(in crate::server) payload_digest: Option<[u8; 32]>,
}

impl DirectSendReceipt {
    fn plain(status: &'static str, payload_digest: Option<[u8; 32]>) -> Self {
        Self {
            status,
            error: None,
            reason: None,
            payload_digest,
        }
    }
}

/// A terminal outcome to record: request id, outcome, payload digest.
type Outcome = ([u8; 16], DirectSendTerminal, [u8; 32]);

/// Outcomes decided but not yet written, by request id: the outcome and
/// the digest of the bytes it is about.
type UnwrittenOutcomes = HashMap<[u8; 16], (DirectSendTerminal, [u8; 32])>;

#[derive(Debug, Clone, Copy)]
struct UnresponsiveState {
    gate_ms: u64,
    probe_retries: u32,
    wake_followup_spent: bool,
}

struct ExpiredOutboxNotice {
    logical_id: String,
    request_id: String,
    agent_id: String,
    retry_count: u32,
    last_error: Option<String>,
}

#[derive(Clone)]
struct TerminalEventMeta {
    logical_id: Option<String>,
    agent_id: String,
    retry_count: u32,
    last_error: Option<String>,
    sub_agent_id: Option<String>,
    late_ack: bool,
    /// `direct_send.expired` reason of a send that waited for approval.
    expired_reason: Option<&'static str>,
}

fn build_terminal_sse_event(
    request_id: [u8; 16],
    outcome: &DirectSendTerminal,
    digest: [u8; 32],
    now_ms: u64,
    meta: &TerminalEventMeta,
) -> Option<crate::server::sse::SseEvent> {
    let request_id_hex = hex::encode(request_id);
    let digest_hex = hex::encode(digest);
    let (event_type, mut data) = match outcome {
        DirectSendTerminal::Delivered => (
            DIRECT_SEND_DELIVERED_EVENT,
            serde_json::json!({
                "logical_id": meta.logical_id,
                "request_id": request_id_hex,
                "agent_id": meta.agent_id,
                "status": "delivered",
                "late": meta.late_ack,
                "payload_digest": digest_hex,
                "delivered_at_ms": now_ms,
            }),
        ),
        DirectSendTerminal::DeliveredLate => (
            DIRECT_SEND_DELIVERED_EVENT,
            serde_json::json!({
                "logical_id": meta.logical_id,
                "request_id": request_id_hex,
                "agent_id": meta.agent_id,
                "status": "delivered_late",
                "late": true,
                "payload_digest": digest_hex,
                "delivered_at_ms": now_ms,
            }),
        ),
        DirectSendTerminal::PendingApproval => return None,
        DirectSendTerminal::Failed { code, reason } => (
            DIRECT_SEND_FAILED_EVENT,
            serde_json::json!({
                "logical_id": meta.logical_id,
                "request_id": request_id_hex,
                "agent_id": meta.agent_id,
                "error": code,
                "reason": reason,
                "retry_count": meta.retry_count,
                "payload_digest": digest_hex,
                "failed_at_ms": now_ms,
            }),
        ),
        DirectSendTerminal::Cancelled => (
            DIRECT_SEND_CANCELLED_EVENT,
            serde_json::json!({
                "logical_id": meta.logical_id,
                "request_id": request_id_hex,
                "agent_id": meta.agent_id,
                "payload_digest": digest_hex,
                "cancelled_at_ms": now_ms,
            }),
        ),
        DirectSendTerminal::Expired => {
            let mut data = serde_json::json!({
                "logical_id": meta.logical_id,
                "request_id": request_id_hex,
                "agent_id": meta.agent_id,
                "retry_count": meta.retry_count,
                "last_error": meta.last_error,
                "expired_at_ms": now_ms,
            });
            if let (Some(reason), Some(obj)) = (meta.expired_reason, data.as_object_mut()) {
                obj.insert("reason".to_string(), serde_json::json!(reason));
            }
            (DIRECT_SEND_EXPIRED_EVENT, data)
        }
    };
    if let (Some(sub), Some(obj)) = (&meta.sub_agent_id, data.as_object_mut()) {
        obj.insert("sub_agent_id".to_string(), serde_json::json!(sub));
    }
    Some(crate::server::sse::SseEvent {
        event_type: event_type.to_string(),
        data,
    })
}

pub(in crate::server) type OutcomeKey = (String, String, u64);

pub(in crate::server) fn outcome_key(event: &crate::server::sse::SseEvent) -> Option<OutcomeKey> {
    let request_id = event.data.get("request_id")?.as_str()?.to_string();
    let at_ms = [
        "delivered_at_ms",
        "failed_at_ms",
        "cancelled_at_ms",
        "expired_at_ms",
    ]
    .iter()
    .find_map(|field| event.data.get(field)?.as_u64())?;
    Some((event.event_type.clone(), request_id, at_ms))
}

pub(in crate::server) fn prune_outcome_keys(keys: &mut HashSet<OutcomeKey>, now_ms: u64) {
    keys.retain(|(_, _, at_ms)| kept(*at_ms, now_ms));
}

struct DirectSendOutboxInner {
    entries: RwLock<OutboxMap<DirectSendObligation>>,
    store: SqliteOutboxStore,
    persist_lock: Mutex<()>,
    /// Serializes enqueue, cancel, drop and pass selection so checks and
    /// writes are one step.
    admission: Mutex<()>,
    terminal: std::sync::Mutex<TerminalLedger>,
    /// Request ids with an attempt in flight. The value is the terminal
    /// code to record if the recipient was blocked during the attempt
    /// (then the obligation is not sent again).
    in_flight: std::sync::Mutex<HashMap<[u8; 16], Option<String>>>,
    /// Outcomes a pass decided but could not write, by request id, with the
    /// digest they are about. The next pass writes them again and makes no
    /// attempt for those bytes. In memory only: after a restart the send is
    /// decided again.
    unwritten: std::sync::Mutex<UnwrittenOutcomes>,
    /// Recipient (64 hex) to the monotonic ms of its latest wake nudge.
    nudged: std::sync::Mutex<HashMap<String, u64>>,
    /// Recipient (64 hex) to the monotonic ms of its latest `SystemResume` nudge.
    resume_nudged: std::sync::Mutex<HashMap<String, u64>>,
    /// Coalesced throttled wake (64 hex recipient -> earliest monotonic ms when eligible).
    pending_nudges: std::sync::Mutex<HashMap<String, u64>>,
    unresponsive: std::sync::Mutex<HashMap<String, UnresponsiveState>>,
    offline_probe_after: std::sync::Mutex<HashMap<String, u64>>,
    woken: std::sync::Mutex<HashSet<String>>,
    /// #2454: where committed outcomes are mirrored. Unset: no mirror.
    history: std::sync::OnceLock<crate::history::HistoryHandle>,
    /// Broadcast channel for `direct_send.*` SSE/WS events.
    events: std::sync::OnceLock<tokio::sync::broadcast::Sender<crate::server::sse::SseEvent>>,
    local_agent_id: std::sync::OnceLock<String>,
}

/// The durable send outbox: the SQLite store, the locks and the
/// terminal-outcome ledger.
///
/// Every transition that ends an obligation commits its outcome and removes
/// the obligation atomically in one transaction. A failed write fails the
/// transition (the send stays held). At load, any obligation that also has
/// a recorded outcome is removed: the outcome wins.
pub(in crate::server) struct DirectSendOutbox {
    inner: Arc<DirectSendOutboxInner>,
}

impl DirectSendOutboxInner {
    fn unwritten(&self) -> std::sync::MutexGuard<'_, UnwrittenOutcomes> {
        self.unwritten
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn nudged(&self) -> std::sync::MutexGuard<'_, HashMap<String, u64>> {
        self.nudged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn resume_nudged(&self) -> std::sync::MutexGuard<'_, HashMap<String, u64>> {
        self.resume_nudged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn pending_nudges(&self) -> std::sync::MutexGuard<'_, HashMap<String, u64>> {
        self.pending_nudges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn unresponsive(&self) -> std::sync::MutexGuard<'_, HashMap<String, UnresponsiveState>> {
        self.unresponsive
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn offline_probe_after(&self) -> std::sync::MutexGuard<'_, HashMap<String, u64>> {
        self.offline_probe_after
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn woken(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.woken
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn in_flight(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 16], Option<String>>> {
        self.in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_in_flight(&self, request_id: Option<[u8; 16]>) -> bool {
        request_id.is_some_and(|id| self.in_flight().contains_key(&id))
    }

    fn terminal(&self) -> std::sync::MutexGuard<'_, TerminalLedger> {
        self.terminal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn obligation_rider_owner(&self, obligation: &DirectSendObligation) -> Option<String> {
        // A rider send queued through POST /rider/dm/send records its sender in
        // the persisted options; use that before re-verifying the payload.
        if let Some(sender) = &obligation.options.rider_dm {
            return Some(sender.sub_agent_id.to_ascii_lowercase());
        }
        let local_hex = self.local_agent_id.get()?;
        super::rider::verified_outbound_rider_sub_agent_id(
            &obligation.payload,
            local_hex,
            obligation.first_seen_ms / 1_000,
        )
    }

    fn meta_for_obligation(&self, obligation: &DirectSendObligation) -> TerminalEventMeta {
        let cached_rider = obligation
            .request_id_bytes()
            .and_then(|id| self.terminal().cached_rider_owner_of(&id, now_unix_ms()));
        let sub_agent_id = match cached_rider {
            Some(owner) => owner,
            None => self.obligation_rider_owner(obligation),
        };
        TerminalEventMeta {
            logical_id: Some(obligation.logical_id.clone()),
            agent_id: obligation.recipient.clone(),
            retry_count: obligation.retry_count,
            last_error: obligation.last_error.clone(),
            sub_agent_id,
            late_ack: false,
            expired_reason: None,
        }
    }

    fn emit_sse_event(&self, event: Option<crate::server::sse::SseEvent>) {
        if let (Some(tx), Some(event)) = (self.events.get(), event) {
            let _ = tx.send(event);
        }
    }

    /// Record a committed outcome in the terminal ledger and mirror it to
    /// the send's history row (#2454). Every terminal outcome goes through
    /// here.
    fn record_terminal(
        &self,
        terminal: &mut TerminalLedger,
        request_id: [u8; 16],
        outcome: DirectSendTerminal,
        digest: [u8; 32],
        now_ms: u64,
        meta: Option<TerminalEventMeta>,
    ) -> Option<crate::server::sse::SseEvent> {
        let already_same = terminal.entries.get(&request_id).is_some_and(|e| {
            kept(e.recorded_at_ms, now_ms) && e.outcome == outcome && e.digest == digest
        }) || (outcome.delivered()
            && terminal
                .emitted_sync_delivered
                .get(&request_id)
                .is_some_and(|(d, ts)| kept(*ts, now_ms) && *d == digest));
        if let Some(history) = self.history.get() {
            history.mirror_dm_delivery(request_id, None, outcome.history_state());
        }
        terminal.record(request_id, outcome.clone(), digest, now_ms);
        if let Some(ref m) = meta {
            if let Some(entry) = terminal.entries.get_mut(&request_id) {
                entry.recipient = Some(m.agent_id.clone());
            }
            if let Some(ref lid) = m.logical_id {
                terminal.note_obligation_meta(request_id, lid, m.sub_agent_id.clone(), now_ms);
            }
        }
        if already_same || self.events.get().is_none() {
            return None;
        }
        meta.and_then(|m| build_terminal_sse_event(request_id, &outcome, digest, now_ms, &m))
    }

    fn build_outcome_rows<'a>(
        &self,
        outcomes: impl IntoIterator<Item = (&'a Outcome, Option<&'a TerminalEventMeta>)>,
        wall_now_ms: u64,
    ) -> Vec<OutcomeRow> {
        let terminal = self.terminal();
        let mut seq = terminal.next_seq;
        outcomes
            .into_iter()
            .map(|((request_id, outcome, digest), meta)| {
                let row = OutcomeRow {
                    request_id: *request_id,
                    outcome: outcome.clone(),
                    digest: *digest,
                    recorded_at_ms: terminal.recorded_at_ms(request_id, outcome, wall_now_ms),
                    seq,
                    logical_id: meta.and_then(|m| m.logical_id.clone()),
                    sub_agent_id: meta.and_then(|m| m.sub_agent_id.clone()),
                    recipient: meta.map(|m| m.agent_id.clone()),
                };
                seq = seq.wrapping_add(1);
                row
            })
            .collect()
    }

    async fn mark_recipient_responsive(&self, recipient_hex: &str, due_mono_ms: u64) {
        self.unresponsive().remove(recipient_hex);
        self.woken().remove(recipient_hex);
        self.pending_nudges().remove(recipient_hex);
        if let Some(list) = self.entries.write().await.get_mut(recipient_hex) {
            for obligation in list.iter_mut() {
                obligation.retry_count = 0;
                obligation.next_retry_at_ms = obligation.next_retry_at_ms.min(due_mono_ms);
            }
        }
    }

    async fn remove_held_in_memory(&self, removed: &[DirectSendObligation]) {
        {
            let mut entries = self.entries.write().await;
            for entry in removed {
                if let Some(list) = entries.get_mut(&entry.recipient) {
                    list.retain(|o| !o.same_entry(entry));
                }
            }
            entries.retain(|_, list| !list.is_empty());
        }
        self.prune_unresponsive().await;
    }

    async fn prune_unresponsive(&self) {
        let held = self.entries.read().await;
        self.unresponsive()
            .retain(|recipient, _| held.get(recipient).is_some_and(|list| !list.is_empty()));
        self.offline_probe_after()
            .retain(|recipient, _| held.get(recipient).is_some_and(|list| !list.is_empty()));
        self.woken()
            .retain(|recipient| held.get(recipient).is_some_and(|list| !list.is_empty()));
        self.pending_nudges()
            .retain(|recipient, _| held.get(recipient).is_some_and(|list| !list.is_empty()));
    }

    fn clear_in_flight(&self, request_ids: &[[u8; 16]]) {
        let mut in_flight = self.in_flight();
        for request_id in request_ids {
            in_flight.remove(request_id);
        }
    }

    /// Is there room in the attempt memory for one more request id? Every
    /// held send without an attempt record will need one, so they count
    /// too. Refusing here keeps the promise that an attempt record lasts
    /// [`DIRECT_SEND_OUTCOMES_KEEP_MS`]: [`TerminalLedger::note_attempt_with_logical_id`]
    /// then never evicts one by count.
    fn attempt_room(
        &self,
        entries: &OutboxMap<DirectSendObligation>,
        request_id: Option<[u8; 16]>,
    ) -> bool {
        let mut terminal = self.terminal();
        terminal.prune(now_unix_ms());
        if request_id.is_some_and(|id| terminal.attempts.contains_key(&id)) {
            return true;
        }
        let pending = entries
            .values()
            .flatten()
            .filter_map(DirectSendObligation::request_id_bytes)
            .filter(|id| !terminal.attempts.contains_key(id))
            .count();
        terminal.capped_attempts().saturating_add(pending) < DIRECT_SEND_OUTCOMES_CAP
    }

    fn rider_room(
        &self,
        entries: &OutboxMap<DirectSendObligation>,
        obligation: &DirectSendObligation,
        sender: &RiderDmSender,
    ) -> bool {
        let size = obligation.byte_size();
        let held = || {
            entries.values().flatten().filter_map(|o| {
                let rider = o.options.rider_dm.as_ref()?;
                Some((o, rider.sub_agent_id == sender.sub_agent_id))
            })
        };
        let all = OutboxUsage::of(held().map(|(o, _)| o), &obligation.recipient);
        let own = OutboxUsage::of(
            held().filter(|(_, own)| *own).map(|(o, _)| o),
            &obligation.recipient,
        );
        if !own.admits(size, &RIDER_DM_SENDER_CAPS) || !all.admits(size, &RIDER_DM_ALL_CAPS) {
            return false;
        }
        let request_id = obligation.request_id_bytes();
        let mut terminal = self.terminal();
        terminal.prune(now_unix_ms());
        let (mut own_ended, mut all_ended) = (0usize, 0usize);
        let now_ms = now_unix_ms();
        for (id, entry) in terminal
            .entries
            .iter()
            .filter(|(id, _)| Some(**id) != request_id)
        {
            if !kept_outcome(&entry.outcome, entry.recorded_at_ms, now_ms) {
                continue;
            }
            if let Some(sub_agent_id) = terminal.rider_owner_of(id, now_ms) {
                all_ended += 1;
                own_ended += usize::from(sub_agent_id == sender.sub_agent_id);
            }
        }
        own.total + own_ended < RIDER_DM_SENDER_LEDGER_CAP
            && all.total + all_ended < RIDER_DM_ALL_LEDGER_CAP
    }

    async fn enqueue_inner(
        &self,
        mut obligation: DirectSendObligation,
        ledger: LedgerReceipt,
    ) -> EnqueueOutcome {
        let _admission = self.admission.lock().await;
        let digest = obligation.payload_digest();
        let request_id = obligation.request_id_bytes();
        let has_outcome = {
            let entries = self.entries.read().await;
            if let Some(held) = entries
                .get(&obligation.recipient)
                .and_then(|list| list.iter().find(|o| o.request_id == obligation.request_id))
            {
                if held.payload == obligation.payload {
                    return EnqueueOutcome::AlreadyQueued {
                        deliver_until_ms: held.deliver_until_ms,
                    };
                }
                if !self.is_in_flight(request_id) {
                    return EnqueueOutcome::Conflict;
                }
            }
            if self.is_in_flight(request_id) {
                return EnqueueOutcome::InFlight;
            }
            let (delivered_other, attempted_other, has_outcome) = match request_id {
                Some(id) => {
                    let mut terminal = self.terminal();
                    let ended = terminal.get(&id, now_unix_ms());
                    (
                        ended
                            .as_ref()
                            .is_some_and(|(outcome, d)| outcome.delivered() && *d != digest),
                        terminal.attempted_other(&id, &digest),
                        ended.is_some(),
                    )
                }
                None => (false, false, false),
            };
            if delivered_other || attempted_other || ledger.delivered_other_bytes(&digest) {
                return EnqueueOutcome::Conflict;
            }
            if let Some(sender) = &obligation.options.rider_dm {
                if !self.rider_room(&entries, &obligation, sender) {
                    return EnqueueOutcome::RiderQuota;
                }
            }
            let usage = OutboxUsage::of(entries.values().flatten(), &obligation.recipient);
            if !usage.admits(obligation.byte_size(), &DIRECT_SEND_OUTBOX_CAPS)
                || !self.attempt_room(&entries, request_id)
            {
                return EnqueueOutcome::Full;
            }
            has_outcome
        };
        let _persist = self.persist_lock.lock().await;
        obligation.next_retry_at_ms = 0;
        // The earlier outcome under this key is forgotten durably in the same
        // transaction as storing the obligation, or a load would let it win
        // over the new one.
        let forget_id = if has_outcome { request_id } else { None };
        let wall_now_ms = now_unix_ms();
        if let Err(e) = self
            .store
            .enqueue_tx(obligation.clone(), forget_id, wall_now_ms)
            .await
        {
            return EnqueueOutcome::WriteFailed(e);
        }
        if let Some(id) = forget_id {
            self.terminal().forget(&id, wall_now_ms);
        }
        if let Some(id) = request_id {
            let rider_owner = self.obligation_rider_owner(&obligation);
            self.terminal().note_obligation_meta(
                id,
                &obligation.logical_id,
                rider_owner,
                wall_now_ms,
            );
        }
        // A new send under this key: an outcome an earlier pass could not
        // write was about a send that is gone.
        if let Some(id) = request_id {
            self.unwritten().remove(&id);
        }
        {
            let mut entries = self.entries.write().await;
            let list = entries.entry(obligation.recipient.clone()).or_default();
            list.retain(|o| o.request_id != obligation.request_id);
            list.push(obligation);
            list.sort_by_key(DirectSendObligation::first_seen_ms);
        }
        EnqueueOutcome::Queued
    }

    async fn cancel_inner(&self, recipient: AgentId, request_id: [u8; 16]) -> CancelOutcome {
        let _admission = self.admission.lock().await;
        let recipient_hex = hex::encode(recipient.as_bytes());
        let request_hex = hex::encode(request_id);
        let held = self
            .entries
            .read()
            .await
            .get(&recipient_hex)
            .and_then(|list| list.iter().find(|o| o.request_id == request_hex).cloned());
        let Some(held) = held else {
            return CancelOutcome::NotHeld;
        };
        if self.is_in_flight(Some(request_id)) {
            return CancelOutcome::InFlight;
        }
        let _persist = self.persist_lock.lock().await;
        let wall_now_ms = now_unix_ms();
        let digest = held.payload_digest();
        let meta = self.meta_for_obligation(&held);
        let outcome = (request_id, DirectSendTerminal::Cancelled, digest);
        let rows = self.build_outcome_rows([(&outcome, Some(&meta))], wall_now_ms);
        if let Err(e) = self
            .store
            .settle_outcomes_and_remove_tx(
                rows,
                vec![(recipient_hex, request_hex)],
                None,
                wall_now_ms,
            )
            .await
        {
            return CancelOutcome::NotDurable(e);
        }
        let event = self.record_terminal(
            &mut self.terminal(),
            request_id,
            DirectSendTerminal::Cancelled,
            digest,
            wall_now_ms,
            Some(meta),
        );
        self.remove_held_in_memory(&[held]).await;
        self.emit_sse_event(event);
        CancelOutcome::Cancelled
    }

    async fn drop_recipient_inner(&self, recipient: AgentId, code: String) -> usize {
        let _admission = self.admission.lock().await;
        let recipient_hex = hex::encode(recipient.as_bytes());
        let mut held: Vec<DirectSendObligation> = self
            .entries
            .read()
            .await
            .get(&recipient_hex)
            .cloned()
            .unwrap_or_default();
        let mut marked = 0;
        {
            let mut in_flight = self.in_flight();
            held.retain(|o| {
                let mark = o.request_id_bytes().and_then(|id| in_flight.get_mut(&id));
                match mark {
                    Some(mark) => {
                        *mark = Some(code.clone());
                        marked += 1;
                        false
                    }
                    None => true,
                }
            });
        }
        if held.is_empty() {
            return marked;
        }
        let outcomes_with_meta: Vec<(Outcome, TerminalEventMeta)> = held
            .iter()
            .filter_map(|o| {
                o.request_id_bytes().map(|id| {
                    (
                        (
                            id,
                            DirectSendTerminal::failed(code.clone()),
                            o.payload_digest(),
                        ),
                        self.meta_for_obligation(o),
                    )
                })
            })
            .collect();
        let remove_keys: Vec<(String, String)> = held
            .iter()
            .map(|o| (o.recipient.clone(), o.request_id.clone()))
            .collect();
        let _persist = self.persist_lock.lock().await;
        let wall_now_ms = now_unix_ms();
        let rows = self.build_outcome_rows(
            outcomes_with_meta.iter().map(|(o, m)| (o, Some(m))),
            wall_now_ms,
        );
        if let Err(e) = self
            .store
            .settle_outcomes_and_remove_tx(rows, remove_keys, None, wall_now_ms)
            .await
        {
            tracing::error!("#1109: failed to record dropped sends to a blocked contact: {e}");
            return marked;
        }
        let mut pending_events = Vec::with_capacity(outcomes_with_meta.len());
        {
            let mut terminal = self.terminal();
            for ((request_id, outcome, digest), meta) in outcomes_with_meta {
                pending_events.push(self.record_terminal(
                    &mut terminal,
                    request_id,
                    outcome,
                    digest,
                    wall_now_ms,
                    Some(meta),
                ));
            }
        }
        let count = held.len();
        self.remove_held_in_memory(&held).await;
        for event in pending_events {
            self.emit_sse_event(event);
        }
        count + marked
    }

    async fn announce_expired_approvals(&self, now_ms: u64) {
        let _persist = self.persist_lock.lock().await;
        let mut rows = Vec::new();
        let mut attempts = Vec::new();
        let expired = {
            let mut terminal = self.terminal();
            let expired = terminal.unannounced_expired_approvals(now_ms);
            for approval in &expired {
                if let Some(entry) = terminal.entries.get(&approval.request_id) {
                    rows.push(OutcomeRow {
                        request_id: approval.request_id,
                        outcome: entry.outcome.clone(),
                        digest: entry.digest,
                        recorded_at_ms: entry.recorded_at_ms,
                        seq: entry.seq,
                        logical_id: terminal
                            .logical_id_of(&approval.request_id, now_ms)
                            .or_else(|| terminal.attempt_logical_id(&approval.request_id)),
                        sub_agent_id: terminal.rider_owner_of(&approval.request_id, now_ms),
                        recipient: terminal.recipient_of(&approval.request_id),
                    });
                }
                if let Some(attempt) = terminal.attempts.get(&approval.request_id) {
                    attempts.push((approval.request_id, attempt.clone()));
                }
            }
            expired
        };
        if expired.is_empty() {
            return;
        }
        if let Err(e) = self
            .store
            .settle_pass_tx(
                rows,
                attempts.clone(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                0,
                now_ms,
            )
            .await
        {
            tracing::error!("failed to record expired pending approvals: {e}");
            return;
        }
        if let Some(history) = self.history.get() {
            for approval in &expired {
                history.mirror_dm_delivery(
                    approval.request_id,
                    None,
                    crate::history::DmDeliveryState::Expired,
                );
            }
        }
        self.terminal().expired_approvals_announced(&expired);
        let attempts: HashMap<[u8; 16], AttemptEntry> = attempts.into_iter().collect();
        for approval in expired {
            let Some(attempt) = attempts.get(&approval.request_id) else {
                tracing::warn!(
                    request_id = %hex::encode(approval.request_id),
                    "a pending approval without an attempt record expired; no event sent"
                );
                continue;
            };
            if self.events.get().is_none() {
                continue;
            }
            // Built like every other terminal event, so the rider that sent
            // it gets sub_agent_id and sees it on /rider/events.
            let Some((digest, recorded_at_ms)) = self
                .terminal()
                .entries
                .get(&approval.request_id)
                .filter(|entry| entry.seq == approval.seq)
                .map(|entry| (entry.digest, entry.recorded_at_ms))
            else {
                continue;
            };
            let (logical_id, sub_agent_id) = {
                let terminal = self.terminal();
                (
                    terminal
                        .logical_id_of(&approval.request_id, now_ms)
                        .or_else(|| attempt.logical_id.clone()),
                    terminal.rider_owner_of(&approval.request_id, now_ms),
                )
            };
            let meta = TerminalEventMeta {
                logical_id: Some(logical_id.unwrap_or_default()),
                agent_id: attempt.recipient.clone(),
                retry_count: 0,
                last_error: None,
                sub_agent_id,
                late_ack: false,
                expired_reason: Some(approval.reason),
            };
            self.emit_sse_event(build_terminal_sse_event(
                approval.request_id,
                &DirectSendTerminal::Expired,
                digest,
                recorded_at_ms,
                &meta,
            ));
        }
    }

    async fn settle_late_ack_inner(
        &self,
        request_id: [u8; 16],
        sender: AgentId,
        machine: MachineId,
    ) -> bool {
        let _admission = self.admission.lock().await;
        if self.is_in_flight(Some(request_id)) {
            return false;
        }
        let sender_hex = hex::encode(sender.as_bytes());
        let attempted = self
            .terminal()
            .only_attempted(&request_id, &sender_hex, &machine);
        let Some(attempted) = attempted else {
            tracing::info!(
                request_id = %hex::encode(request_id),
                "#1109: late ACK ignored: no single attempted payload to this sender and machine"
            );
            return false;
        };
        let request_hex = hex::encode(request_id);
        let held = self
            .entries
            .read()
            .await
            .get(&sender_hex)
            .and_then(|list| list.iter().find(|o| o.request_id == request_hex).cloned());
        if let Some(held) = held {
            if held.payload_digest() != attempted {
                tracing::info!(
                    request_id = %request_hex,
                    "#1109: late ACK ignored: the held payload was never attempted"
                );
                return false;
            }
            let _persist = self.persist_lock.lock().await;
            let wall_now_ms = now_unix_ms();
            let mut meta = self.meta_for_obligation(&held);
            meta.late_ack = true;
            let outcome = (request_id, DirectSendTerminal::Delivered, attempted);
            let rows = self.build_outcome_rows([(&outcome, Some(&meta))], wall_now_ms);
            if let Err(e) = self
                .store
                .settle_outcomes_and_remove_tx(
                    rows,
                    vec![(sender_hex.clone(), held.request_id.clone())],
                    Some((sender_hex.clone(), 0)),
                    wall_now_ms,
                )
                .await
            {
                tracing::error!("#1109: failed to record a late ACK: {e}");
                return false;
            }
            let event = self.record_terminal(
                &mut self.terminal(),
                request_id,
                DirectSendTerminal::Delivered,
                attempted,
                wall_now_ms,
                Some(meta),
            );
            self.remove_held_in_memory(&[held]).await;
            self.mark_recipient_responsive(&sender_hex, 0).await;
            self.emit_sse_event(event);
            tracing::info!(
                request_id = %request_hex,
                "#1109: a late durable ACK settled a queued direct send"
            );
            return true;
        }
        let (ended, logical_id) = {
            let mut terminal = self.terminal();
            let ended = terminal.get(&request_id, now_unix_ms());
            let logical_id = terminal.attempt_logical_id(&request_id);
            (ended, logical_id)
        };
        match ended {
            Some((outcome, digest)) if !outcome.delivered() && digest == attempted => {
                let _persist = self.persist_lock.lock().await;
                let wall_now_ms = now_unix_ms();
                let meta = {
                    let terminal = self.terminal();
                    TerminalEventMeta {
                        logical_id: terminal
                            .logical_id_of(&request_id, wall_now_ms)
                            .or(logical_id),
                        agent_id: sender_hex.clone(),
                        retry_count: 0,
                        last_error: None,
                        sub_agent_id: terminal.rider_owner_of(&request_id, wall_now_ms),
                        late_ack: true,
                        expired_reason: None,
                    }
                };
                let late = (request_id, DirectSendTerminal::DeliveredLate, digest);
                let rows = self.build_outcome_rows([(&late, Some(&meta))], wall_now_ms);
                match self
                    .store
                    .settle_outcomes_and_remove_tx(
                        rows,
                        Vec::new(),
                        Some((sender_hex.clone(), 0)),
                        wall_now_ms,
                    )
                    .await
                {
                    Ok(()) => {
                        let event = self.record_terminal(
                            &mut self.terminal(),
                            request_id,
                            DirectSendTerminal::DeliveredLate,
                            digest,
                            wall_now_ms,
                            Some(meta),
                        );
                        self.mark_recipient_responsive(&sender_hex, 0).await;
                        self.emit_sse_event(event);
                        true
                    }
                    Err(e) => {
                        tracing::error!("#1109: failed to record a late ACK: {e}");
                        false
                    }
                }
            }
            _ => false,
        }
    }
}

impl DirectSendOutbox {
    pub(in crate::server) fn new(path: PathBuf) -> Self {
        Self {
            inner: Arc::new(DirectSendOutboxInner {
                entries: RwLock::new(HashMap::new()),
                store: SqliteOutboxStore::new(path),
                persist_lock: Mutex::new(()),
                admission: Mutex::new(()),
                terminal: std::sync::Mutex::new(TerminalLedger::default()),
                in_flight: std::sync::Mutex::new(HashMap::new()),
                unwritten: std::sync::Mutex::new(HashMap::new()),
                nudged: std::sync::Mutex::new(HashMap::new()),
                resume_nudged: std::sync::Mutex::new(HashMap::new()),
                pending_nudges: std::sync::Mutex::new(HashMap::new()),
                unresponsive: std::sync::Mutex::new(HashMap::new()),
                offline_probe_after: std::sync::Mutex::new(HashMap::new()),
                woken: std::sync::Mutex::new(HashSet::new()),
                history: std::sync::OnceLock::new(),
                events: std::sync::OnceLock::new(),
                local_agent_id: std::sync::OnceLock::new(),
            }),
        }
    }

    /// #2454: mirror committed outcomes to `history` from now on. Only the
    /// first call takes effect.
    pub(in crate::server) fn mirror_outcomes_to(&self, history: crate::history::HistoryHandle) {
        let _ = self.inner.history.set(history);
    }

    /// Broadcast `direct_send.*` events to `events` from now on.
    /// Only the first call takes effect.
    pub(in crate::server) fn emit_events_to(
        &self,
        events: tokio::sync::broadcast::Sender<crate::server::sse::SseEvent>,
    ) {
        let _ = self.inner.events.set(events);
    }

    pub(in crate::server) fn set_local_agent_id(&self, agent_id_hex: String) {
        let _ = self.inner.local_agent_id.set(agent_id_hex);
    }

    pub(in crate::server) fn rider_owner_for_payload(
        &self,
        payload: &[u8],
        now_ms: u64,
    ) -> Option<String> {
        let local_hex = self.inner.local_agent_id.get()?;
        super::rider::verified_outbound_rider_sub_agent_id(payload, local_hex, now_ms / 1_000)
    }

    /// The kept terminal outcomes of queued sends that `sub_agent_id` sent,
    /// oldest first, as the `direct_send.*` events they were pushed as, each
    /// marked "replay": true. Pending approvals, and approval expiries still to
    /// be announced, are skipped. Used by
    /// /rider/events on connect and after it lags, so a rider that was away
    /// still learns the outcomes without polling.
    pub(in crate::server) fn rider_outcomes(
        &self,
        sub_agent_id: &str,
        now_ms: u64,
    ) -> Vec<crate::server::sse::SseEvent> {
        let terminal = self.inner.terminal();
        let mut rows: Vec<(&[u8; 16], &TerminalEntry, u64)> = terminal
            .entries
            .iter()
            .map(|(id, entry)| (id, entry, terminal.pushed_at_ms(id, entry)))
            .filter(|(id, entry, pushed_at_ms)| {
                !entry.is_pending()
                    && kept(*pushed_at_ms, now_ms)
                    && terminal
                        .rider_owner_of(id, now_ms)
                        .is_some_and(|owner| owner.eq_ignore_ascii_case(sub_agent_id))
                    && !terminal.expiry_unannounced(id, entry)
            })
            .collect();
        rows.sort_by_key(|(_, entry, _)| entry.seq);
        let mut events = Vec::with_capacity(rows.len());
        for (request_id, entry, pushed_at_ms) in rows {
            let Some(agent_id) = terminal.recipient_of(request_id) else {
                tracing::warn!(
                    request_id = %hex::encode(request_id),
                    "a rider outcome without a known recipient is not replayed"
                );
                continue;
            };
            let meta = TerminalEventMeta {
                logical_id: terminal
                    .logical_id_of(request_id, now_ms)
                    .or_else(|| terminal.attempt_logical_id(request_id)),
                agent_id,
                retry_count: 0,
                last_error: None,
                sub_agent_id: terminal.rider_owner_of(request_id, now_ms),
                late_ack: false,
                expired_reason: entry.expired_reason,
            };
            let Some(mut event) = build_terminal_sse_event(
                *request_id,
                &entry.outcome,
                entry.digest,
                pushed_at_ms,
                &meta,
            ) else {
                continue;
            };
            if let Some(obj) = event.data.as_object_mut() {
                obj.insert("replay".to_string(), serde_json::json!(true));
            }
            events.push(event);
        }
        events
    }

    /// Remember a synchronous durable send before it goes out, so a late ACK
    /// can name it. In memory, as the DM ledger's tombstones are.
    pub(in crate::server) fn note_sync_send(&self, send: SyncSend, now_ms: u64) {
        self.inner.terminal().note_sync_send(send, now_ms);
    }

    /// Emit `direct_send.delivered` for `send` unless this delivery was
    /// already emitted.
    pub(in crate::server) fn emit_sync_delivered(&self, send: SyncSend, late: bool, now_ms: u64) {
        if self.inner.events.get().is_none() {
            return;
        }
        let SyncSend {
            request_id,
            logical_id,
            recipient,
            payload_digest,
            sub_agent_id,
        } = send;
        let should_emit =
            self.inner
                .terminal()
                .note_sync_delivered(request_id, payload_digest, now_ms);
        if !should_emit {
            return;
        }
        let meta = TerminalEventMeta {
            logical_id,
            agent_id: hex::encode(recipient.as_bytes()),
            retry_count: 0,
            last_error: None,
            sub_agent_id,
            late_ack: late,
            expired_reason: None,
        };
        let event = build_terminal_sse_event(
            request_id,
            &DirectSendTerminal::Delivered,
            payload_digest,
            now_ms,
            &meta,
        );
        self.inner.emit_sse_event(event);
    }

    /// Emit `direct_send.delivered` (`late: true`) for a late ACK that
    /// [`Self::settle_late_ack`] did not settle, when the DM ledger proves
    /// the delivery and the send is one this outbox recorded. An obligation
    /// still held for the same bytes is left to the next pass, which settles
    /// it from the same ledger entry.
    async fn emit_unsettled_late_ack(
        &self,
        ack: &crate::dm::OrphanDurableAck,
        ledger: LedgerReceipt,
    ) {
        if ledger.status != DmReceiptStatus::DeliveredLate
            || ledger.machine.is_some_and(|m| m != ack.machine)
        {
            return;
        }
        let Some(digest) = ledger.digest else {
            return;
        };
        let _admission = self.inner.admission.lock().await;
        let held = self
            .held(
                &hex::encode(ack.sender.as_bytes()),
                &hex::encode(ack.request_id),
            )
            .await;
        if held == Some(digest) {
            return;
        }
        let now_ms = now_unix_ms();
        let send = self
            .inner
            .terminal()
            .sync_send_for(ack.request_id, ack.sender, digest, now_ms);
        if let Some(send) = send {
            self.emit_sync_delivered(send, true, now_ms);
        }
    }

    #[cfg(test)]
    fn terminal(&self) -> std::sync::MutexGuard<'_, TerminalLedger> {
        self.inner.terminal()
    }

    #[cfg(test)]
    pub(in crate::server) fn db_path(&self) -> &Path {
        self.inner.store.db_path()
    }

    #[cfg(test)]
    async fn pragmas_for_test(&self) -> Result<store::StorePragmas, String> {
        self.inner.store.pragmas().await
    }

    #[cfg(test)]
    pub(in crate::server) async fn set_read_only_for_test(
        &self,
        read_only: bool,
    ) -> Result<(), String> {
        self.inner.store.set_read_only(read_only).await
    }

    #[cfg(test)]
    fn set_skip_migration_rename_for_test(&self, skip: bool) {
        self.inner.store.set_skip_migration_rename(skip);
    }

    #[cfg(test)]
    fn set_busy_timeout_ms_for_test(&self, ms: i64) {
        self.inner.store.set_busy_timeout_ms(ms);
    }

    #[cfg(test)]
    fn set_after_enqueue_commit_hook_for_test(&self, hook: store::PostCommitHook) {
        self.inner.store.set_after_enqueue_commit_hook(hook);
    }

    #[cfg(test)]
    fn sync_parent_dir_for_test(&self) -> Result<(), String> {
        self.inner.store.sync_parent_dir_for_test()
    }

    /// Test seam: write outcomes durably without touching the obligations table.
    #[cfg(test)]
    pub(in crate::server) async fn record_outcomes_only(
        &self,
        outcomes: Vec<Outcome>,
    ) -> Result<(), String> {
        if outcomes.is_empty() {
            return Ok(());
        }
        let _persist = self.inner.persist_lock.lock().await;
        let wall_now_ms = now_unix_ms();
        let rows = self
            .inner
            .build_outcome_rows(outcomes.iter().map(|o| (o, None)), wall_now_ms);
        self.inner
            .store
            .settle_outcomes_and_remove_tx(rows, Vec::new(), None, wall_now_ms)
            .await?;
        let mut terminal = self.inner.terminal();
        for (request_id, outcome, digest) in outcomes {
            self.inner.record_terminal(
                &mut terminal,
                request_id,
                outcome,
                digest,
                wall_now_ms,
                None,
            );
        }
        Ok(())
    }

    /// Test seam: note attempted digests, and the machine each attempt was
    /// pinned to, durably.
    #[cfg(test)]
    pub(in crate::server) async fn note_attempts(
        &self,
        attempts: Vec<([u8; 16], String, [u8; 32], MachineId)>,
    ) -> Result<(), String> {
        if attempts.is_empty() {
            return Ok(());
        }
        let _persist = self.inner.persist_lock.lock().await;
        let wall_now_ms = now_unix_ms();
        let prepared: Vec<([u8; 16], AttemptEntry)> = {
            let terminal = self.inner.terminal();
            let mut staged: HashMap<[u8; 16], AttemptEntry> = HashMap::new();
            for (request_id, recipient, digest, machine) in &attempts {
                let entry = staged.entry(*request_id).or_insert_with(|| {
                    terminal.prepare_attempt_entry(
                        *request_id,
                        recipient,
                        None,
                        *digest,
                        wall_now_ms,
                    )
                });
                entry.last_ms = wall_now_ms;
                if !entry.digests.contains(digest)
                    && entry.digests.len() < DIRECT_SEND_ATTEMPT_DIGESTS_CAP
                {
                    entry.digests.push(*digest);
                }
                if !entry.machines.contains(machine)
                    && entry.machines.len() < DIRECT_SEND_ATTEMPT_MACHINES_CAP
                {
                    entry.machines.push(*machine);
                }
            }
            staged.into_iter().collect()
        };
        self.inner
            .store
            .record_attempts_tx(prepared, Vec::new(), wall_now_ms, wall_now_ms)
            .await?;
        let mut terminal = self.inner.terminal();
        for (request_id, recipient, digest, machine) in attempts {
            terminal.note_attempt(request_id, &recipient, digest, wall_now_ms);
            terminal.note_machine(&request_id, machine);
        }
        Ok(())
    }

    /// Persist a durable send that received `queued_pending_approval` from
    /// `machine` so `GET /direct/receipts/{logical_id}` reads `pending` across
    /// restarts (up to the 7-day request TTL) and a later v2 `Accepted` ACK
    /// settles it via [`Self::settle_late_ack`].
    pub(in crate::server) async fn record_pending_approval(
        &self,
        request_id: [u8; 16],
        logical_id: &str,
        recipient: AgentId,
        machine: MachineId,
        digest: [u8; 32],
    ) -> Result<(), String> {
        let inner = Arc::clone(&self.inner);
        let logical_id = logical_id.to_string();
        tokio::spawn(async move {
            let _admission = inner.admission.lock().await;
            let _persist = inner.persist_lock.lock().await;
            let wall_now_ms = now_unix_ms();
            if inner
                .terminal()
                .get(&request_id, wall_now_ms)
                .is_some_and(|(outcome, _)| outcome.delivered())
            {
                return Ok(());
            }
            let recipient_hex = hex::encode(recipient.as_bytes());
            let mut attempt = {
                let terminal = inner.terminal();
                terminal.prepare_attempt_entry(
                    request_id,
                    &recipient_hex,
                    Some(&logical_id),
                    digest,
                    wall_now_ms,
                )
            };
            if !attempt.machines.contains(&machine)
                && attempt.machines.len() < DIRECT_SEND_ATTEMPT_MACHINES_CAP
            {
                attempt.machines.push(machine);
            }
            attempt.approval_since_ms =
                Some(inner.terminal().approval_since_ms(&request_id, wall_now_ms));
            let meta = TerminalEventMeta {
                logical_id: Some(logical_id.clone()),
                agent_id: recipient_hex.clone(),
                retry_count: 0,
                last_error: None,
                sub_agent_id: None,
                late_ack: false,
                expired_reason: None,
            };
            let outcome = (request_id, DirectSendTerminal::PendingApproval, digest);
            let rows = inner.build_outcome_rows([(&outcome, Some(&meta))], wall_now_ms);
            inner
                .store
                .settle_pass_tx(
                    rows,
                    vec![(request_id, attempt)],
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    0,
                    wall_now_ms,
                )
                .await?;
            let mut terminal = inner.terminal();
            terminal.note_attempt_with_logical_id(
                request_id,
                &recipient_hex,
                Some(&logical_id),
                digest,
                wall_now_ms,
            );
            terminal.note_machine(&request_id, machine);
            let _ = inner.record_terminal(
                &mut terminal,
                request_id,
                DirectSendTerminal::PendingApproval,
                digest,
                wall_now_ms,
                Some(meta),
            );
            Ok(())
        })
        .await
        .map_err(|e| format!("outbox pending_approval task failed: {e}"))?
    }

    #[cfg(test)]
    pub(in crate::server) async fn load(&self, aside_stamp_ms: u64) -> Result<(), String> {
        self.load_at(DirectSendNow {
            wall_ms: aside_stamp_ms,
            mono_ms: 0,
        })
        .await
    }

    /// Load the outbox database at boot (running one-time legacy JSON
    /// migration if present). Missing means empty; a corrupt or
    /// unsupported-schema database is moved aside, the outbox starts empty,
    /// and the error is returned (the daemon still starts). Non-corruption
    /// open errors return the error and keep the file in place. Persisted
    /// retry times belong to the previous process's monotonic clock, so
    /// loaded obligations are spread deterministically over
    /// `0..=DIRECT_SEND_RESTART_SPREAD_MS` from `now.mono_ms` (capped at
    /// `deliver_until_ms`). An obligation that also has a recorded outcome
    /// is removed: the outcome wins.
    pub(in crate::server) async fn load_at(&self, now: DirectSendNow) -> Result<(), String> {
        let _admission = self.inner.admission.lock().await;
        let _persist = self.inner.persist_lock.lock().await;
        let mut loaded = self.inner.store.load_and_migrate(now, now_unix_ms()).await;
        for obligation in loaded.entries.values_mut().flatten() {
            let spread = restart_spread_ms(&obligation.request_id);
            obligation.next_retry_at_ms =
                schedule_next_retry_at_ms(now, obligation.deliver_until_ms, spread);
        }
        {
            let mut unresponsive = self.inner.unresponsive();
            unresponsive.clear();
            for (recipient, list) in &loaded.entries {
                let max_retries = list.iter().map(|o| o.retry_count).max().unwrap_or(0);
                if max_retries > 0 {
                    unresponsive.insert(
                        recipient.clone(),
                        UnresponsiveState {
                            gate_ms: 0,
                            probe_retries: max_retries,
                            wake_followup_spent: false,
                        },
                    );
                }
            }
        }
        {
            let mut probes = self.inner.offline_probe_after();
            probes.clear();
            if now.wall_ms > 0 {
                for (recipient, last_wall) in loaded.last_real_attempt_walls {
                    let remaining = if now.wall_ms >= last_wall {
                        DIRECT_SEND_OFFLINE_PROBE_MS.saturating_sub(now.wall_ms - last_wall)
                    } else {
                        DIRECT_SEND_OFFLINE_PROBE_MS
                    };
                    if remaining > 0 {
                        probes.insert(recipient, now.mono_ms.saturating_add(remaining));
                    }
                }
            }
        }
        for obligation in loaded.entries.values().flatten() {
            if let Some(id) = obligation.request_id_bytes() {
                let rider_owner = self.inner.obligation_rider_owner(obligation);
                loaded.terminal.note_obligation_meta(
                    id,
                    &obligation.logical_id,
                    rider_owner,
                    now.wall_ms,
                );
            }
        }
        self.inner.woken().clear();
        self.inner.pending_nudges().clear();
        *self.inner.entries.write().await = loaded.entries;
        *self.inner.terminal() = loaded.terminal;
        self.inner.unwritten().clear();
        if loaded.errors.is_empty() {
            Ok(())
        } else {
            Err(loaded.errors.join("; "))
        }
    }

    /// #1109 S2: an accepted v2 ACK for `request_id` arrived from `sender`
    /// on `machine` with no waiter (for example after a restart, or after a
    /// resend timed out). It proves delivery only of the bytes ever attempted under
    /// that id, so it counts only when exactly one digest was attempted, to
    /// `sender`, and an attempt was pinned to `machine` (#2007; an attempt
    /// record with no machine, such as one written before #2007, matches no
    /// ACK):
    ///
    /// - a held obligation with that digest is settled `delivered` (no
    ///   further send);
    /// - with nothing held, an `expired`, `failed`, `cancelled` or pending
    ///   approval outcome with that digest becomes `delivered_late`.
    ///
    /// Anything else changes nothing. Returns whether something changed.
    pub(in crate::server) async fn settle_late_ack(
        &self,
        request_id: &[u8; 16],
        sender: &AgentId,
        machine: &MachineId,
    ) -> bool {
        let inner = Arc::clone(&self.inner);
        let request_id = *request_id;
        let sender = *sender;
        let machine = *machine;
        tokio::spawn(async move {
            inner
                .settle_late_ack_inner(request_id, sender, machine)
                .await
        })
        .await
        .unwrap_or(false)
    }

    pub(in crate::server) async fn has_held_for(&self, recipient: &AgentId) -> bool {
        let recipient_hex = hex::encode(recipient.as_bytes());
        self.inner
            .entries
            .read()
            .await
            .get(&recipient_hex)
            .is_some_and(|list| !list.is_empty())
    }

    pub(in crate::server) async fn held_recipients(&self) -> HashSet<AgentId> {
        self.inner
            .entries
            .read()
            .await
            .iter()
            .filter(|(_, list)| !list.is_empty())
            .filter_map(|(hex_id, _)| crate::server::parse_agent_id_hex(hex_id).ok())
            .collect()
    }

    /// #1109 S2 / D20 G1: a wake (`Advert`, `PeerConnected`, or `AgentOnline`)
    /// arrived for `recipient`. Its held obligations become due at `now` (in
    /// memory; `retry_count` is unchanged), its unresponsive head-of-line
    /// gate is lowered to `now`, and its next pass bypasses the offline gate
    /// once. Returns whether any matched. A recipient nudged less than
    /// [`DIRECT_SEND_NUDGE_MIN_MS`] ago is deferred into `pending_nudges`
    /// (coalesced, one entry per recipient) so the early wake is retried
    /// once the throttle window expires rather than lost.
    pub(in crate::server) async fn nudge_recipient(
        &self,
        recipient: &AgentId,
        now: DirectSendNow,
    ) -> bool {
        let recipient_hex = hex::encode(recipient.as_bytes());
        let throttled_until = {
            let mut nudged = self.inner.nudged();
            let nudged_recently =
                |at: u64| at.saturating_add(DIRECT_SEND_NUDGE_MIN_MS) > now.mono_ms;
            let recent_at = nudged
                .get(&recipient_hex)
                .copied()
                .filter(|&at| nudged_recently(at));
            if recent_at.is_none() {
                nudged.retain(|_, at| nudged_recently(*at));
            }
            recent_at
        };
        if let Some(last_at) = throttled_until {
            let has_held = self
                .inner
                .entries
                .read()
                .await
                .get(&recipient_hex)
                .is_some_and(|list| !list.is_empty());
            if has_held {
                let due_at = last_at.saturating_add(DIRECT_SEND_NUDGE_MIN_MS);
                self.inner
                    .pending_nudges()
                    .entry(recipient_hex)
                    .and_modify(|existing| *existing = (*existing).min(due_at))
                    .or_insert(due_at);
            }
            return false;
        }
        // Keep `retry_count` on wakes: connection/presence churn while a peer
        // keeps failing would otherwise pin backoff at step 1.
        let mut matched = false;
        if let Some(list) = self.inner.entries.write().await.get_mut(&recipient_hex) {
            for obligation in list.iter_mut() {
                obligation.next_retry_at_ms = obligation.next_retry_at_ms.min(now.mono_ms);
                matched = true;
            }
        }
        if matched {
            if let Some(state) = self.inner.unresponsive().get_mut(&recipient_hex) {
                state.gate_ms = state.gate_ms.min(now.mono_ms);
            }
            self.inner.woken().insert(recipient_hex.clone());
            self.inner.pending_nudges().remove(&recipient_hex);
            self.inner.nudged().insert(recipient_hex, now.mono_ms);
        }
        matched
    }

    async fn flush_pending_nudges(&self, now: DirectSendNow) {
        let ready: Vec<String> = {
            let mut pending = self.inner.pending_nudges();
            let ready: Vec<String> = pending
                .iter()
                .filter(|(_, &due_ms)| due_ms <= now.mono_ms)
                .map(|(recipient, _)| recipient.clone())
                .collect();
            for recipient in &ready {
                pending.remove(recipient);
            }
            ready
        };
        if ready.is_empty() {
            return;
        }
        let mut matched = Vec::new();
        {
            let mut entries = self.inner.entries.write().await;
            for recipient_hex in ready {
                if let Some(list) = entries.get_mut(&recipient_hex) {
                    if !list.is_empty() {
                        for obligation in list.iter_mut() {
                            obligation.next_retry_at_ms =
                                obligation.next_retry_at_ms.min(now.mono_ms);
                        }
                        matched.push(recipient_hex);
                    }
                }
            }
        }
        for recipient_hex in matched {
            if let Some(state) = self.inner.unresponsive().get_mut(&recipient_hex) {
                state.gate_ms = state.gate_ms.min(now.mono_ms);
            }
            self.inner.woken().insert(recipient_hex.clone());
            self.inner.nudged().insert(recipient_hex, now.mono_ms);
        }
    }

    async fn nudge_recipient_for_resume(&self, recipient: &AgentId, now: DirectSendNow) -> bool {
        let recipient_hex = hex::encode(recipient.as_bytes());
        let throttled = {
            let mut resume_nudged = self.inner.resume_nudged();
            let recent = |at: u64| at.saturating_add(DIRECT_SEND_NUDGE_MIN_MS) > now.mono_ms;
            let is_recent = resume_nudged
                .get(&recipient_hex)
                .copied()
                .is_some_and(recent);
            if !is_recent {
                resume_nudged.retain(|_, at| recent(*at));
            }
            is_recent
        };
        if throttled {
            return false;
        }
        let mut matched = false;
        if let Some(list) = self.inner.entries.write().await.get_mut(&recipient_hex) {
            for obligation in list.iter_mut() {
                obligation.next_retry_at_ms = obligation.next_retry_at_ms.min(now.mono_ms);
                matched = true;
            }
        }
        if matched {
            if let Some(state) = self.inner.unresponsive().get_mut(&recipient_hex) {
                state.gate_ms = state.gate_ms.min(now.mono_ms);
            }
            self.inner.woken().insert(recipient_hex.clone());
            self.inner.pending_nudges().remove(&recipient_hex);
            self.inner
                .nudged()
                .insert(recipient_hex.clone(), now.mono_ms);
            self.inner
                .resume_nudged()
                .insert(recipient_hex, now.mono_ms);
        }
        matched
    }

    /// Clear `offline_probe_after` gates and nudge every held recipient on
    /// sleep/wake or interface/NAT change. Duplicate `SystemResume` nudges
    /// remain paced by [`DIRECT_SEND_NUDGE_MIN_MS`], while an earlier advert
    /// or presence nudge never suppresses a resume retry.
    pub(in crate::server) async fn nudge_all_on_resume(&self, now: DirectSendNow) -> bool {
        self.inner.offline_probe_after().clear();
        let held = self.held_recipients().await;
        let mut any_nudged = false;
        for recipient in held {
            if self.nudge_recipient_for_resume(&recipient, now).await {
                any_nudged = true;
            }
        }
        any_nudged
    }

    #[cfg(test)]
    pub(in crate::server) async fn snapshot(&self) -> Vec<DirectSendObligation> {
        self.inner
            .entries
            .read()
            .await
            .values()
            .flatten()
            .cloned()
            .collect()
    }

    /// Store `obligation` unless the same request is already held. `ledger`
    /// is what the DM receipt ledger knows about its request id.
    ///
    /// Runs the SQLite commit and in-memory update in a spawned task so
    /// dropping the caller's future cannot leave committed rows invisible to
    /// the worker.
    pub(in crate::server) async fn enqueue(
        &self,
        obligation: DirectSendObligation,
        ledger: LedgerReceipt,
    ) -> EnqueueOutcome {
        let inner = Arc::clone(&self.inner);
        match tokio::spawn(async move { inner.enqueue_inner(obligation, ledger).await }).await {
            Ok(outcome) => outcome,
            Err(e) => EnqueueOutcome::WriteFailed(format!("outbox enqueue task failed: {e}")),
        }
    }

    /// Record `cancelled` durably for the held obligation `request_id` to
    /// `recipient` and remove it atomically. While an attempt is in flight
    /// the answer is [`CancelOutcome::InFlight`]: the attempt cannot be
    /// recalled. When the outcome cannot be written the send stays held
    /// ([`CancelOutcome::NotDurable`]).
    pub(in crate::server) async fn cancel(
        &self,
        recipient: &AgentId,
        request_id: &[u8; 16],
    ) -> CancelOutcome {
        let inner = Arc::clone(&self.inner);
        let recipient = *recipient;
        let request_id = *request_id;
        match tokio::spawn(async move { inner.cancel_inner(recipient, request_id).await }).await {
            Ok(outcome) => outcome,
            Err(e) => CancelOutcome::NotDurable(format!("outbox cancel task failed: {e}")),
        }
    }

    /// Record `failed` with `code` durably for every obligation held for
    /// `recipient` (a contact was blocked) and remove them atomically. An
    /// obligation with an attempt in flight is marked instead: the attempt's
    /// outcome is recorded and it is not sent again. Returns how many.
    pub(in crate::server) async fn drop_recipient(&self, recipient: &AgentId, code: &str) -> usize {
        let inner = Arc::clone(&self.inner);
        let recipient = *recipient;
        let code = code.to_string();
        tokio::spawn(async move { inner.drop_recipient_inner(recipient, code).await })
            .await
            .unwrap_or(0)
    }

    async fn held(&self, recipient_hex: &str, request_id_hex: &str) -> Option<[u8; 32]> {
        self.inner
            .entries
            .read()
            .await
            .get(recipient_hex)
            .and_then(|list| list.iter().find(|o| o.request_id == request_id_hex))
            .map(DirectSendObligation::payload_digest)
    }

    pub(in crate::server) async fn held_obligation(
        &self,
        recipient: &AgentId,
        request_id: &[u8; 16],
    ) -> Option<DirectSendObligation> {
        let recipient_hex = hex::encode(recipient.as_bytes());
        let request_id_hex = hex::encode(request_id);
        self.inner
            .entries
            .read()
            .await
            .get(&recipient_hex)
            .and_then(|list| list.iter().find(|o| o.request_id == request_id_hex))
            .cloned()
    }

    /// The receipt status of `request_id` to `recipient`. A recorded
    /// outcome for the held bytes wins (its removal is pending); then a
    /// held obligation reads `queued`, unless the DM ledger already proves
    /// delivery of its bytes; then a DM ledger delivery; then a terminal
    /// outcome; then the DM ledger's own answer.
    pub(in crate::server) async fn receipt(
        &self,
        recipient: &AgentId,
        request_id: &[u8; 16],
        ledger: LedgerReceipt,
    ) -> DirectSendReceipt {
        let held = self
            .held(&hex::encode(recipient.as_bytes()), &hex::encode(request_id))
            .await;
        let terminal = self.inner.terminal().get(request_id, now_unix_ms());
        match (held, terminal) {
            (Some(digest), Some((outcome, ended))) if ended == digest => outcome.receipt(digest),
            (Some(digest), _) if ledger.delivered_bytes(&digest) => {
                DirectSendReceipt::plain(ledger.status.as_str(), Some(digest))
            }
            (Some(digest), _) => DirectSendReceipt::plain("queued", Some(digest)),
            (None, terminal) => {
                if ledger.delivered() {
                    return DirectSendReceipt::plain(ledger.status.as_str(), ledger.digest);
                }
                match terminal {
                    Some((outcome, digest)) => outcome.receipt(digest),
                    None => DirectSendReceipt::plain(ledger.status.as_str(), ledger.digest),
                }
            }
        }
    }

    /// Report each pending approval that ended without an ACK: history reads
    /// `expired`, then the outcome is written, then `direct_send.expired` goes
    /// out. After a failed write the next pass does it again.
    async fn announce_expired_approvals(&self, now_ms: u64) {
        let inner = Arc::clone(&self.inner);
        let _ = tokio::spawn(async move { inner.announce_expired_approvals(now_ms).await }).await;
    }

    /// Whether `request_id` is recorded as held by its recipient for approval.
    pub(in crate::server) fn is_pending_approval(&self, request_id: &[u8; 16]) -> bool {
        matches!(
            self.inner.terminal().get(request_id, now_unix_ms()),
            Some((DirectSendTerminal::PendingApproval, _))
        )
    }

    /// Drop unwritten outcomes whose send is no longer held (cancelled or
    /// dropped since), so a later send under the same key starts fresh.
    async fn forget_unwritten_not_held(&self) {
        if self.inner.unwritten().is_empty() {
            return;
        }
        let held: HashSet<[u8; 16]> = self
            .inner
            .entries
            .read()
            .await
            .values()
            .flatten()
            .filter_map(DirectSendObligation::request_id_bytes)
            .collect();
        self.inner.unwritten().retain(|id, _| held.contains(id));
    }

    async fn due(&self, now: DirectSendNow) -> Vec<DirectSendObligation> {
        self.inner
            .entries
            .read()
            .await
            .values()
            .flatten()
            .filter(|o| o.next_retry_at_ms <= now.mono_ms || o.deliver_until_ms <= now.wall_ms)
            .cloned()
            .collect()
    }

    /// One worker pass at `now`. `ledger` reads the DM receipt ledger;
    /// `transport` checks the recipient and makes the sends.
    pub(in crate::server) async fn step(
        &self,
        now: DirectSendNow,
        ledger: &(dyn Fn(&[u8; 16]) -> LedgerReceipt + Sync),
        transport: &dyn DirectSendTransport,
    ) {
        self.announce_expired_approvals(now_unix_ms()).await;
        let admission = self.inner.admission.lock().await;
        self.forget_unwritten_not_held().await;
        self.flush_pending_nudges(now).await;
        let mut due = self.due(now).await;
        if due.is_empty() {
            return;
        }
        let unresponsive_snapshot = self.inner.unresponsive().clone();
        let woken_snapshot = self.inner.woken().clone();
        let mut consumed_woken: HashSet<String> = HashSet::new();
        due.sort_by(|a, b| {
            let a_unresp = unresponsive_snapshot.contains_key(&a.recipient);
            let b_unresp = unresponsive_snapshot.contains_key(&b.recipient);
            let tier = |o: &DirectSendObligation, unresp: bool| -> u8 {
                if unresp {
                    2
                } else if o.retry_count > 0 {
                    1
                } else {
                    0
                }
            };
            tier(a, a_unresp).cmp(&tier(b, b_unresp)).then_with(|| {
                a.next_retry_at_ms
                    .cmp(&b.next_retry_at_ms)
                    .then_with(|| a.first_seen_ms.cmp(&b.first_seen_ms))
                    .then_with(|| a.request_id.cmp(&b.request_id))
            })
        });
        let mut finished: Vec<DirectSendObligation> = Vec::new();
        let mut ending: Vec<(DirectSendObligation, Outcome)> = Vec::new();
        let mut to_send: Vec<(DirectSendObligation, [u8; 16], AgentId)> = Vec::new();
        let mut rescheduled: Vec<(DirectSendObligation, Option<u64>)> = Vec::new();
        let mut delivered_recipients: HashSet<String> = HashSet::new();
        let mut blocked_cache: HashMap<AgentId, bool> = HashMap::new();
        let mut offline_cache: HashMap<AgentId, bool> = HashMap::new();
        let mut unresponsive_probed: HashSet<String> = HashSet::new();
        for mut obligation in due {
            let parsed = obligation
                .request_id_bytes()
                .zip(crate::server::parse_agent_id_hex(&obligation.recipient).ok());
            let Some((request_id, recipient)) = parsed else {
                finished.push(obligation);
                continue;
            };
            let digest = obligation.payload_digest();
            let recorded = self.inner.terminal().get(&request_id, now_unix_ms());
            let unwritten_outcome = self
                .inner
                .unwritten()
                .get(&request_id)
                .filter(|(_, d)| *d == digest)
                .map(|(outcome, _)| outcome.clone());
            if recorded.is_some_and(|(_, ended)| ended == digest) {
                finished.push(obligation);
            } else if ledger(&request_id).delivered_bytes(&digest) {
                delivered_recipients.insert(obligation.recipient.clone());
                ending.push((
                    obligation,
                    (request_id, DirectSendTerminal::Delivered, digest),
                ));
            } else if let Some(outcome) = unwritten_outcome {
                // An earlier pass decided this send but could not write the
                // outcome: write it again, send nothing.
                ending.push((obligation, (request_id, outcome, digest)));
            } else if now.wall_ms >= obligation.deliver_until_ms {
                ending.push((
                    obligation,
                    (request_id, DirectSendTerminal::Expired, digest),
                ));
            } else {
                let blocked = match blocked_cache.get(&recipient) {
                    Some(&b) => b,
                    None => {
                        let b = transport.recipient_blocked(recipient).await;
                        blocked_cache.insert(recipient, b);
                        b
                    }
                };
                if blocked {
                    tracing::warn!(
                        request_id = %obligation.request_id,
                        "#1109: queued direct send dropped: the recipient is blocked"
                    );
                    let failed = DirectSendTerminal::failed(RECIPIENT_BLOCKED);
                    ending.push((obligation, (request_id, failed, digest)));
                    continue;
                }
                if unresponsive_probed.contains(&obligation.recipient) {
                    continue;
                }
                if let Some(state) = unresponsive_snapshot.get(&obligation.recipient) {
                    if now.mono_ms < state.gate_ms {
                        continue;
                    }
                }
                let offline = match offline_cache.get(&recipient) {
                    Some(&o) => o,
                    None => {
                        let o = transport.likely_offline(recipient).await;
                        offline_cache.insert(recipient, o);
                        o
                    }
                };
                let was_woken = woken_snapshot.contains(&obligation.recipient);
                if offline && !was_woken {
                    let probe_at_ms = self
                        .inner
                        .offline_probe_after()
                        .get(&obligation.recipient)
                        .copied();
                    if let Some(probe_at_ms) = probe_at_ms {
                        if now.mono_ms < probe_at_ms {
                            unresponsive_probed.insert(obligation.recipient.clone());
                            obligation.last_error = Some(PEER_LIKELY_OFFLINE_CODE.to_string());
                            rescheduled.push((obligation, Some(probe_at_ms)));
                            continue;
                        }
                    }
                }
                if to_send.len() >= DIRECT_SEND_PASS_BUDGET {
                    continue;
                }
                if was_woken {
                    consumed_woken.insert(obligation.recipient.clone());
                }
                if unresponsive_snapshot.contains_key(&obligation.recipient) || offline {
                    unresponsive_probed.insert(obligation.recipient.clone());
                }
                to_send.push((obligation, request_id, recipient));
            }
        }
        // The attempted digests are durable before any byte goes out, so a
        // late ACK after a restart can only settle the bytes it can prove.
        if !to_send.is_empty() {
            let inner = Arc::clone(&self.inner);
            let noted: Vec<([u8; 16], String, String, [u8; 32])> = to_send
                .iter()
                .map(|(o, id, _)| {
                    (
                        *id,
                        o.recipient.clone(),
                        o.logical_id.clone(),
                        o.payload_digest(),
                    )
                })
                .collect();
            let attempted_recipients: Vec<String> = to_send
                .iter()
                .map(|(o, _, _)| o.recipient.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            let consumed_woken = consumed_woken.clone();
            let recorded = tokio::spawn(async move {
                let _persist = inner.persist_lock.lock().await;
                let wall_now_ms = now_unix_ms();
                let prepared_attempts: Vec<([u8; 16], AttemptEntry)> = {
                    let terminal = inner.terminal();
                    noted
                        .iter()
                        .map(|(id, recipient, logical_id, digest)| {
                            (
                                *id,
                                terminal.prepare_attempt_entry(
                                    *id,
                                    recipient,
                                    Some(logical_id),
                                    *digest,
                                    wall_now_ms,
                                ),
                            )
                        })
                        .collect()
                };
                match inner
                    .store
                    .record_attempts_tx(
                        prepared_attempts,
                        attempted_recipients.clone(),
                        now.wall_ms,
                        wall_now_ms,
                    )
                    .await
                {
                    Ok(()) => {
                        {
                            let mut terminal = inner.terminal();
                            for (request_id, recipient, logical_id, digest) in noted {
                                terminal.note_attempt_with_logical_id(
                                    request_id,
                                    &recipient,
                                    Some(&logical_id),
                                    digest,
                                    wall_now_ms,
                                );
                            }
                        }
                        {
                            let mut probes = inner.offline_probe_after();
                            let next_probe =
                                now.mono_ms.saturating_add(DIRECT_SEND_OFFLINE_PROBE_MS);
                            for recipient in &attempted_recipients {
                                probes.insert(recipient.clone(), next_probe);
                            }
                        }
                        if !consumed_woken.is_empty() {
                            let mut woken = inner.woken();
                            for recipient in &consumed_woken {
                                woken.remove(recipient);
                            }
                        }
                        true
                    }
                    Err(e) => {
                        tracing::error!("#1109: attempts not recorded; no sends this pass: {e}");
                        false
                    }
                }
            })
            .await
            .unwrap_or(false);
            if !recorded {
                to_send.clear();
            }
        }
        {
            let mut in_flight = self.inner.in_flight();
            for (_, request_id, _) in &to_send {
                in_flight.insert(*request_id, None);
            }
        }
        let sent_ids: Vec<[u8; 16]> = to_send.iter().map(|(_, id, _)| *id).collect();
        let sent_id_set: HashSet<[u8; 16]> = sent_ids.iter().copied().collect();
        let woken_recipients_in_pass = consumed_woken;
        drop(admission);

        let sends = to_send
            .into_iter()
            .map(|(obligation, request_id, recipient)| {
                let left =
                    Duration::from_millis(obligation.deliver_until_ms.saturating_sub(now.wall_ms));
                let budget = left.min(DIRECT_SEND_ATTEMPT_BUDGET);
                let mut config = super::direct::send_config_from_options(&obligation.options, true);
                config.logical_request_id = Some(request_id);
                config.timeout_per_attempt = budget;
                config.max_retries = 0;
                let payload = obligation.payload.clone();
                let options = obligation.options.clone();
                async move {
                    let result = transport
                        .send_with_options(recipient, payload, config, &options, budget)
                        .await;
                    (obligation, request_id, result)
                }
            });
        let results = futures::future::join_all(sends).await;

        for (mut obligation, request_id, result) in results {
            let digest = obligation.payload_digest();
            // The recipient was blocked during the attempt: record what the
            // attempt did, and never send it again.
            let blocked = self.inner.in_flight().get(&request_id).cloned().flatten();
            match result {
                Err(_) if blocked.is_some() => {
                    let code = blocked.unwrap_or_default();
                    let failed = DirectSendTerminal::failed(code);
                    ending.push((obligation, (request_id, failed, digest)));
                }
                Ok(()) => {
                    delivered_recipients.insert(obligation.recipient.clone());
                    ending.push((
                        obligation,
                        (request_id, DirectSendTerminal::Delivered, digest),
                    ));
                }
                Err(DmError::RecipientRejected { reason })
                    if reason == crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL =>
                {
                    tracing::info!(
                        request_id = %obligation.request_id,
                        "queued direct send held by recipient pending owner approval"
                    );
                    ending.push((
                        obligation,
                        (request_id, DirectSendTerminal::PendingApproval, digest),
                    ));
                }
                Err(error) => {
                    let (_, code) = super::direct::dm_error_status_code(&error);
                    if is_retryable(&error) {
                        tracing::debug!(
                            request_id = %obligation.request_id,
                            "#1109: queued direct send not delivered yet ({code}); retrying"
                        );
                        obligation.last_error = Some(code.to_string());
                        rescheduled.push((obligation, None));
                    } else {
                        tracing::warn!(
                            request_id = %obligation.request_id,
                            "#1109: queued direct send failed ({code}): {error}"
                        );
                        let reason = match &error {
                            DmError::RecipientRejected { reason } => Some(reason.clone()),
                            _ => None,
                        };
                        let failed = DirectSendTerminal::failed_with_reason(code, reason);
                        ending.push((obligation, (request_id, failed, digest)));
                    }
                }
            }
        }

        // #2007: the machine each attempt was pinned to, as the DM receipt
        // ledger names it, is written with the outcomes. A late ACK after a
        // restart is matched against it. If this write fails the machine
        // stays unknown, and a late ACK changes nothing (fail closed).
        let held_for_approval: Vec<([u8; 16], String)> = ending
            .iter()
            .filter(|(_, (_, outcome, _))| matches!(outcome, DirectSendTerminal::PendingApproval))
            .map(|(obligation, (id, _, _))| (*id, obligation.recipient.clone()))
            .collect();
        // A pending approval that an earlier pass could not write was not
        // sent in this pass, but still needs its machine.
        let pinned: Vec<([u8; 16], MachineId)> = sent_ids
            .iter()
            .chain(
                held_for_approval
                    .iter()
                    .map(|(id, _)| id)
                    .filter(|id| !sent_id_set.contains(*id)),
            )
            .filter_map(|id| ledger(id).machine.map(|machine| (*id, machine)))
            .collect();

        let late_ids: HashSet<[u8; 16]> = ending
            .iter()
            .filter(|(_, (id, outcome, digest))| {
                *outcome == DirectSendTerminal::Delivered && ledger(id).delivered_late_bytes(digest)
            })
            .map(|(_, (id, _, _))| *id)
            .collect();

        let inner = Arc::clone(&self.inner);
        let _ = tokio::spawn(async move {
            {
                let _persist = inner.persist_lock.lock().await;
                let wall_now_ms = now_unix_ms();
                let mut next = inner.entries.read().await.clone();

                let mut active_ending: Vec<(DirectSendObligation, Outcome)> =
                    Vec::with_capacity(ending.len());
                for (obligation, outcome) in ending {
                    let still_held = next
                        .get(&obligation.recipient)
                        .is_some_and(|list| list.iter().any(|o| o.same_entry(&obligation)));
                    if still_held || sent_id_set.contains(&outcome.0) {
                        active_ending.push((obligation, outcome));
                    }
                }

                let outcomes_with_meta: Vec<(Outcome, TerminalEventMeta)> = active_ending
                    .iter()
                    .map(|(o, outcome)| {
                        let mut meta = inner.meta_for_obligation(o);
                        meta.late_ack = late_ids.contains(&outcome.0);
                        (outcome.clone(), meta)
                    })
                    .collect();
                let outcomes: Vec<Outcome> = outcomes_with_meta
                    .iter()
                    .map(|(outcome, _)| outcome.clone())
                    .collect();
                let expired_for_log: Vec<ExpiredOutboxNotice> = active_ending
                    .iter()
                    .filter(|(_, (_, outcome, _))| matches!(outcome, DirectSendTerminal::Expired))
                    .map(|(o, _)| ExpiredOutboxNotice {
                        logical_id: o.logical_id.clone(),
                        request_id: o.request_id.clone(),
                        agent_id: o.recipient.clone(),
                        retry_count: o.retry_count,
                        last_error: o.last_error.clone(),
                    })
                    .collect();
                let mut resolved: Vec<DirectSendObligation> = finished;
                resolved.extend(active_ending.into_iter().map(|(o, _)| o));

                let mut remove_keys: Vec<(String, String)> = Vec::new();
                for entry in &resolved {
                    if let Some(list) = next.get_mut(&entry.recipient) {
                        let before = list.len();
                        list.retain(|o| !o.same_entry(entry));
                        if list.len() != before {
                            remove_keys.push((entry.recipient.clone(), entry.request_id.clone()));
                        }
                    }
                }

                let mut rescheduled_rows: Vec<RescheduleRow> = Vec::new();
                let mut rescheduled_ids: HashSet<String> =
                    HashSet::with_capacity(rescheduled.len());
                let mut newly_unresponsive: HashMap<String, UnresponsiveState> = HashMap::new();
                for (entry, probe_cap_ms) in &rescheduled {
                    let Some(live) = next
                        .get_mut(&entry.recipient)
                        .and_then(|list| list.iter_mut().find(|o| o.same_entry(entry)))
                    else {
                        continue;
                    };
                    live.record_attempt(entry);
                    let retry_count = live.retry_count.saturating_add(1);
                    let prev_retries = unresponsive_snapshot
                        .get(&live.recipient)
                        .map_or(0, |s| s.probe_retries);
                    let backoff_step = prev_retries.saturating_add(1).max(retry_count);
                    let mut delay_ms = live
                        .request_id_bytes()
                        .map(|id| retry_delay_ms(&id, backoff_step))
                        .unwrap_or_else(|| {
                            crate::storage::outbox::retry_delay_secs(
                                DIRECT_SEND_RETRY_SECS,
                                backoff_step,
                            )
                            .saturating_mul(1000)
                        });
                    let prev_spent = unresponsive_snapshot
                        .get(&live.recipient)
                        .is_some_and(|s| s.wake_followup_spent);
                    let was_woken =
                        probe_cap_ms.is_none() && woken_recipients_in_pass.contains(&live.recipient);
                    let next_wake_followup_spent = if probe_cap_ms.is_some() {
                        prev_spent
                    } else if was_woken {
                        if !prev_spent {
                            delay_ms = delay_ms.min(DIRECT_SEND_WAKE_FOLLOWUP_CAP_MS);
                        }
                        true
                    } else {
                        false
                    };
                    let mut next_at =
                        schedule_next_retry_at_ms(now, live.deliver_until_ms, delay_ms);
                    let mut gate_ms = now.mono_ms.saturating_add(delay_ms);
                    if let Some(cap_ms) = probe_cap_ms {
                        next_at = next_at.min(*cap_ms);
                        gate_ms = gate_ms.min(*cap_ms);
                    }
                    live.set_schedule(retry_count, next_at);
                    rescheduled_ids.insert(live.request_id.clone());
                    newly_unresponsive
                        .entry(live.recipient.clone())
                        .and_modify(|state| {
                            state.gate_ms = state.gate_ms.min(gate_ms);
                            state.probe_retries = state.probe_retries.max(backoff_step);
                            state.wake_followup_spent |= next_wake_followup_spent;
                        })
                        .or_insert(UnresponsiveState {
                            gate_ms,
                            probe_retries: backoff_step,
                            wake_followup_spent: next_wake_followup_spent,
                        });
                    rescheduled_rows.push(RescheduleRow {
                        recipient: live.recipient.clone(),
                        request_id: live.request_id.clone(),
                        retry_count,
                        next_retry_at_ms: next_at,
                        last_error: live.last_error.clone(),
                    });
                }

                let mut woken_recipients: Vec<String> = Vec::new();
                for recipient in &delivered_recipients {
                    let mut recipient_woken = false;
                    if let Some(list) = next.get_mut(recipient) {
                        for entry in list.iter_mut() {
                            if !rescheduled_ids.contains(&entry.request_id) {
                                if entry.retry_count > 0 {
                                    entry.retry_count = 0;
                                    recipient_woken = true;
                                }
                                if entry.next_retry_at_ms > now.mono_ms {
                                    entry.next_retry_at_ms = now.mono_ms;
                                    recipient_woken = true;
                                }
                            }
                        }
                    }
                    if recipient_woken {
                        woken_recipients.push(recipient.clone());
                    }
                }
                next.retain(|_, list| !list.is_empty());

                let updated_attempts: Vec<([u8; 16], AttemptEntry)> = {
                    let terminal = inner.terminal();
                    let mut updated: HashMap<[u8; 16], AttemptEntry> = pinned
                        .iter()
                        .filter_map(|(id, machine)| {
                            terminal
                                .prepare_machine_entry(id, *machine)
                                .map(|entry| (*id, entry))
                        })
                        .collect();
                    for (id, outcome, _) in &outcomes {
                        if !matches!(outcome, DirectSendTerminal::PendingApproval) {
                            continue;
                        }
                        let Some(mut entry) = updated
                            .remove(id)
                            .or_else(|| terminal.attempts.get(id).cloned())
                        else {
                            continue;
                        };
                        entry.approval_since_ms = Some(terminal.approval_since_ms(id, wall_now_ms));
                        updated.insert(*id, entry);
                    }
                    updated.into_iter().collect()
                };

                let needs_tx = !outcomes.is_empty()
                    || !updated_attempts.is_empty()
                    || !remove_keys.is_empty()
                    || !rescheduled_rows.is_empty()
                    || !woken_recipients.is_empty();
                if needs_tx {
                    let outcome_rows = inner.build_outcome_rows(
                        outcomes_with_meta.iter().map(|(o, m)| (o, Some(m))),
                        wall_now_ms,
                    );
                    match inner
                        .store
                        .settle_pass_tx(
                            outcome_rows,
                            updated_attempts,
                            remove_keys,
                            rescheduled_rows,
                            woken_recipients,
                            now.mono_ms,
                            wall_now_ms,
                        )
                        .await
                    {
                        Ok(()) => {
                            let mut pending_events = Vec::with_capacity(outcomes_with_meta.len());
                            {
                                let mut terminal = inner.terminal();
                                for (request_id, machine) in pinned {
                                    terminal.note_machine(&request_id, machine);
                                }
                                for ((request_id, outcome, digest), meta) in &outcomes_with_meta {
                                    pending_events.push(inner.record_terminal(
                                        &mut terminal,
                                        *request_id,
                                        outcome.clone(),
                                        *digest,
                                        wall_now_ms,
                                        Some(meta.clone()),
                                    ));
                                }
                            }
                            {
                                let mut unwritten = inner.unwritten();
                                for (request_id, _, _) in &outcomes {
                                    unwritten.remove(request_id);
                                }
                            }
                            *inner.entries.write().await = next;
                            {
                                let mut unresponsive = inner.unresponsive();
                                for recipient in &delivered_recipients {
                                    unresponsive.remove(recipient);
                                }
                                for (recipient, state) in newly_unresponsive {
                                    if !delivered_recipients.contains(&recipient) {
                                        unresponsive.insert(recipient, state);
                                    }
                                }
                            }
                            inner.prune_unresponsive().await;
                            for expired in expired_for_log {
                                let recipient_prefix: String =
                                    expired.agent_id.chars().take(8).collect();
                                tracing::warn!(
                                    logical_id = %expired.logical_id,
                                    request_id = %expired.request_id,
                                    recipient = %recipient_prefix,
                                    retry_count = expired.retry_count,
                                    last_error = %expired.last_error.as_deref().unwrap_or("none"),
                                    "queued direct send expired past deliver_until_ms (retry_count counts failed attempts and offline-gated skips)"
                                );
                            }
                            for event in pending_events {
                                inner.emit_sse_event(event);
                            }
                        }
                        Err(e) => {
                            tracing::error!(
                                "#1109: outbox pass commit failed; sends stay held: {e}"
                            );
                            inner.unwritten().extend(outcomes.into_iter().map(
                                |(request_id, outcome, digest)| (request_id, (outcome, digest)),
                            ));
                        }
                    }
                }
            }
            inner.clear_in_flight(&sent_ids);
        })
        .await;

        // An ACK that arrived before the pass recorded the approval found
        // nothing to settle.
        for (request_id, recipient) in held_for_approval {
            if !transport.approval_accepted(&request_id) {
                continue;
            }
            let recipient = crate::server::parse_agent_id_hex(&recipient).ok();
            if let Some((recipient, machine)) = recipient.zip(ledger(&request_id).machine) {
                self.settle_late_ack(&request_id, &recipient, &machine)
                    .await;
            }
        }
    }
}

/// What wakes the worker between ticks.
#[derive(Debug, Clone, Copy)]
pub(in crate::server) enum DirectSendWake {
    /// An accepted v2 ACK matched no waiter.
    LateAck(crate::dm::OrphanDurableAck),
    /// A recipient's durable-capable advert arrived.
    Advert(AgentId),
    PeerConnected(MachineId),
    AgentOnline(AgentId),
    /// Host sleep/wake or interface/NAT change: clear offline gates and nudge held recipients.
    SystemResume,
}

/// Forward `orphan_acks` and `late_acks` signals from [`crate::dm::InFlightAcks`]
/// onto the outbox worker's `DirectSendWake::LateAck` channel until shutdown.
pub(in crate::server) async fn forward_late_and_orphan_acks(
    mut orphan_acks: tokio::sync::broadcast::Receiver<crate::dm::OrphanDurableAck>,
    mut late_acks: tokio::sync::broadcast::Receiver<crate::dm::OrphanDurableAck>,
    ack_tx: tokio::sync::mpsc::Sender<DirectSendWake>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    use tokio::sync::broadcast::error::RecvError;
    let mut orphan_open = true;
    let mut late_open = true;
    while orphan_open || late_open {
        let recv = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            recv = orphan_acks.recv(), if orphan_open => (true, recv),
            recv = late_acks.recv(), if late_open => (false, recv),
        };
        match recv {
            (_, Ok(ack)) => {
                if ack_tx.send(DirectSendWake::LateAck(ack)).await.is_err() {
                    break;
                }
            }
            (_, Err(RecvError::Lagged(_))) => {}
            (true, Err(RecvError::Closed)) => orphan_open = false,
            (false, Err(RecvError::Closed)) => late_open = false,
        }
    }
}

/// #1109: the worker loop. One interval drives the passes: it is kept
/// across iterations (missed ticks delay, never burst), so a stream of
/// wake-ups can run extra passes but never delays the scheduled one. The
/// loop ends when `shutdown` completes.
pub(in crate::server) async fn run_direct_send_worker(
    outbox: &DirectSendOutbox,
    ledger: &(dyn Fn(&[u8; 16]) -> LedgerReceipt + Sync),
    transport: &dyn DirectSendTransport,
    clock: &(dyn Fn() -> DirectSendNow + Sync),
    mut wakes: tokio::sync::mpsc::Receiver<DirectSendWake>,
    shutdown: impl Future<Output = ()>,
) {
    let mut tick = tokio::time::interval(DIRECT_SEND_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::pin!(shutdown);
    let mut wakes_open = true;
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            _ = tick.tick() => {
                transport.flush_owed_acks().await;
                outbox.step(clock(), ledger, transport).await;
            }
            wake = wakes.recv(), if wakes_open => match wake {
                Some(DirectSendWake::LateAck(ack)) => {
                    let settled = outbox
                        .settle_late_ack(&ack.request_id, &ack.sender, &ack.machine)
                        .await;
                    if !settled {
                        outbox
                            .emit_unsettled_late_ack(&ack, ledger(&ack.request_id))
                            .await;
                    } else if outbox.has_held_for(&ack.sender).await {
                        outbox.step(clock(), ledger, transport).await;
                    }
                }
                Some(DirectSendWake::Advert(recipient) | DirectSendWake::AgentOnline(recipient)) => {
                    transport
                        .wake_owed_acks(OwedAckPeer::Agent(recipient), false)
                        .await;
                    let now = clock();
                    if outbox.nudge_recipient(&recipient, now).await {
                        outbox.step(now, ledger, transport).await;
                    }
                }
                Some(DirectSendWake::PeerConnected(machine)) => {
                    transport
                        .wake_owed_acks(OwedAckPeer::Machine(machine), true)
                        .await;
                    let held = outbox.held_recipients().await;
                    if held.is_empty() {
                        continue;
                    }
                    let now = clock();
                    let agents = transport
                        .agents_on_machine(machine, &held, DIRECT_SEND_PEER_CONNECTED_WAKE_LIMIT)
                        .await;
                    let mut any_nudged = false;
                    for recipient in agents {
                        if outbox.nudge_recipient(&recipient, now).await {
                            any_nudged = true;
                        }
                    }
                    if any_nudged {
                        outbox.step(now, ledger, transport).await;
                    }
                }
                Some(DirectSendWake::SystemResume) => {
                    let now = clock();
                    if outbox.nudge_all_on_resume(now).await {
                        outbox.step(now, ledger, transport).await;
                    }
                }
                None => wakes_open = false,
            },
        }
    }
}

#[cfg(test)]
#[path = "direct_outbox_tests.rs"]
mod tests;
