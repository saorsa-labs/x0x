//! Direct agent-to-agent messaging.
//!
//! This module provides point-to-point communication between agents,
//! bypassing the gossip layer for private, efficient, reliable delivery.
//!
//! ## Overview
//!
//! While gossip pub/sub is great for broadcast and eventually-consistent
//! data sharing, many use cases require direct communication:
//!
//! - Private messages between two agents
//! - Request/response patterns
//! - Large file transfers
//! - Real-time coordination
//!
//! ## Wire Format
//!
//! Direct messages use stream type byte `0x10` to distinguish from gossip:
//!
//! ```text
//! [0x10][sender_agent_id: 32 bytes][payload: N bytes]
//! ```
//!
//! The sender's AgentId is included in the message so the receiver can
//! identify who sent it, even if multiple agents share a machine.
//!
//! ## Security Model
//!
//! **Sender identity verification.** Each [`DirectMessage`] carries a `verified`
//! field that indicates whether the claimed `sender` AgentId was cross-referenced
//! against the identity discovery cache (which contains signed identity
//! announcements). When `verified` is `true`, the AgentId→MachineId binding
//! was confirmed. When `false`, the AgentId is self-asserted only.
//!
//! The underlying QUIC connection is always authenticated by the sender's
//! [`MachineId`](crate::identity::MachineId) via ML-DSA-65 signatures.
//!
//! **Trust annotations and inbound DM gate.** Each [`DirectMessage`] carries a
//! `trust_decision` field from [`TrustEvaluator`](crate::trust::TrustEvaluator),
//! reflecting contact store trust level and machine pinning:
//! - A sender that the trust policy rejects (a `Blocked` contact, or a
//!   machine that fails the contact's pin) is dropped before any consumer sees
//!   the message.
//! - For ordinary inbound DMs, the daemon's DM gate (`dm_inbox` and the
//!   raw-QUIC listener) delivers only senders admitted as `Trusted`, verified
//!   same-owner, or holding an active `Dm` share grant; other senders are
//!   queued in `/direct/requests` when they carry a verified owner
//!   certificate, or refused/dropped if unverified, oversized, or when the
//!   queue is full.
//! - Typed protocol routes and internal plumbing still dispatch after
//!   verification and decryption unless blocked, pin-rejected, or revoked;
//!   applications inspect `trust_decision` on delivered messages to decide how
//!   to handle them.
//!
//! **Revocation drops as well** (issue #179). A valid revocation is
//! positive knowledge of a compromised key, and the project fails closed on it
//! everywhere (EP3 in `dm_inbox`, EP4 in `server/mod`, the relay gate in
//! `peer_relay`). The raw-QUIC direct listener mirrors that: a DM whose sender
//! agent or originating machine is revoked is dropped before delivery by
//! `inbound_peer_revoked`. EP5 (`Agent::evict_revoked_subject`) purges caches
//! and sets trust `Blocked`, but does not close the live QUIC connection — so
//! without this per-message gate a revoked peer on an established connection
//! would keep delivering (annotated unverified, but delivered).
//!
//! ## Example
//!
//! ```rust,ignore
//! use x0x::{Agent, DirectMessage};
//!
//! // Agent A sends to Agent B
//! let outcome = agent_a.connect_to_agent(&agent_b_id).await?;
//! agent_a.send_direct(&agent_b_id, b"hello".to_vec()).await?;
//!
//! // Agent B receives
//! let msg = agent_b.recv_direct().await?;
//! assert_eq!(msg.sender, agent_a.agent_id());
//! assert_eq!(msg.payload, b"hello");
//! ```

use crate::connectivity::ObservedOrigin;
use crate::dm::{DmError, DmPath, DurableSendStages, TimeoutReason};
use crate::error::{NetworkError, NetworkResult};
use crate::identity::{AgentId, MachineId};
use crate::trust::TrustDecision;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, Notify, RwLock};

/// Stream type byte for direct messages (distinct from gossip: 0, 1, 2).
pub const DIRECT_MESSAGE_STREAM_TYPE: u8 = 0x10;

/// Receive-side sanity bound on a direct message frame (16 MiB).
///
/// This is not a deliverable size: ant-quic stops reading a stream at 4 MiB.
/// Senders use [`MAX_DIRECT_QUIC_PAYLOAD_BYTES`].
pub const MAX_DIRECT_PAYLOAD_SIZE: usize = 16 * 1024 * 1024;

/// ant-quic 0.37.4 `P2pConfig::DEFAULT_MAX_MESSAGE_SIZE`: the receiver's
/// `read_to_end` limit for one stream. x0x does not override it.
const QUIC_STREAM_READ_LIMIT: usize = 4 * 1024 * 1024;

/// Bytes added to a direct message payload on the wire: the stream type (1),
/// the sender `AgentId` (32), and ant-quic's receive-ACK magic (8) and
/// request id (16).
const DIRECT_QUIC_FRAMING_BYTES: usize = 1 + 32 + 8 + 16;

/// Largest payload one direct QUIC DM can deliver (4 MiB less framing,
/// 4,194,247 bytes).
pub const MAX_DIRECT_QUIC_PAYLOAD_BYTES: usize = QUIC_STREAM_READ_LIMIT - DIRECT_QUIC_FRAMING_BYTES;

/// Direct frame that carries one durable payload `DmEnvelope`, sent only to a
/// peer whose verified advert has
/// [`DIRECT_DURABLE_DM_V1`](crate::dm::CapabilityRegistry::DIRECT_DURABLE_DM_V1).
///
/// Layout: prefix, the sender's ML-DSA-65 agent public key, the envelope's
/// wire bytes. The key travels in the frame because a receiver with no cached
/// key for the sender could not verify the envelope signature.
pub(crate) const DIRECT_DURABLE_DM_PREFIX: &[u8] = b"x0x-direct-durable-dm-v1\0";

const AGENT_PUBLIC_KEY_BYTES: usize =
    ant_quic::crypto::raw_public_keys::pqc::ML_DSA_65_PUBLIC_KEY_SIZE;

/// `None` when `agent_public_key` is not an ML-DSA-65 key.
pub(crate) fn encode_direct_durable_dm(
    agent_public_key: &[u8],
    envelope_wire: &[u8],
) -> Option<Vec<u8>> {
    if agent_public_key.len() != AGENT_PUBLIC_KEY_BYTES {
        return None;
    }
    Some([DIRECT_DURABLE_DM_PREFIX, agent_public_key, envelope_wire].concat())
}

/// Split a direct durable frame into the claimed key and the envelope bytes.
pub(crate) fn decode_direct_durable_dm(frame: &[u8]) -> Option<(&[u8], &[u8])> {
    let rest = frame.strip_prefix(DIRECT_DURABLE_DM_PREFIX)?;
    (rest.len() > AGENT_PUBLIC_KEY_BYTES).then(|| rest.split_at(AGENT_PUBLIC_KEY_BYTES))
}

/// Per-subscriber direct-message buffer depth.
///
/// Each `subscribe_direct()` caller gets an independent queue of this size so
/// one slow SSE/WebSocket/file-transfer consumer cannot force drops for every
/// other consumer.
const DIRECT_SUBSCRIBER_BUFFER: usize = 8192;

/// Most bytes the pull queue behind [`DirectMessaging::recv`] holds.
///
/// A remote peer chooses payload sizes, so a message-count limit alone lets it
/// pin gigabytes in a process that never drains the queue. The cap must exceed
/// [`MAX_DIRECT_QUIC_PAYLOAD_BYTES`], or the largest DM could not be delivered.
pub const DIRECT_PULL_QUEUE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Keep direct diagnostics for recently active disconnected peers for at most
/// this long. Connected peers are always retained.
const DIRECT_DIAGNOSTICS_IDLE_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Minimum retained direct peer/lifecycle diagnostics entries before old idle
/// records are evicted. The effective cap also scales with connected peers.
const DIRECT_DIAGNOSTICS_MIN_RETAIN: usize = 1024;

/// X0X-0041: capacity of the prefer-newest-connection broadcast channel.
///
/// Sized for bursty supersede churn (multiple peers replacing in tight
/// succession). Slow subscribers may observe `RecvError::Lagged`; callers
/// reconcile against the lifecycle table by calling
/// [`DirectMessaging::current_generation`] after a lag.
const LIFECYCLE_REPLACED_BROADCAST_CAPACITY: usize = 256;

/// Direct-path inbound revocation gate (issue #179).
///
/// Mirrors EP3 (`dm_inbox::drop_if_sender_revoked`) and the relay gate
/// (`peer_relay`): a DM arriving over a LIVE direct QUIC connection is
/// dropped when EITHER the sender agent OR the originating machine is in
/// the local revocation set. The originating `machine_id` is the
/// transport-authenticated QUIC peer; `sender` is the agent id parsed from
/// the envelope prefix.
///
/// EP5 (`Agent::evict_revoked_subject`) purges caches and sets trust
/// `Blocked` but does NOT close the live connection, so without this
/// per-message check a revoked peer on an established connection keeps
/// delivering (annotated unverified, but delivered). Revocation is positive
/// knowledge of compromise — the project fails closed on it everywhere.
#[must_use]
pub(crate) fn inbound_peer_revoked(
    revoked: &crate::revocation::RevocationSet,
    sender: &AgentId,
    machine_id: &MachineId,
) -> bool {
    revoked.is_agent_revoked(sender) || revoked.is_machine_revoked(machine_id)
}

/// #1657 (ADR 0110 §3; David's approval, 28 Oct 02:08 GMT): the typed
/// refusal that answers a TreeKEM catch-up request from a machine-revoked
/// or binding-revoked device, replacing the interim silent drop. The
/// refusal names which revocation applies so the requester can stop
/// re-asking and surface the reason. It travels as an ordinary direct
/// message on the catch-up lane, so its sender is authenticated exactly
/// like every catch-up page: the QUIC ML-DSA-65 handshake on the raw
/// path, the signed envelope on the gossip path. The refused request
/// itself is still dropped — the refusal adds the reply, never the page.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TreeKemCatchupRefusal {
    pub(crate) message_type: String,
    group_id: String,
    /// The requester the refusing peer echoes back, so a refusal for
    /// another agent's request is never applied to this one.
    requester_agent_id: String,
    pub(crate) reason: TreeKemCatchupRefusalReason,
}

impl TreeKemCatchupRefusal {
    /// The `message_type` of every refusal on the wire.
    pub(crate) const MESSAGE_TYPE: &'static str = "treekem_catchup_refusal";

    /// Build the refusal for `requester`'s request about `group_id`.
    pub(crate) fn new(
        group_id: String,
        requester_agent_id: String,
        reason: TreeKemCatchupRefusalReason,
    ) -> Self {
        Self {
            message_type: Self::MESSAGE_TYPE.to_string(),
            group_id,
            requester_agent_id,
            reason,
        }
    }

    pub(crate) fn group_id(&self) -> &str {
        &self.group_id
    }

    pub(crate) fn requester_agent_id(&self) -> &str {
        &self.requester_agent_id
    }
}

/// Which revocation refused the request. A variant this node does not
/// know (#1604 G5) decodes to `Unknown` and is refused by
/// `wire_compat::reject_unknown` before any asker state changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub(crate) enum TreeKemCatchupRefusalReason {
    /// ADR 0110 D70: the requester's machine is revoked; the portable
    /// agent keeps its seat until that agent itself is revoked.
    MachineRevoked,
    /// ADR-0043 check B: the requester's agent-machine binding is
    /// revoked; both sides stay individually clean.
    BindingRevoked,
    /// A variant this node does not know, sent by a newer peer (#1604).
    /// Decoding never fails on it; every consumer treats it fail-closed,
    /// and it is never encoded.
    #[serde(other, skip_serializing)]
    Unknown,
}

/// One probe field set of a TreeKEM catch-up request: enough to
/// recognise the frame (and echo its group) without deserialising the
/// whole request. Unknown JSON fields are ignored, and a payload that
/// is not the request shape (another catch-up frame, a user DM, an
/// envelope) fails.
#[derive(Deserialize)]
struct TreeKemCatchupRequestPeek {
    message_type: String,
    group_id: String,
    /// The requester the request names. A request always carries it
    /// (the serve compares it with the authenticated sender), so a
    /// payload without it is not the request shape.
    requester_agent_id: String,
}

/// The group id shape the catch-up lane uses: exactly 64 hex characters
/// (every generator is `hex::encode` of a 32-byte id — the REST
/// creation nonce and the BLAKE3 genesis/stable ids). Anything else
/// fails closed to the silent drop, so a revoked device cannot make
/// the listener echo request-sized strings (Engineer ruling, 29 Oct
/// 2026 22:14 GMT: a 64-hex `group_id` check in the peek).
const TREEKEM_REFUSAL_GROUP_ID_LEN: usize = 64;

/// A group id of the shape the catch-up lane uses: exactly 64 hex
/// characters. Anything else fails closed to the silent drop.
pub(crate) fn treekem_group_id_echoable(group_id: &str) -> bool {
    group_id.len() == TREEKEM_REFUSAL_GROUP_ID_LEN
        && group_id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The transport-layer refusal probe (#1657): when the raw-QUIC
/// revocation or pairing gate is about to drop a frame, this proves
/// the frame is a TreeKEM catch-up request FROM `requester` (the
/// authenticated sender — the request's claimed requester must name
/// the same agent, exactly as the serve's check does) and returns its
/// 64-hex group id for the refusal. `None` keeps the silent drop.
pub(crate) fn treekem_catchup_refusal_probe(payload: &[u8], requester: &AgentId) -> Option<String> {
    let peek = serde_json::from_slice::<TreeKemCatchupRequestPeek>(payload).ok()?;
    if peek.message_type != "treekem_catchup_request" {
        return None;
    }
    if peek.requester_agent_id != hex::encode(requester.as_bytes()) {
        return None;
    }
    if !treekem_group_id_echoable(&peek.group_id) {
        return None;
    }
    Some(peek.group_id)
}

/// One refusal send is bounded in time (Engineer ruling, 29 Oct 2026
/// 22:14 GMT: timed-out refusal sends). The raw-QUIC write waits for
/// stream and flow-control credit the remote peer grants, so an
/// unbounded send would hold refusal bytes in the listener for as
/// long as the refused device chooses.
pub(crate) const TREEKEM_REFUSAL_SEND_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);

/// #1664: the bound on one machine-addressed DATA exchange (a TreeKEM
/// catch-up page, a control-blob chunk). The same budget class as the
/// join-artifact exchange: the connect ladder (the send-readiness repair,
/// then the pinned redial of exactly the asking machine) plus one
/// admitted stream write, no application-ACK wait — the requester's own
/// retry cadence re-asks if the exchange is lost, and a slow requester
/// cannot hold a serve slot beyond this (Engineer ruling, 31 Oct 2026
/// 09:00 GMT: the re-ask is the backstop, never a gossip fallback).
pub(crate) const MACHINE_ADDRESSED_EXCHANGE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(10);

/// How long one (machine, group) refusal answer stands before the
/// same requester may be answered again (per-(machine, group) dedupe,
/// Engineer ruling, 29 Oct 2026 22:14 GMT). A revocation does not
/// un-apply, so one answer per window is enough for the requester to
/// stop its re-asks and surface the reason.
const TREEKEM_REFUSAL_DEDUPE_TTL: std::time::Duration = std::time::Duration::from_secs(30);

/// Bound of the dedupe map: it holds one row per distinct refused
/// (machine, group) pair inside the TTL window. When the window holds
/// this many rows, NEW pairs are not answered and not recorded until
/// rows expire — fresh rows are never dropped, so a requester cannot
/// buy a window reset by cycling group ids (Codex rc3 P2), and a
/// revocation flood cannot buy unbounded memory.
const TREEKEM_REFUSAL_DEDUPE_CAP: usize = 512;

/// #1657: the shared bookkeeping of the refusal-only reply path,
/// owned by the agent and used by BOTH refusal senders — the raw-QUIC
/// listener arms and the catch-up serve handler — so the per-(machine,
/// group) dedupe holds across paths, and tests can observe the send
/// at the egress seam (after every gate, exactly where the frame is
/// handed to the transport), not at the decision.
#[derive(Default)]
pub(crate) struct TreeKemRefusalReplies {
    /// (machine, group id bytes) -> when its refusal was last sent.
    recent: std::sync::Mutex<std::collections::HashMap<(MachineId, [u8; 32]), std::time::Instant>>,
    /// #1657 tests: every refusal that passed every gate and reached
    /// the send seam, as (requester machine, payload). This records
    /// the egress attempt itself — a gate that stops the send stops
    /// the record, so a test cannot pass on a refusal that never
    /// left (Claude round 3, finding 2).
    #[cfg(test)]
    pub(crate) egress: std::sync::Mutex<Vec<(MachineId, Vec<u8>)>>,
}

impl TreeKemRefusalReplies {
    /// Admit one (machine, group) refusal answer: `true` when it has
    /// no fresh entry (and one is now held), `false` when the same
    /// pair was answered inside the dedupe window — or when the map is
    /// at its bound, where a NEW pair is suppressed (not recorded)
    /// until rows expire rather than displacing fresh ones. A poisoned
    /// lock fails open — the dedupe bounds duplicate answers, it is not
    /// a security gate.
    pub(crate) fn admit(&self, machine_id: MachineId, group_id: &str) -> bool {
        let Some(bytes) = treekem_group_id_bytes(group_id) else {
            return false;
        };
        let Ok(mut recent) = self.recent.lock() else {
            return true;
        };
        let now = std::time::Instant::now();
        recent.retain(|_, at| now.duration_since(*at) < TREEKEM_REFUSAL_DEDUPE_TTL);
        let key = (machine_id, bytes);
        // The incoming pair is checked first: a fresh row always wins,
        // including at the bound — an immediate repeat is never
        // re-admitted (Codex rc3 P2).
        if recent.contains_key(&key) {
            return false;
        }
        if recent.len() >= TREEKEM_REFUSAL_DEDUPE_CAP {
            return false;
        }
        recent.insert(key, now);
        true
    }

    /// The dedupe window of one (machine, group) pair, aged to expire
    /// on the next admission (tests drive the TTL without waiting).
    #[cfg(test)]
    pub(crate) fn expire_for_test(&self, machine_id: MachineId, group_id: &str) {
        let Some(bytes) = treekem_group_id_bytes(group_id) else {
            return;
        };
        if let Ok(mut recent) = self.recent.lock() {
            recent.insert(
                (machine_id, bytes),
                std::time::Instant::now() - TREEKEM_REFUSAL_DEDUPE_TTL,
            );
        }
    }
}

/// Decode a 64-hex group id to its 32 bytes. `None` for any other
/// shape — the caller keeps the silent drop.
fn treekem_group_id_bytes(group_id: &str) -> Option<[u8; 32]> {
    if !treekem_group_id_echoable(group_id) {
        return None;
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(group_id.as_bytes(), &mut bytes).ok()?;
    Some(bytes)
}

#[doc(hidden)]
pub struct RawQuicAckRaceTestHook {
    first_attempt_started: Notify,
    first_attempt_result_release: Notify,
    replaced_short_circuit: Notify,
}

impl std::fmt::Debug for RawQuicAckRaceTestHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawQuicAckRaceTestHook")
            .finish_non_exhaustive()
    }
}

impl Default for RawQuicAckRaceTestHook {
    fn default() -> Self {
        Self {
            first_attempt_started: Notify::new(),
            first_attempt_result_release: Notify::new(),
            replaced_short_circuit: Notify::new(),
        }
    }
}

impl RawQuicAckRaceTestHook {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn wait_first_attempt_started(&self) {
        self.first_attempt_started.notified().await;
    }

    pub fn release_first_attempt_result(&self) {
        self.first_attempt_result_release.notify_one();
    }

    pub async fn wait_replaced_short_circuit(&self) {
        self.replaced_short_circuit.notified().await;
    }

    pub(crate) fn notify_first_attempt_started(&self) {
        self.first_attempt_started.notify_one();
    }

    pub(crate) async fn hold_first_attempt_result(&self) {
        self.first_attempt_result_release.notified().await;
    }

    pub(crate) fn notify_replaced_short_circuit(&self) {
        self.replaced_short_circuit.notify_one();
    }
}

/// A direct message received from another agent.
///
/// # Security Note
///
/// The `sender` field is **self-asserted** by the sender and not cryptographically
/// verified. However, `machine_id` is authenticated via the QUIC connection's
/// ML-DSA-65 handshake, so you can trust which machine sent this message.
///
/// The claimed `sender` AgentId is only as trustworthy as the machine that sent it.
/// For sensitive operations, verify the AgentId→MachineId binding against a
/// trusted source (e.g., a signed identity announcement).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectMessage {
    /// The AgentId claimed by the sender.
    ///
    /// **Warning:** This is self-asserted and not cryptographically verified.
    /// Use `machine_id` for authenticated sender identity, or check the
    /// `verified` field which cross-references the identity discovery cache.
    pub sender: AgentId,
    /// The MachineId the message was sent from (authenticated via QUIC).
    ///
    /// This is derived from the QUIC connection's peer identity and is
    /// cryptographically verified via ML-DSA-65 signatures.
    pub machine_id: MachineId,
    /// The message payload.
    pub payload: Vec<u8>,
    /// Unix timestamp (milliseconds) when the message was received.
    pub received_at: u64,
    /// Whether the sender's AgentId was verified against the identity
    /// discovery cache.
    ///
    /// `true` if the cache contains an entry mapping this `sender` AgentId
    /// to this `machine_id`. `false` if the AgentId could not be verified
    /// (self-asserted only — the sender may still be legitimate but hasn't
    /// been seen via a signed identity announcement yet).
    pub verified: bool,
    /// Trust decision from [`TrustEvaluator`](crate::trust::TrustEvaluator)
    /// for the `(sender, machine_id)` pair.
    ///
    /// `None` if the trust system was unavailable at receive time.
    /// When present, reflects the full trust evaluation including contact
    /// store trust level and machine pinning.
    pub trust_decision: Option<TrustDecision>,
    /// Issue #120: opt-in coarsened origin token — the transport-observed
    /// peer address masked to a fixed prefix, with directness and CGNAT
    /// markers.
    ///
    /// Populated ONLY when (a) the daemon opted in via
    /// `observed_prefix_enabled`, (b) the message arrived over the live
    /// point-to-point transport connection (gossip-inbox, relay-injected,
    /// and loopback deliveries always carry `None`), and (c) the observed
    /// IP yields a maskable prefix (loopback/unspecified do not). Never
    /// gossiped, never announced, never on `/peers`.
    pub observed_origin: Option<ObservedOrigin>,
    /// 32-lowercase-hex encoding of the 16-byte sender request id when the
    /// message arrived on a path carrying one (gossip inbox or accepted queue).
    request_id: Option<String>,
    /// 64-lowercase-hex durable history key (`HistoryRecord.msg_id`) when
    /// known at dispatch time.
    msg_id: Option<String>,
    /// Marks a `FileOffer` for the stranger queue (`/files/requests`). The
    /// raw-DM gate refuses ownerless strangers (#2476), so no inbound path
    /// sets it. Local-only; never serialized on the wire.
    pub stranger_file_offer: bool,
}

impl DirectMessage {
    /// Create a new `DirectMessage` with default verification fields.
    ///
    /// `verified` defaults to `false` and `trust_decision` to `None`.
    /// Use [`new_verified`](Self::new_verified) to set these fields.
    #[must_use]
    pub fn new(sender: AgentId, machine_id: MachineId, payload: Vec<u8>) -> Self {
        Self::new_verified(sender, machine_id, payload, false, None)
    }

    /// Create a new `DirectMessage` with explicit verification fields.
    #[must_use]
    pub fn new_verified(
        sender: AgentId,
        machine_id: MachineId,
        payload: Vec<u8>,
        verified: bool,
        trust_decision: Option<TrustDecision>,
    ) -> Self {
        let received_at = crate::dm::now_unix_ms();

        Self {
            sender,
            machine_id,
            payload,
            received_at,
            verified,
            trust_decision,
            observed_origin: None,
            request_id: None,
            msg_id: None,
            stranger_file_offer: false,
        }
    }

    /// Attach optional sender `request_id` (32 hex) and history `msg_id` (64 hex).
    #[must_use]
    pub fn with_ids(mut self, request_id: Option<String>, msg_id: Option<String>) -> Self {
        self.request_id = request_id;
        self.msg_id = msg_id;
        self
    }

    /// Bytes this message keeps alive while it is queued.
    fn retained_bytes(&self) -> usize {
        let text = |s: &Option<String>| s.as_ref().map_or(0, String::capacity);
        std::mem::size_of::<Self>()
            + self.payload.capacity()
            + text(&self.request_id)
            + text(&self.msg_id)
            + self
                .observed_origin
                .as_ref()
                .map_or(0, |origin| origin.observed_prefix.capacity())
    }

    /// Returns the 32-hex sender request id when available.
    #[must_use]
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }

    /// Returns the 64-hex durable history `msg_id` when available.
    #[must_use]
    pub fn msg_id(&self) -> Option<&str> {
        self.msg_id.as_deref()
    }

    /// Returns the payload as a UTF-8 string if valid.
    #[must_use]
    pub fn payload_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.payload).ok()
    }
}

use crate::dm::now_unix_ms as now_unix_ms_lossy;

fn direct_diagnostics_retain_limit(connected_len: usize) -> usize {
    DIRECT_DIAGNOSTICS_MIN_RETAIN.max(connected_len.saturating_mul(2))
}

fn dm_path_label(path: DmPath) -> &'static str {
    match path {
        DmPath::Loopback => "loopback",
        DmPath::GossipInbox => "gossip_inbox",
        DmPath::RawQuic => "raw_quic",
        DmPath::RawQuicAcked => "raw_quic_acked",
        DmPath::Relayed { .. } => "relayed",
    }
}

/// Compute a stable, short content digest for `dm.trace` correlation.
///
/// Returns the first 16 hex characters (64 bits) of a BLAKE3 hash of the
/// supplied bytes. Used to correlate sender-side and receiver-side
/// `dm.trace` lines for a single message regardless of whether it travelled
/// the raw-QUIC or gossip-inbox path. The full payload is always available
/// to both ends — the gossip path decrypts before fan-out — so the same
/// input produces the same digest on both sides.
#[must_use]
pub fn dm_payload_digest_hex(bytes: &[u8]) -> String {
    let hash = blake3::hash(bytes);
    let hex = hex::encode(hash.as_bytes());
    hex[..16].to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectSubscriberPush {
    Delivered,
    DeliveredWithEviction,
    Closed,
}

#[derive(Debug)]
struct DirectSubscriberQueue {
    queue: Mutex<VecDeque<DirectMessage>>,
    notify: Notify,
    closed: AtomicBool,
    evicted: AtomicU64,
    capacity: usize,
}

impl DirectSubscriberQueue {
    fn new(capacity: usize) -> Self {
        Self {
            queue: Mutex::new(VecDeque::with_capacity(capacity)),
            notify: Notify::new(),
            closed: AtomicBool::new(false),
            evicted: AtomicU64::new(0),
            capacity,
        }
    }

    fn push_drop_oldest(&self, msg: DirectMessage) -> DirectSubscriberPush {
        if self.closed.load(Ordering::Relaxed) {
            return DirectSubscriberPush::Closed;
        }
        let mut queue = match self.queue.lock() {
            Ok(queue) => queue,
            Err(e) => {
                tracing::error!("direct subscriber queue poisoned: {e}");
                return DirectSubscriberPush::Closed;
            }
        };
        if self.closed.load(Ordering::Relaxed) {
            return DirectSubscriberPush::Closed;
        }
        let evicted = if queue.len() >= self.capacity {
            queue.pop_front();
            self.evicted.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        };
        queue.push_back(msg);
        drop(queue);
        self.notify.notify_one();
        if evicted {
            DirectSubscriberPush::DeliveredWithEviction
        } else {
            DirectSubscriberPush::Delivered
        }
    }

    fn pop_front(&self) -> Option<DirectMessage> {
        match self.queue.lock() {
            Ok(mut queue) => queue.pop_front(),
            Err(e) => {
                tracing::error!("direct subscriber queue poisoned: {e}");
                None
            }
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.notify.notify_waiters();
    }
}

#[derive(Debug, Default)]
struct DirectPullQueueState {
    messages: VecDeque<DirectMessage>,
    bytes: usize,
    closed: bool,
}

/// Single pull queue behind [`DirectMessaging::recv`], bounded by message
/// count and by bytes. The oldest messages are evicted first.
#[derive(Debug)]
struct DirectPullQueue {
    state: Mutex<DirectPullQueueState>,
    notify: Notify,
    /// Serialises concurrent `recv` calls: `notify_one` stores a single
    /// permit, so two unregistered waiters could otherwise miss a message.
    consumer: tokio::sync::Mutex<()>,
    max_messages: usize,
    max_bytes: usize,
}

impl DirectPullQueue {
    fn new(max_messages: usize, max_bytes: usize) -> Self {
        Self {
            state: Mutex::new(DirectPullQueueState::default()),
            notify: Notify::new(),
            consumer: tokio::sync::Mutex::new(()),
            max_messages,
            max_bytes,
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, DirectPullQueueState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn push_drop_oldest(&self, msg: DirectMessage) {
        let msg_bytes = msg.retained_bytes();
        let mut state = self.state();
        if state.closed {
            return;
        }
        if msg_bytes > self.max_bytes {
            drop(state);
            tracing::debug!(
                msg_bytes,
                max_bytes = self.max_bytes,
                "direct message exceeds the pull queue byte cap; not queued"
            );
            return;
        }
        let mut evicted = 0_usize;
        while state.messages.len() >= self.max_messages
            || state.bytes.saturating_add(msg_bytes) > self.max_bytes
        {
            let Some(oldest) = state.messages.pop_front() else {
                break;
            };
            state.bytes = state.bytes.saturating_sub(oldest.retained_bytes());
            evicted += 1;
        }
        state.bytes = state.bytes.saturating_add(msg_bytes);
        state.messages.push_back(msg);
        drop(state);
        self.notify.notify_one();
        if evicted > 0 {
            tracing::debug!(evicted, "direct pull queue full; evicted oldest messages");
        }
    }

    async fn recv(&self) -> Option<DirectMessage> {
        let _consumer = self.consumer.lock().await;
        loop {
            let notified = self.notify.notified();
            {
                let mut state = self.state();
                if let Some(msg) = state.messages.pop_front() {
                    state.bytes = state.bytes.saturating_sub(msg.retained_bytes());
                    return Some(msg);
                }
                if state.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    fn close(&self) {
        *self.state() = DirectPullQueueState {
            closed: true,
            ..DirectPullQueueState::default()
        };
        self.notify.notify_waiters();
    }
}

/// Receiver for direct messages.
///
/// Each receiver owns an independent bounded queue. Cloning a receiver
/// creates a fresh subscription rather than sharing cursor state, preserving
/// the old broadcast-style "every subscriber sees every future message"
/// semantics without tokio broadcast's global lag/drop behaviour. A slow
/// receiver keeps its stream open, but its oldest buffered direct events are
/// evicted once the queue reaches capacity.
#[derive(Debug)]
pub struct DirectMessageReceiver {
    id: Option<u64>,
    queue: Arc<DirectSubscriberQueue>,
    subscribers: Arc<Mutex<HashMap<u64, Arc<DirectSubscriberQueue>>>>,
    next_subscriber_id: Arc<AtomicU64>,
    capacity: usize,
}

impl DirectMessageReceiver {
    /// Create and register a new receiver in the shared subscriber registry.
    fn new(
        subscribers: Arc<Mutex<HashMap<u64, Arc<DirectSubscriberQueue>>>>,
        next_subscriber_id: Arc<AtomicU64>,
        capacity: usize,
    ) -> Self {
        let queue = Arc::new(DirectSubscriberQueue::new(capacity));
        let id = next_subscriber_id.fetch_add(1, Ordering::Relaxed);
        let registered = match subscribers.lock() {
            Ok(mut guard) => {
                guard.insert(id, Arc::clone(&queue));
                Some(id)
            }
            Err(e) => {
                tracing::error!("direct subscriber registry poisoned: {e}");
                queue.close();
                None
            }
        };

        Self {
            id: registered,
            queue,
            subscribers,
            next_subscriber_id,
            capacity,
        }
    }

    /// Receive the next direct message.
    ///
    /// Returns `None` if this subscriber was dropped because it fell behind,
    /// the daemon is shutting down, or the channel closed.
    pub async fn recv(&mut self) -> Option<DirectMessage> {
        loop {
            let notified = self.queue.notify.notified();
            if let Some(msg) = self.queue.pop_front() {
                return Some(msg);
            }
            if self.queue.is_closed() {
                return None;
            }
            notified.await;
        }
    }

    /// Try to receive a message without blocking.
    ///
    /// Returns `None` if no message is available or channel is closed.
    pub fn try_recv(&mut self) -> Option<DirectMessage> {
        self.queue.pop_front()
    }

    /// Number of messages this receiver has lost to queue overflow since the
    /// last call. Check it after each receive to detect a gap in the stream.
    pub fn take_evicted(&mut self) -> u64 {
        self.queue.evicted.swap(0, Ordering::Relaxed)
    }
}

impl Clone for DirectMessageReceiver {
    fn clone(&self) -> Self {
        Self::new(
            Arc::clone(&self.subscribers),
            Arc::clone(&self.next_subscriber_id),
            self.capacity,
        )
    }
}

impl Drop for DirectMessageReceiver {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        match self.subscribers.lock() {
            Ok(mut guard) => {
                guard.remove(&id);
            }
            Err(e) => tracing::error!("direct subscriber registry poisoned on drop: {e}"),
        }
        self.queue.close();
    }
}

#[derive(Debug, Default)]
struct DirectDiagnosticsCounters {
    outgoing_send_total: AtomicU64,
    outgoing_send_succeeded: AtomicU64,
    outgoing_send_failed: AtomicU64,
    outgoing_path_loopback: AtomicU64,
    outgoing_path_raw_quic: AtomicU64,
    outgoing_path_gossip_inbox: AtomicU64,
    outgoing_path_relayed: AtomicU64,
    incoming_envelopes_total: AtomicU64,
    incoming_decode_failed: AtomicU64,
    incoming_signature_failed: AtomicU64,
    incoming_trust_rejected: AtomicU64,
    incoming_stranger_rate_limited: AtomicU64,
    incoming_queued_requests: AtomicU64,
    incoming_queue_dropped_cap: AtomicU64,
    incoming_dropped_revoked: AtomicU64,
    incoming_dropped_attribution_overflow: AtomicU64,
    incoming_dropped_expired: AtomicU64,
    incoming_typed_route_dropped: AtomicU64,
    ack_publish_route_failed: AtomicU64,
    ack_gossip_route_succeeded: AtomicU64,
    ack_gossip_route_failed: AtomicU64,
    ack_direct_hedge_sent: AtomicU64,
    ack_direct_hedge_saved_failure: AtomicU64,
    ack_direct_hedge_skipped: AtomicU64,
    ack_direct_hedge_failed: AtomicU64,
    bus_fallback_publish_no_ack: AtomicU64,
    bus_fallback_publish_primary_failed: AtomicU64,
    bus_ack_publish_arrived_on_bus: AtomicU64,
    bus_ack_publish_no_direct: AtomicU64,
    bus_ack_publish_direct_failed: AtomicU64,
    bus_ack_publish_direct_slow: AtomicU64,
    bus_ack_skipped_direct_sent: AtomicU64,
    incoming_delivered_to_subscribe: AtomicU64,
    subscriber_channel_lagged: AtomicU64,
    subscriber_events_evicted: AtomicU64,
    subscriber_channel_closed: AtomicU64,
    dm_bus_wire_msgs: [AtomicU64; DM_BUS_WIRE_KIND_COUNT],
    dm_bus_wire_bytes: [AtomicU64; DM_BUS_WIRE_KIND_COUNT],
    dm_bus_sent_msgs: [AtomicU64; DM_BUS_PAYLOAD_KIND_COUNT],
    dm_bus_sent_bytes: [AtomicU64; DM_BUS_PAYLOAD_KIND_COUNT],
    dm_bus_received_msgs: [AtomicU64; DM_BUS_PAYLOAD_KIND_COUNT],
    dm_bus_received_bytes: [AtomicU64; DM_BUS_PAYLOAD_KIND_COUNT],
}

const DM_BUS_WIRE_KIND_COUNT: usize = 3;
const DM_BUS_PAYLOAD_KIND_COUNT: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum DmBusWireKind {
    Payload = 0,
    Ack = 1,
    Undecodable = 2,
}

impl DmBusWireKind {
    const ALL: [Self; DM_BUS_WIRE_KIND_COUNT] = [Self::Payload, Self::Ack, Self::Undecodable];

    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Payload => "payload",
            Self::Ack => "ack",
            Self::Undecodable => "undecodable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum DmBusPayloadKind {
    Text = 0,
    Ack = 1,
    FileChunk = 2,
    FileControl = 3,
    LeafFilterPush = 4,
    LeafFilterControl = 5,
    LeafLightPush = 6,
    GroupControl = 7,
    KvDelta = 8,
    Other = 9,
}

impl DmBusPayloadKind {
    const ALL: [Self; DM_BUS_PAYLOAD_KIND_COUNT] = [
        Self::Text,
        Self::Ack,
        Self::FileChunk,
        Self::FileControl,
        Self::LeafFilterPush,
        Self::LeafFilterControl,
        Self::LeafLightPush,
        Self::GroupControl,
        Self::KvDelta,
        Self::Other,
    ];

    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Ack => "ack",
            Self::FileChunk => "file_chunk",
            Self::FileControl => "file_control",
            Self::LeafFilterPush => "leaf_filter_push",
            Self::LeafFilterControl => "leaf_filter_control",
            Self::LeafLightPush => "leaf_lightpush",
            Self::GroupControl => "group_control",
            Self::KvDelta => "kv_delta",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub(crate) struct DmBusKindCount {
    pub(crate) msgs: u64,
    pub(crate) bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct DmBusPayloadKindsSnapshot {
    pub(crate) wire_observed: BTreeMap<String, DmBusKindCount>,
    pub(crate) local_sent: BTreeMap<String, DmBusKindCount>,
    pub(crate) local_received: BTreeMap<String, DmBusKindCount>,
}

#[must_use]
pub(crate) fn classify_dm_bus_payload_kind(payload: &[u8]) -> DmBusPayloadKind {
    if payload.starts_with(crate::leaf_protocol::LEAF_FILTER_PREFIX) {
        return match crate::leaf_protocol::LeafFilterMessage::decode_quiet(payload) {
            Ok(crate::leaf_protocol::LeafFilterMessage::Push { .. }) => {
                DmBusPayloadKind::LeafFilterPush
            }
            _ => DmBusPayloadKind::LeafFilterControl,
        };
    }
    if payload.starts_with(crate::leaf_protocol::LEAF_LIGHTPUSH_PREFIX) {
        return DmBusPayloadKind::LeafLightPush;
    }
    if payload.starts_with(crate::history::classify::KV_STORE_DELTA_DM_PREFIX) {
        return DmBusPayloadKind::KvDelta;
    }
    if payload.starts_with(crate::history::classify::GROUP_PUBLIC_MESSAGE_DM_PREFIX)
        || payload.starts_with(crate::history::classify::LTC_CARD_FRAME_PREFIX)
        || payload.starts_with(crate::dm_inbox::GROUP_PREDECESSOR_RELAY_DM_PREFIX)
        || payload.starts_with(crate::groups::join_outcome::JOIN_REQUEST_OUTCOME_DM_PREFIX)
        || payload.starts_with(crate::groups::eviction::EVICTION_HANDOFF_PREFIX)
        || payload.starts_with(crate::groups::crypto_exclusion::CRYPTO_EXCLUSION_PREFIX)
        || payload.starts_with(crate::groups::crypto_exclusion::CRYPTO_EXCLUSION_V2_PREFIX)
        || payload.starts_with(crate::groups::recovery::GROUP_RECOVERY_PREFIX)
        || payload.starts_with(crate::groups::cert_rebind::CERTIFICATE_REBIND_PREFIX)
        || payload.starts_with(crate::groups::owner_recovery::OWNER_RECOVERY_PREFIX)
        || payload.starts_with(crate::groups::owner_recovery::OWNER_RECOVERY_V2_PREFIX)
    {
        return DmBusPayloadKind::GroupControl;
    }
    if payload.starts_with(crate::history::classify::VOICE_SIGNALING_DM_PREFIX)
        || payload.starts_with(crate::exec::protocol::EXEC_DM_PREFIX)
        || payload.starts_with(crate::share_grant::SHARE_GRANT_DM_PREFIX)
        || payload.starts_with(crate::share_grant::names::SHARE_GRANT_V2_DM_PREFIX)
        || payload.starts_with(crate::share_grant::supersedes::SHARE_GRANT_V3_DM_PREFIX)
        || payload.starts_with(crate::revocation_push::GRANT_REVOCATION_PUSH_PREFIX)
        || payload.starts_with(crate::share_grant::data_read::DATA_READ_REQUEST_DM_PREFIX)
        || payload.starts_with(crate::share_grant::data_read::DATA_WRITE_REQUEST_DM_PREFIX)
        || payload.starts_with(crate::share_grant::data_read::DATA_READ_REPLY_DM_PREFIX)
        || payload.starts_with(crate::negentropy_carrier::NEGENTROPY_SYNC_PREFIX)
        || payload.starts_with(crate::gui::remote::SHOW_REQUEST_PREFIX)
        || payload.starts_with(crate::gui::remote::SHOW_RESULT_PREFIX)
        || payload.starts_with(crate::gui::remote::ACTIVITY_PREFIX)
        || crate::connect_requests::is_connect_dm_payload(payload)
    {
        return DmBusPayloadKind::Other;
    }
    if crate::history::classify::starts_json_object(payload) {
        #[derive(Deserialize)]
        struct JsonKindProbe {
            #[serde(rename = "type")]
            type_tag: Option<String>,
            message_type: Option<String>,
            event: Option<serde_json::Value>,
        }
        if let Ok(probe) = serde_json::from_slice::<JsonKindProbe>(payload) {
            if let Some(tag) = probe.type_tag.as_deref() {
                if tag == "file-chunk" {
                    return DmBusPayloadKind::FileChunk;
                }
                if matches!(
                    tag,
                    "file-offer"
                        | "file-accept"
                        | "file-reject"
                        | "file-complete"
                        | "file-chunk-ack"
                        | "file-control-ack"
                ) {
                    return DmBusPayloadKind::FileControl;
                }
                if matches!(
                    tag,
                    "fetch_request" | "offer" | "chunk" | "chunk_ack" | "complete" | "result"
                ) {
                    return DmBusPayloadKind::GroupControl;
                }
            }
            if matches!(
                probe.message_type.as_deref(),
                Some(
                    "treekem_catchup_request"
                        | "treekem_catchup_response"
                        | "treekem_catchup_refusal"
                )
            ) || probe.event.is_some()
            {
                return DmBusPayloadKind::GroupControl;
            }
            return DmBusPayloadKind::Text;
        }
    }
    if std::str::from_utf8(payload).is_ok() {
        DmBusPayloadKind::Text
    } else {
        DmBusPayloadKind::Other
    }
}

/// Whether an outbound DM payload represents user-facing communication rather
/// than internal protocol plumbing (Leaf push/filter, KV deltas, group control,
/// file chunks, share grants, etc.).
///
/// Payloads matching [`crate::dm_inbox::recognized_production_typed_prefix`]
/// fail closed only when they are not plain UTF-8 text (invalid UTF-8, or a
/// NUL or other non-whitespace control byte). Plain chat text that merely
/// starts with a printable typed-DM prefix such as `X0XFLT` (#2608) falls
/// through to [`crate::history::classify::classify_dm_content`], whose
/// decoders are quiet and decode-gated, so real protocol frames are still
/// excluded while the user's text refreshes `last_user_dm_ms`. Every 6-byte
/// binary family carries a control or non-UTF-8 version byte right after its
/// prefix, so real and malformed binary frames still fail closed.
#[must_use]
pub(crate) fn is_user_dm_payload(payload: &[u8]) -> bool {
    if crate::dm_inbox::recognized_production_typed_prefix(payload)
        && !is_plain_utf8_dm_text(payload)
    {
        return false;
    }
    !crate::history::classify::classify_dm_content(payload).is_protocol
}

/// Whether `payload` is plain UTF-8 text: valid UTF-8 whose only control
/// characters are tab, newline and carriage return.
fn is_plain_utf8_dm_text(payload: &[u8]) -> bool {
    std::str::from_utf8(payload).is_ok_and(|text| {
        text.chars()
            .all(|ch| !ch.is_control() || matches!(ch, '\t' | '\n' | '\r'))
    })
}

#[derive(Debug, Clone, Default)]
struct DirectPeerDiagnosticsState {
    avg_rtt_ms: Option<u32>,
    last_send_at_ms: Option<u64>,
    last_user_dm_ms: Option<u64>,
    last_recv_at_ms: Option<u64>,
    send_succeeded: u64,
    send_failed: u64,
    recv_count: u64,
    preferred_path: Option<&'static str>,
    /// Issue #120: latest observed-origin token captured at receive time.
    /// `None` unless the daemon opted in and a point-to-point delivery
    /// carried a maskable observation; gossip/loopback deliveries never
    /// overwrite an existing token.
    observed_origin: Option<ObservedOrigin>,
    /// #2378: total ACK wait (ms) per send of the most recent successful
    /// durable gossip-inbox sends, oldest first, at most [`GOSSIP_ACK_SAMPLES`].
    gossip_ack_ms_recent: VecDeque<u64>,
}

/// #2378: per-peer gossip ACK wait samples kept for `/diagnostics/dm`.
const GOSSIP_ACK_SAMPLES: usize = 16;

impl DirectPeerDiagnosticsState {
    fn last_activity_ms(&self) -> Option<u64> {
        self.last_send_at_ms.max(self.last_recv_at_ms)
    }

    fn push_gossip_ack_ms(&mut self, ack_wait_ms: u64) {
        self.gossip_ack_ms_recent.push_back(ack_wait_ms);
        while self.gossip_ack_ms_recent.len() > GOSSIP_ACK_SAMPLES {
            self.gossip_ack_ms_recent.pop_front();
        }
    }

    /// Nearest-rank 95th percentile of the kept samples.
    fn gossip_ack_ms_p95(&self) -> Option<u64> {
        let mut sorted: Vec<u64> = self.gossip_ack_ms_recent.iter().copied().collect();
        sorted.sort_unstable();
        let rank = (sorted.len() * 95).div_ceil(100);
        sorted.get(rank.checked_sub(1)?).copied()
    }
}

#[derive(Debug, Clone, Default)]
struct DirectLifecycleState {
    generation: Option<u64>,
    blocked_reason: Option<String>,
    last_updated_at_ms: Option<u64>,
}

/// Global direct-message diagnostics exposed by `/diagnostics/dm`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DmDiagnosticsStats {
    pub outgoing_send_total: u64,
    pub outgoing_send_succeeded: u64,
    pub outgoing_send_failed: u64,
    pub outgoing_path_loopback: u64,
    pub outgoing_path_raw_quic: u64,
    pub outgoing_path_gossip_inbox: u64,
    /// Outgoing DMs sent over a transport-relayed connection (MASQUE relay,
    /// `ant_quic::TraversalMethod::Relay`) or via the X0X-0070b
    /// application-level peer relay (`DmPath::Relayed`).
    pub outgoing_path_relayed: u64,
    pub incoming_envelopes_total: u64,
    pub incoming_decode_failed: u64,
    pub incoming_signature_failed: u64,
    /// Incoming DMs actually refused and dropped by inbound trust or
    /// origin-binding gates (`RejectBlocked`, `RejectMachineMismatch`,
    /// invalid origin attestation / binding mismatch, or `#2470`
    /// `reject_unverified_sender`); excludes delivered DMs and queued requests.
    pub incoming_trust_rejected: u64,
    /// DMs silently dropped pre-decrypt by the stranger rate limiter.
    #[serde(default)]
    pub incoming_stranger_rate_limited: u64,
    /// DMs from cert-verified non-trusted senders persisted to `dm_requests.db`.
    #[serde(default)]
    pub incoming_queued_requests: u64,
    /// DMs silently dropped because the requests queue hit per-owner or global cap.
    #[serde(default)]
    pub incoming_queue_dropped_cap: u64,
    /// DMs dropped because the sender's agent identity or an attributed
    /// machine has been revoked.
    /// Non-zero means a revoked peer is still attempting to communicate.
    /// An unattested refusal that also has an overflowed attribution set
    /// is included here. A separate internal counter stays off this object.
    #[serde(default)]
    pub incoming_dropped_revoked: u64,
    /// DMs dropped because the sender's cached agent certificate has expired
    /// past `not_after` (issue #191 runtime expiry gate). Non-zero means an
    /// expired peer is still attempting to communicate on a live connection.
    #[serde(default)]
    pub incoming_dropped_expired: u64,
    /// Redundant typed-route gossip-DM fallback hand-offs dropped on a full
    /// route channel (non-zero ⇒ a route consumer is lagging). Safe drops —
    /// the primary per-group/store pubsub path still delivers.
    #[serde(default)]
    pub incoming_typed_route_dropped: u64,
    /// ACK publish operations where every required route failed (first-success
    /// hedge: both targeted inbox and compatibility-bus returned an error or
    /// exceeded their deadline) or the ACK job could not be scheduled
    /// (queue full / worker stopped). `last_ack_publish_ms` staying `None`
    /// plus an increment here means the ACK never left; a duration without
    /// an increment means it was handed to PlumTree. Zero-fanout `Ok`
    /// results are not counted.
    #[serde(default)]
    pub ack_publish_route_failed: u64,
    /// #380 leaf-reverse-ACK: gossip (inbox + compat-bus) ACK route split.
    #[serde(default)]
    pub ack_gossip_route_succeeded: u64,
    #[serde(default)]
    pub ack_gossip_route_failed: u64,
    /// #380 leaf-reverse-ACK: Direct/typed ACK hedge outcome split —
    /// `saved_failure` counts Direct carrying the ACK when gossip failed.
    #[serde(default)]
    pub ack_direct_hedge_sent: u64,
    #[serde(default)]
    pub ack_direct_hedge_saved_failure: u64,
    #[serde(default)]
    pub ack_direct_hedge_skipped: u64,
    #[serde(default)]
    pub ack_direct_hedge_failed: u64,
    /// #1964: sender-side publishes of a DM on the compatibility bus
    /// (`x0x/dm/v1/bus`) because no ACK arrived within the bus fallback
    /// delay after a successful inbox publish.
    #[serde(default)]
    pub bus_fallback_publish_no_ack: u64,
    /// #1964: sender-side bus publishes because the inbox publish itself
    /// failed (the bus is then published at once).
    #[serde(default)]
    pub bus_fallback_publish_primary_failed: u64,
    /// #1964: ACKs (v1 or v2) published on the bus because the DM being
    /// acknowledged arrived on the bus.
    #[serde(default)]
    pub bus_ack_publish_arrived_on_bus: u64,
    /// #1964: durable ACKs published on the bus because no Direct path to
    /// the sender existed (or no Direct hedge is configured).
    #[serde(default)]
    pub bus_ack_publish_no_direct: u64,
    /// #1964: durable ACKs published on the bus because the Direct send
    /// failed or timed out.
    #[serde(default)]
    pub bus_ack_publish_direct_failed: u64,
    /// #1964: durable ACKs published on the bus because the Direct send had
    /// not finished within the Direct grace period.
    #[serde(default)]
    pub bus_ack_publish_direct_slow: u64,
    /// #1964: durable ACKs kept off the bus because the Direct send
    /// succeeded and the DM did not arrive on the bus — the saving.
    #[serde(default)]
    pub bus_ack_skipped_direct_sent: u64,
    pub incoming_delivered_to_subscribe: u64,
    /// Number of oldest buffered events evicted from slow subscriber queues.
    pub subscriber_events_evicted: u64,
    /// Backward-compatible alias for slow-subscriber pressure events.
    pub subscriber_channel_lagged: u64,
    pub subscriber_channel_closed: u64,
}

/// Per-peer direct-message diagnostics exposed by `/diagnostics/dm`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DmPeerDiagnostics {
    pub avg_rtt_ms: Option<u32>,
    pub last_send_ms_ago: Option<u64>,
    pub last_recv_ms_ago: Option<u64>,
    pub send_succeeded: u64,
    pub send_failed: u64,
    pub recv_count: u64,
    pub preferred_path: String,
    /// Issue #120: opt-in coarsened origin token. Entirely absent unless the
    /// daemon opted in (`observed_prefix_enabled`) AND a point-to-point
    /// delivery from this peer carried a maskable observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_origin: Option<ObservedOrigin>,
    /// #2378: total ACK wait (ms) per send of the last successful durable
    /// gossip-inbox sends to this peer, oldest first, at most 16. Telemetry
    /// only: no send timeout reads it. Absent until the first such send.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gossip_ack_ms_recent: Vec<u64>,
    /// #2378: nearest-rank 95th percentile of `gossip_ack_ms_recent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gossip_ack_ms_p95: Option<u64>,
}

/// Maximum number of per-recipient durable send diagnostic records retained.
pub const MAX_DURABLE_SEND_RECORDS: usize = 32;

/// Per-recipient durable send diagnostic record exported on `/diagnostics/dm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableSendRecord {
    pub recipient: String,
    pub outcome: String,
    pub stages: DurableSendStages,
    /// #2378: the `/direct/send` logical id, the key for
    /// `GET /direct/receipts/{logical_id}`. Absent for sends that did not
    /// come through that route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_id: Option<String>,
    /// #2378: the wire request id (32 hex), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl DurableSendRecord {
    /// JSON object exported on `/diagnostics/dm`.
    #[must_use]
    pub fn to_export_json(&self) -> serde_json::Value {
        let mut body = serde_json::json!({
            "recipient": self.recipient,
            "outcome": self.outcome,
            "strict_gate_ms": self.stages.strict_gate_ms,
            "publish_ms": self.stages.publish_ms,
            "ack_wait_ms": self.stages.ack_wait_ms,
            "elapsed_ms": self.stages.elapsed_ms,
            "budget_stage": self.stages.budget_stage(),
        });
        if let Some(logical_id) = &self.logical_id {
            body["logical_id"] = serde_json::json!(logical_id);
        }
        if let Some(request_id) = &self.request_id {
            body["request_id"] = serde_json::json!(request_id);
        }
        body
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DurableSendOutcome {
    Ok,
    Timeout(TimeoutReason),
    Refused(&'static str),
    Error(&'static str),
}

impl DurableSendOutcome {
    pub(crate) fn from_dm_error(err: &DmError) -> Self {
        match err {
            DmError::Timeout { reason, .. } => Self::Timeout(*reason),
            DmError::RecipientKeyUnavailable(_) => Self::Refused("404:recipient_key_unavailable"),
            DmError::AckSemanticsUnavailable(_) => {
                Self::Refused("409:recipient_ack_semantics_unavailable")
            }
            DmError::IdempotencyConflict(_) => Self::Refused("409:idempotency_conflict"),
            DmError::RecipientRefusedPayload { .. } => {
                Self::Refused("409:recipient_refused_payload")
            }
            DmError::RecipientUpgradeRequired { .. } => {
                Self::Refused("409:recipient_upgrade_required")
            }
            DmError::RecipientCapabilityPending { .. } => {
                Self::Refused("409:recipient_capability_pending")
            }
            DmError::RecipientCapabilityUnavailable { .. } => {
                Self::Refused("409:recipient_capability_unavailable")
            }
            DmError::RecipientKeyInvalid(_) => Self::Refused("409:recipient_key_invalid"),
            DmError::RecipientRejected { .. } => Self::Refused("403:recipient_rejected"),
            DmError::RecipientPairingDenied { .. } => Self::Refused("403:recipient_pairing_denied"),
            DmError::RecipientMachineRevoked { .. } => {
                Self::Refused("403:recipient_machine_revoked")
            }
            DmError::PayloadTooLarge { .. } => Self::Refused("413:payload_too_large"),
            DmError::RecipientUndiscovered(_) => Self::Error("recipient_undiscovered"),
            DmError::RecipientMachineChanged { .. } => Self::Error("recipient_machine_changed"),
            DmError::PeerLikelyOffline { .. } => Self::Error("peer_likely_offline"),
            DmError::PeerDisconnected { .. } => Self::Error("peer_disconnected"),
            DmError::ReceiverBackpressured { .. } => Self::Error("receiver_backpressured"),
            DmError::LocalGossipUnavailable(_) => Self::Error("local_gossip_unavailable"),
            DmError::EnvelopeConstruction(_) => Self::Error("envelope_construction"),
            DmError::NoConnectivity(_) => Self::Error("no_connectivity"),
            DmError::PublishFailed(_) => Self::Error("publish_failed"),
            DmError::NoRelayCandidate => Self::Error("no_relay_candidate"),
            DmError::RelayBuildFailed(_) => Self::Error("relay_build_failed"),
        }
    }

    fn into_code(self) -> String {
        match self {
            Self::Ok => "ok".to_string(),
            Self::Timeout(reason) => format!("timeout:{}", reason.as_str()),
            Self::Refused(code) => format!("refusal:{code}"),
            Self::Error(code) => format!("error:{code}"),
        }
    }
}

/// Snapshot of the direct-message diagnostics surface.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DmDiagnosticsSnapshot {
    pub stats: DmDiagnosticsStats,
    pub per_peer: BTreeMap<String, DmPeerDiagnostics>,
    pub subscriber_count: usize,
    pub subscriber_capacity: usize,
    /// Most recent strict durable send on this daemon with recipient and outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_durable_send: Option<DurableSendRecord>,
    /// Bounded per-recipient record of recent strict durable sends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub durable_sends: Vec<DurableSendRecord>,
    /// #336 phase 1: last durable (v2) ACK publish duration on this daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ack_publish_ms: Option<u64>,
}

/// Tracks connections and mappings for direct messaging.
///
/// This maintains the MachineId → AgentId reverse lookup needed to
/// identify message senders, since ant-quic only knows about MachineIds.
#[derive(Debug)]
pub struct DirectMessaging {
    /// Reverse mapping: MachineId → AgentId.
    /// Built from discovered agents.
    machine_to_agent: Arc<RwLock<HashMap<MachineId, AgentId>>>,

    /// Currently connected agents (AgentId → MachineId).
    connected_agents: Arc<RwLock<HashMap<AgentId, MachineId>>>,

    /// Per-subscriber queues for received direct messages.
    subscribers: Arc<Mutex<HashMap<u64, Arc<DirectSubscriberQueue>>>>,

    /// Monotonic id source for subscriber queues.
    next_subscriber_id: Arc<AtomicU64>,

    /// Queue capacity assigned to each subscriber.
    subscriber_capacity: usize,

    /// Global direct-message diagnostics counters.
    diagnostics: Arc<DirectDiagnosticsCounters>,

    /// Per-peer direct-message diagnostics state.
    peer_diagnostics: Arc<Mutex<HashMap<AgentId, DirectPeerDiagnosticsState>>>,

    /// #2467: legacy DM bus delivery-lane diagnostics (measure only).
    legacy_bus_delivery: crate::dm_legacy_bus_delivery::LegacyBusDeliveryTracker,

    /// Hot peer lifecycle table keyed by MachineId.
    lifecycle: Arc<Mutex<HashMap<MachineId, DirectLifecycleState>>>,

    /// X0X-0041: prefer-newest-connection broadcast.
    ///
    /// Fires whenever ant-quic emits a `Replaced` lifecycle event so DM retry
    /// loops can short-circuit the current attempt and target the new
    /// generation immediately. The payload is `(machine_id, new_generation)`.
    /// Late or absent subscribers do not block the producer.
    lifecycle_replaced_tx: broadcast::Sender<(MachineId, u64)>,

    /// Typing indicators from admitted peers (#2879). Nothing is retained for
    /// a subscriber that is not listening.
    typing_tx: broadcast::Sender<crate::typing::TypingIndicator>,

    /// Test hook for deterministic raw-QUIC ACK/Replaced race coverage.
    raw_quic_ack_race_test_hook: Arc<Mutex<Option<Arc<RawQuicAckRaceTestHook>>>>,

    /// Queue behind [`Self::recv`]. `x0xd` closes it at startup.
    pull_queue: DirectPullQueue,

    durable_sends: Mutex<VecDeque<DurableSendRecord>>,

    /// #336 phase 1: last durable ACK publish duration (receiver side).
    last_ack_publish_ms: Mutex<Option<u64>>,
}

#[cfg(test)]
pub(crate) struct PeerDiagnosticsLockGuard<'a>(
    #[allow(dead_code)] std::sync::MutexGuard<'a, HashMap<AgentId, DirectPeerDiagnosticsState>>,
);

/// #380 leaf-reverse-ACK: Direct/typed ACK hedge outcome record.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AckDirectHedgeOutcomeRecord {
    /// Direct hedge sent the envelope (gossip may or may not have too).
    Sent,
    /// Gossip failed but Direct carried the ACK — the save.
    SavedFailure,
    /// No Direct connection existed (or agent→machine mapping missing).
    SkippedOrNoDirect,
    /// Direct send failed after a live connection existed.
    Failed,
}

/// #1964: why the sender published a DM on the compatibility bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BusFallbackReason {
    /// The inbox publish succeeded but no ACK arrived within the delay.
    NoAckInTime,
    /// The inbox publish failed, so the bus was published at once.
    PrimaryPublishFailed,
}

/// #1964: why an ACK was also published on the compatibility bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AckBusHedgeReason {
    /// The DM being acknowledged arrived on the bus.
    ArrivedOnBus,
    /// No Direct path to the sender existed (or no Direct hedge is set).
    NoDirectPath,
    /// The Direct send failed or timed out.
    DirectFailed,
    /// The Direct send had not finished within the grace period.
    DirectSlow,
}

impl DirectMessaging {
    /// Create a new DirectMessaging instance.
    #[must_use]
    pub fn new() -> Self {
        Self::with_subscriber_capacity(DIRECT_SUBSCRIBER_BUFFER)
    }

    fn with_subscriber_capacity(subscriber_capacity: usize) -> Self {
        let subscriber_capacity = subscriber_capacity.max(1);
        // Each subscribe_direct() caller gets an independent queue. This
        // preserves fan-out semantics without tokio::sync::broadcast's global
        // lag/drop behaviour. If a subscriber fills its own queue, the oldest
        // buffered event in that subscriber queue is evicted and counted.
        // X0X-0041: prefer-newest-connection broadcast. Capacity sized for
        // bursty supersede churn during reconnect storms; lagging subscribers
        // recover via lifecycle table reread.
        let (lifecycle_replaced_tx, _) = broadcast::channel(LIFECYCLE_REPLACED_BROADCAST_CAPACITY);
        let (typing_tx, _) = broadcast::channel(crate::typing::TYPING_BROADCAST_CAPACITY);

        Self {
            machine_to_agent: Arc::new(RwLock::new(HashMap::new())),
            connected_agents: Arc::new(RwLock::new(HashMap::new())),
            subscribers: Arc::new(Mutex::new(HashMap::new())),
            next_subscriber_id: Arc::new(AtomicU64::new(1)),
            subscriber_capacity,
            diagnostics: Arc::new(DirectDiagnosticsCounters::default()),
            peer_diagnostics: Arc::new(Mutex::new(HashMap::new())),
            legacy_bus_delivery: crate::dm_legacy_bus_delivery::LegacyBusDeliveryTracker::default(),
            lifecycle: Arc::new(Mutex::new(HashMap::new())),
            lifecycle_replaced_tx,
            typing_tx,
            raw_quic_ack_race_test_hook: Arc::new(Mutex::new(None)),
            pull_queue: DirectPullQueue::new(subscriber_capacity, DIRECT_PULL_QUEUE_MAX_BYTES),
            durable_sends: Mutex::new(VecDeque::new()),
            last_ack_publish_ms: Mutex::new(None),
        }
    }

    /// Register a mapping from MachineId to AgentId.
    ///
    /// Called when an agent is discovered or connected.
    pub async fn register_agent(&self, agent_id: AgentId, machine_id: MachineId) {
        let mut map = self.machine_to_agent.write().await;
        map.insert(machine_id, agent_id);
        tracing::debug!(
            "Registered agent mapping: {:?} -> {:?}",
            machine_id,
            agent_id
        );
    }

    /// Look up AgentId from MachineId.
    pub async fn lookup_agent(&self, machine_id: &MachineId) -> Option<AgentId> {
        let map = self.machine_to_agent.read().await;
        map.get(machine_id).copied()
    }

    /// Non-blocking lookup of AgentId from MachineId. Returns `Err(())` when
    /// the map lock is currently held by a writer.
    pub(crate) fn try_lookup_agent(&self, machine_id: &MachineId) -> Result<Option<AgentId>, ()> {
        let map = self.machine_to_agent.try_read().map_err(|_| ())?;
        Ok(map.get(machine_id).copied())
    }

    #[cfg(test)]
    pub(crate) async fn write_lock_machine_to_agent_for_test(
        &self,
    ) -> tokio::sync::RwLockWriteGuard<'_, HashMap<MachineId, AgentId>> {
        self.machine_to_agent.write().await
    }

    #[cfg(test)]
    pub(crate) fn lock_peer_diagnostics_for_test(&self) -> PeerDiagnosticsLockGuard<'_> {
        PeerDiagnosticsLockGuard(
            self.peer_diagnostics
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Mark an agent as connected.
    pub async fn mark_connected(&self, agent_id: AgentId, machine_id: MachineId) {
        let _ = self
            .mark_connected_returning_new(agent_id, machine_id)
            .await;
    }

    /// Mark an agent as connected, returning `true` only when the agent was not
    /// already marked connected.
    pub(crate) async fn mark_connected_returning_new(
        &self,
        agent_id: AgentId,
        machine_id: MachineId,
    ) -> bool {
        self.register_agent(agent_id, machine_id).await;

        let mut connected = self.connected_agents.write().await;
        let newly_connected = connected.insert(agent_id, machine_id).is_none();
        drop(connected);
        self.record_lifecycle_established(machine_id, None);
        tracing::info!("Agent connected: {:?}", agent_id);
        newly_connected
    }

    /// Mark a raw-Direct sender connected — but only when the listener
    /// VERIFIED the sender's `AgentId→MachineId` binding (#898).
    ///
    /// The raw Direct payload's first 32 bytes are a sender-claimed
    /// `AgentId`. When that claim does not match the verified binding
    /// (`verified == false`), recording it would let any connected machine
    /// overwrite another agent's connected-machine entry, which
    /// `connect_to_agent` later copies into the discovery cache. An
    /// unverified claim therefore never marks connected or rebinds; the
    /// message content itself is still delivered, annotated unverified.
    /// Returns whether the sender was marked.
    pub async fn mark_raw_direct_sender_connected(
        &self,
        agent_id: AgentId,
        machine_id: MachineId,
        verified: bool,
    ) -> bool {
        if !verified {
            tracing::debug!(
                target: "x0x::direct",
                sender_prefix = %crate::network::hex_prefix(&agent_id.0, 4),
                machine_prefix = %crate::network::hex_prefix(&machine_id.0, 4),
                "unverified raw Direct sender claim: binding left unchanged (#898)"
            );
            return false;
        }
        self.mark_connected(agent_id, machine_id).await;
        true
    }

    /// Mark an agent as disconnected.
    pub async fn mark_disconnected(&self, agent_id: &AgentId) {
        let mut connected = self.connected_agents.write().await;
        connected.remove(agent_id);
        // NetworkEvent::PeerDisconnected carries no ant-quic lifecycle
        // generation. A delayed disconnect for a superseded old connection can
        // therefore arrive after a newer Established/Replaced event. Do not
        // write a lifecycle block here; generation-bearing Closed events are
        // the authoritative source for the send fast-fail table.
        tracing::info!("Agent disconnected: {:?}", agent_id);
    }

    /// Record an established lifecycle generation for a machine.
    pub fn record_lifecycle_established(&self, machine_id: MachineId, generation: Option<u64>) {
        self.update_lifecycle(machine_id, |state| {
            if let Some(generation) = generation {
                state.generation = Some(generation);
            }
            state.blocked_reason = None;
        });
    }

    /// Record that a newer generation replaced the old one.
    ///
    /// X0X-0041: this also broadcasts on the prefer-newest channel so DM retry
    /// loops mid-attempt can short-circuit and target the new generation.
    pub fn record_lifecycle_replaced(&self, machine_id: MachineId, new_generation: u64) {
        self.update_lifecycle(machine_id, |state| {
            state.generation = Some(new_generation);
            state.blocked_reason = None;
        });
        // Best-effort broadcast — slow / absent subscribers do not block the
        // producer. `send` returns Err only when there are zero receivers,
        // which is normal during steady state.
        let _ = self
            .lifecycle_replaced_tx
            .send((machine_id, new_generation));
    }

    /// X0X-0041: return the current active lifecycle generation for a peer,
    /// if known. The lifecycle table is updated from ant-quic
    /// `Established`/`Replaced` events; raw-DM uses this as a hint to detect
    /// connection supersede mid-send.
    #[must_use]
    pub fn current_generation(&self, machine_id: &MachineId) -> Option<u64> {
        match self.lifecycle.lock() {
            Ok(guard) => guard.get(machine_id).and_then(|state| state.generation),
            Err(e) => {
                tracing::error!("direct lifecycle registry poisoned: {e}");
                None
            }
        }
    }

    /// X0X-0041: subscribe to prefer-newest-connection events. The broadcast
    /// payload is `(machine_id, new_generation)` and fires synchronously with
    /// every [`Self::record_lifecycle_replaced`] call.
    #[must_use]
    pub fn subscribe_lifecycle_replaced(&self) -> broadcast::Receiver<(MachineId, u64)> {
        self.lifecycle_replaced_tx.subscribe()
    }

    /// Subscribe to typing indicators from admitted peers (#2879).
    ///
    /// These are never delivered through [`Self::subscribe`].
    #[must_use]
    pub fn subscribe_typing(&self) -> broadcast::Receiver<crate::typing::TypingIndicator> {
        self.typing_tx.subscribe()
    }

    pub(crate) fn publish_typing(&self, indicator: crate::typing::TypingIndicator) {
        // An error only means that nobody is subscribed.
        let _ = self.typing_tx.send(indicator);
    }

    #[doc(hidden)]
    pub fn set_raw_quic_ack_race_test_hook_for_testing(
        &self,
        hook: Option<Arc<RawQuicAckRaceTestHook>>,
    ) {
        match self.raw_quic_ack_race_test_hook.lock() {
            Ok(mut guard) => *guard = hook,
            Err(e) => tracing::error!("raw QUIC ACK race test hook poisoned: {e}"),
        }
    }

    pub(crate) fn raw_quic_ack_race_test_hook(&self) -> Option<Arc<RawQuicAckRaceTestHook>> {
        match self.raw_quic_ack_race_test_hook.lock() {
            Ok(guard) => guard.clone(),
            Err(e) => {
                tracing::error!("raw QUIC ACK race test hook poisoned: {e}");
                None
            }
        }
    }

    /// Record a closing/closed lifecycle state for a machine.
    pub fn record_lifecycle_blocked(
        &self,
        machine_id: MachineId,
        generation: Option<u64>,
        reason: impl Into<String>,
    ) {
        let reason = reason.into();
        self.update_lifecycle(machine_id, |state| {
            if let Some(generation) = generation {
                match state.generation {
                    Some(current) if current != generation => return,
                    Some(_) => {}
                    None => state.generation = Some(generation),
                }
            }
            state.blocked_reason = Some(reason);
        });
    }

    /// Returns the current lifecycle block reason for a machine, if any.
    #[must_use]
    pub fn lifecycle_block_reason(&self, machine_id: &MachineId) -> Option<String> {
        match self.lifecycle.lock() {
            Ok(guard) => guard
                .get(machine_id)
                .and_then(|state| state.blocked_reason.clone()),
            Err(e) => {
                tracing::error!("direct lifecycle registry poisoned: {e}");
                None
            }
        }
    }

    /// Check if an agent is currently connected.
    pub async fn is_connected(&self, agent_id: &AgentId) -> bool {
        let connected = self.connected_agents.read().await;
        connected.contains_key(agent_id)
    }

    /// Test seam (#1091): empty the agent↔machine resolution tables —
    /// the post-restart cold state for send-first resolution. Transport
    /// connections are untouched.
    #[doc(hidden)]
    pub async fn clear_resolution_for_testing(&self) {
        self.machine_to_agent.write().await.clear();
        self.connected_agents.write().await.clear();
    }

    /// Get the MachineId for a connected agent.
    pub async fn get_machine_id(&self, agent_id: &AgentId) -> Option<MachineId> {
        let connected = self.connected_agents.read().await;
        connected.get(agent_id).copied()
    }

    /// [`Self::get_machine_id`] without waiting for the registry lock, for
    /// synchronous admission seams (x0x #1150 r7b). `None`: the lock is
    /// held right now.
    pub(crate) fn try_machine_id(&self, agent_id: &AgentId) -> Option<Option<MachineId>> {
        self.connected_agents
            .try_read()
            .ok()
            .map(|connected| connected.get(agent_id).copied())
    }

    /// Get all currently connected agents.
    pub async fn connected_agents(&self) -> Vec<AgentId> {
        let connected = self.connected_agents.read().await;
        connected.keys().copied().collect()
    }

    /// Get a receiver for direct messages.
    pub fn subscribe(&self) -> DirectMessageReceiver {
        DirectMessageReceiver::new(
            Arc::clone(&self.subscribers),
            Arc::clone(&self.next_subscriber_id),
            self.subscriber_capacity,
        )
    }

    /// Current number of live direct-message subscribers.
    ///
    /// Used by diagnostics to distinguish "message dispatched to N SSE/WS
    /// consumers" from "no one is listening".
    pub fn subscriber_count(&self) -> usize {
        match self.subscribers.lock() {
            Ok(guard) => guard.len(),
            Err(e) => {
                tracing::error!("direct subscriber registry poisoned: {e}");
                0
            }
        }
    }

    fn collect_recent_outbound_dms(
        guard: &HashMap<AgentId, DirectPeerDiagnosticsState>,
        min_ts_ms: u64,
    ) -> HashMap<AgentId, u64> {
        guard
            .iter()
            .filter_map(|(&agent_id, peer)| {
                peer.last_user_dm_ms
                    .filter(|&ts| ts >= min_ts_ms)
                    .map(|ts| (agent_id, ts))
            })
            .collect()
    }

    pub(crate) fn recent_outbound_dm_agents(&self, min_ts_ms: u64) -> HashMap<AgentId, u64> {
        let Ok(guard) = self.peer_diagnostics.lock() else {
            return HashMap::new();
        };
        Self::collect_recent_outbound_dms(&guard, min_ts_ms)
    }

    pub(crate) fn try_recent_outbound_dm_agents(
        &self,
        min_ts_ms: u64,
    ) -> Option<HashMap<AgentId, u64>> {
        let guard = self.peer_diagnostics.try_lock().ok()?;
        Some(Self::collect_recent_outbound_dms(&guard, min_ts_ms))
    }

    /// Record that a logical outgoing DM was accepted for sending.
    pub(crate) fn record_outgoing_started(
        &self,
        agent_id: AgentId,
        avg_rtt_ms: Option<u32>,
        is_user_dm: bool,
    ) {
        self.diagnostics
            .outgoing_send_total
            .fetch_add(1, Ordering::Relaxed);
        let now_ms = now_unix_ms_lossy();
        self.with_peer_diagnostics(agent_id, |peer| {
            peer.last_send_at_ms = Some(now_ms);
            if is_user_dm {
                peer.last_user_dm_ms = Some(now_ms);
            }
            if let Some(rtt) = avg_rtt_ms.filter(|rtt| *rtt > 0) {
                peer.avg_rtt_ms = Some(rtt);
            }
        });
    }

    /// Record a user DM attempt refused before [`Self::record_outgoing_started`]
    /// runs, so the recipient still becomes a recent-DM reconnect candidate.
    /// Send counters are left untouched.
    pub(crate) fn record_outgoing_user_dm_attempt(&self, agent_id: AgentId) {
        let now_ms = now_unix_ms_lossy();
        self.with_peer_diagnostics(agent_id, |peer| {
            peer.last_user_dm_ms = Some(now_ms);
        });
    }

    /// Record a successful logical outgoing DM.
    pub(crate) fn record_outgoing_succeeded(&self, agent_id: AgentId, path: DmPath) {
        self.record_outgoing_succeeded_with_transport(agent_id, path, false);
    }

    /// Record a successful logical outgoing DM, classifying raw-QUIC sends
    /// over a transport-relayed connection (`TraversalMethod::Relay`, e.g.
    /// MASQUE) under `outgoing_path_relayed` and `preferred_path = "relayed"`.
    pub(crate) fn record_outgoing_succeeded_with_transport(
        &self,
        agent_id: AgentId,
        path: DmPath,
        transport_relayed: bool,
    ) {
        self.diagnostics
            .outgoing_send_succeeded
            .fetch_add(1, Ordering::Relaxed);
        let relayed_raw =
            transport_relayed && matches!(path, DmPath::RawQuic | DmPath::RawQuicAcked);
        let path_label = match path {
            DmPath::Loopback => {
                self.diagnostics
                    .outgoing_path_loopback
                    .fetch_add(1, Ordering::Relaxed);
                dm_path_label(path)
            }
            DmPath::RawQuic | DmPath::RawQuicAcked if relayed_raw => {
                self.diagnostics
                    .outgoing_path_relayed
                    .fetch_add(1, Ordering::Relaxed);
                "relayed"
            }
            DmPath::RawQuic | DmPath::RawQuicAcked => {
                self.diagnostics
                    .outgoing_path_raw_quic
                    .fetch_add(1, Ordering::Relaxed);
                dm_path_label(path)
            }
            DmPath::GossipInbox => {
                self.diagnostics
                    .outgoing_path_gossip_inbox
                    .fetch_add(1, Ordering::Relaxed);
                dm_path_label(path)
            }
            DmPath::Relayed { .. } => {
                self.diagnostics
                    .outgoing_path_relayed
                    .fetch_add(1, Ordering::Relaxed);
                dm_path_label(path)
            }
        };
        self.with_peer_diagnostics(agent_id, |peer| {
            peer.send_succeeded = peer.send_succeeded.saturating_add(1);
            peer.preferred_path = Some(path_label);
        });
    }

    /// Record a failed logical outgoing DM.
    pub(crate) fn record_outgoing_failed(&self, agent_id: AgentId) {
        self.diagnostics
            .outgoing_send_failed
            .fetch_add(1, Ordering::Relaxed);
        self.with_peer_diagnostics(agent_id, |peer| {
            peer.send_failed = peer.send_failed.saturating_add(1);
        });
    }

    /// Record a DM inbox decode failure.
    pub(crate) fn record_incoming_decode_failed(&self) {
        self.diagnostics
            .incoming_decode_failed
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a DM inbox signature failure.
    pub(crate) fn record_incoming_signature_failed(&self) {
        self.diagnostics
            .incoming_signature_failed
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a DM that was dropped because the sender is revoked.
    pub(crate) fn record_incoming_dropped_revoked(&self) {
        self.diagnostics
            .incoming_dropped_revoked
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record an unattested DM dropped because attribution overflowed for a
    /// sender that already holds a machine revocation, or because the
    /// stranger pin cap is full and that sender's revoked pair was dropped
    /// or could not be pinned.
    ///
    /// The caller also increments `incoming_dropped_revoked`. This count
    /// stays off `GET /diagnostics/dm`. The inbox emits a rate-limited
    /// warning for the same drop. The pin-cap warning does not claim that
    /// a revoked machine is still attributed.
    pub(crate) fn record_incoming_dropped_attribution_overflow(&self) {
        self.diagnostics
            .incoming_dropped_attribution_overflow
            .fetch_add(1, Ordering::Relaxed);
    }

    /// The internal overflow-refusal count. Not part of the diagnostics API.
    #[cfg(test)]
    pub(crate) fn incoming_dropped_attribution_overflow_for_test(&self) -> u64 {
        self.diagnostics
            .incoming_dropped_attribution_overflow
            .load(Ordering::Relaxed)
    }
    /// Record a DM dropped because the sender's cached cert has expired
    /// (issue #191 runtime expiry gate).
    pub(crate) fn record_incoming_dropped_expired(&self) {
        self.diagnostics
            .incoming_dropped_expired
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a DM trust-policy rejection.
    pub(crate) fn record_incoming_trust_rejected(&self, agent_id: AgentId) {
        self.diagnostics
            .incoming_trust_rejected
            .fetch_add(1, Ordering::Relaxed);
        self.with_peer_diagnostics(agent_id, |_| {});
    }

    /// Record a stranger DM silently dropped pre-decrypt by the rate limiter.
    pub(crate) fn record_incoming_stranger_rate_limited(&self) {
        self.diagnostics
            .incoming_stranger_rate_limited
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a non-trusted DM queued in `dm_requests.db`.
    pub(crate) fn record_incoming_queued_request(&self) {
        self.diagnostics
            .incoming_queued_requests
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a non-trusted DM dropped silently because the requests queue hit cap.
    pub(crate) fn record_incoming_queue_dropped_cap(&self) {
        self.diagnostics
            .incoming_queue_dropped_cap
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a typed-payload route hand-off dropped because the (bounded)
    /// route channel was full. These are best-effort, redundant gossip-DM
    /// fallback deliveries (group-public / KvStore-delta); dropping one is
    /// safe because the primary per-group/store pubsub path still delivers.
    /// A non-zero value here means a route consumer is lagging.
    pub(crate) fn record_incoming_typed_route_dropped(&self) {
        self.diagnostics
            .incoming_typed_route_dropped
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record an ACK publication in which every required route failed, or
    /// the job could not be scheduled. After the first-success hedge this
    /// is "ACK never left", not "one hedge was slow".
    /// #380 leaf-reverse-ACK: gossip-route outcome counters (split from the
    /// old combined `ack_publish_route_failed`; the legacy counter also
    /// moves on gossip failure for existing gates).
    pub(crate) fn record_ack_gossip_route_succeeded(&self) {
        self.diagnostics
            .ack_gossip_route_succeeded
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_ack_gossip_route_failed(&self) {
        self.diagnostics
            .ack_gossip_route_failed
            .fetch_add(1, Ordering::Relaxed);
        self.diagnostics
            .ack_publish_route_failed
            .fetch_add(1, Ordering::Relaxed);
    }

    /// #380 leaf-reverse-ACK: Direct hedge outcome counter.
    pub(crate) fn record_ack_direct_hedge(&self, outcome: AckDirectHedgeOutcomeRecord) {
        let counter = match outcome {
            AckDirectHedgeOutcomeRecord::Sent => &self.diagnostics.ack_direct_hedge_sent,
            AckDirectHedgeOutcomeRecord::SavedFailure => {
                &self.diagnostics.ack_direct_hedge_saved_failure
            }
            AckDirectHedgeOutcomeRecord::SkippedOrNoDirect => {
                &self.diagnostics.ack_direct_hedge_skipped
            }
            AckDirectHedgeOutcomeRecord::Failed => &self.diagnostics.ack_direct_hedge_failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// #1964: count one sender-side DM publish on the compatibility bus.
    pub(crate) fn record_bus_fallback_publish(&self, reason: BusFallbackReason) {
        let counter = match reason {
            BusFallbackReason::NoAckInTime => &self.diagnostics.bus_fallback_publish_no_ack,
            BusFallbackReason::PrimaryPublishFailed => {
                &self.diagnostics.bus_fallback_publish_primary_failed
            }
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// #1964: count one ACK publish on the compatibility bus, by reason.
    pub(crate) fn record_bus_ack_publish(&self, reason: AckBusHedgeReason) {
        let counter = match reason {
            AckBusHedgeReason::ArrivedOnBus => &self.diagnostics.bus_ack_publish_arrived_on_bus,
            AckBusHedgeReason::NoDirectPath => &self.diagnostics.bus_ack_publish_no_direct,
            AckBusHedgeReason::DirectFailed => &self.diagnostics.bus_ack_publish_direct_failed,
            AckBusHedgeReason::DirectSlow => &self.diagnostics.bus_ack_publish_direct_slow,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// #1964: count one durable ACK kept off the bus because Direct sent it.
    pub(crate) fn record_bus_ack_skipped_direct_sent(&self) {
        self.diagnostics
            .bus_ack_skipped_direct_sent
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_dm_bus_wire_observed(&self, kind: DmBusWireKind, bytes: u64) {
        let idx = kind as usize;
        self.diagnostics.dm_bus_wire_msgs[idx].fetch_add(1, Ordering::Relaxed);
        self.diagnostics.dm_bus_wire_bytes[idx].fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_dm_bus_local_sent(&self, kind: DmBusPayloadKind, bytes: u64) {
        let idx = kind as usize;
        self.diagnostics.dm_bus_sent_msgs[idx].fetch_add(1, Ordering::Relaxed);
        self.diagnostics.dm_bus_sent_bytes[idx].fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_dm_bus_local_received(&self, kind: DmBusPayloadKind, bytes: u64) {
        let idx = kind as usize;
        self.diagnostics.dm_bus_received_msgs[idx].fetch_add(1, Ordering::Relaxed);
        self.diagnostics.dm_bus_received_bytes[idx].fetch_add(bytes, Ordering::Relaxed);
    }

    /// #2467: record a payload copy addressed to this node on the inbox or
    /// legacy bus lane.
    pub(crate) fn observe_legacy_bus_lane_payload(
        &self,
        key: crate::dm::DedupeKey,
        lane: crate::dm_legacy_bus_delivery::DmArrivalLane,
        protocol_version: u16,
    ) {
        self.legacy_bus_delivery
            .observe_payload(key, lane, protocol_version);
    }

    /// #2467: record that the copy on lane completed this logical DM.
    pub(crate) fn record_legacy_bus_lane_completion(
        &self,
        key: crate::dm::DedupeKey,
        lane: crate::dm_legacy_bus_delivery::DmArrivalLane,
    ) {
        self.legacy_bus_delivery.record_completion(key, lane);
    }

    /// #2467: legacy DM bus delivery diagnostics for GET /diagnostics/dm.
    #[must_use]
    pub fn legacy_bus_delivery_snapshot(
        &self,
    ) -> crate::dm_legacy_bus_delivery::LegacyBusDeliverySnapshot {
        self.legacy_bus_delivery.snapshot()
    }

    #[cfg(test)]
    pub(crate) fn legacy_bus_delivery_tracker(
        &self,
    ) -> &crate::dm_legacy_bus_delivery::LegacyBusDeliveryTracker {
        &self.legacy_bus_delivery
    }

    #[must_use]
    pub(crate) fn dm_bus_payload_kinds_snapshot(&self) -> DmBusPayloadKindsSnapshot {
        let wire_observed = DmBusWireKind::ALL
            .into_iter()
            .map(|kind| {
                let idx = kind as usize;
                (
                    kind.as_str().to_string(),
                    DmBusKindCount {
                        msgs: self.diagnostics.dm_bus_wire_msgs[idx].load(Ordering::Relaxed),
                        bytes: self.diagnostics.dm_bus_wire_bytes[idx].load(Ordering::Relaxed),
                    },
                )
            })
            .collect();
        let local_sent = DmBusPayloadKind::ALL
            .into_iter()
            .map(|kind| {
                let idx = kind as usize;
                (
                    kind.as_str().to_string(),
                    DmBusKindCount {
                        msgs: self.diagnostics.dm_bus_sent_msgs[idx].load(Ordering::Relaxed),
                        bytes: self.diagnostics.dm_bus_sent_bytes[idx].load(Ordering::Relaxed),
                    },
                )
            })
            .collect();
        let local_received = DmBusPayloadKind::ALL
            .into_iter()
            .map(|kind| {
                let idx = kind as usize;
                (
                    kind.as_str().to_string(),
                    DmBusKindCount {
                        msgs: self.diagnostics.dm_bus_received_msgs[idx].load(Ordering::Relaxed),
                        bytes: self.diagnostics.dm_bus_received_bytes[idx].load(Ordering::Relaxed),
                    },
                )
            })
            .collect();
        DmBusPayloadKindsSnapshot {
            wire_observed,
            local_sent,
            local_received,
        }
    }

    pub(crate) fn record_ack_publish_route_failed(&self) {
        self.diagnostics
            .ack_publish_route_failed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_durable_send(
        &self,
        recipient: AgentId,
        outcome: DurableSendOutcome,
        stages: DurableSendStages,
        request_id: Option<[u8; 16]>,
    ) {
        let recipient_hex = hex::encode(recipient.as_bytes());
        let record = DurableSendRecord {
            recipient: recipient_hex.clone(),
            outcome: outcome.into_code(),
            stages,
            logical_id: None,
            request_id: request_id.map(hex::encode),
        };
        match self.durable_sends.lock() {
            Ok(mut guard) => {
                guard.retain(|entry| entry.recipient != recipient_hex);
                guard.push_back(record);
                while guard.len() > MAX_DURABLE_SEND_RECORDS {
                    guard.pop_front();
                }
            }
            Err(e) => {
                tracing::error!("durable send stage diagnostics poisoned: {e}");
            }
        }
    }

    /// #2378: name the logical id of the durable send recorded under
    /// `request_id`. The DM layer knows only the derived request id; the
    /// `/direct/send` route adds the id the caller can query receipts by.
    pub(crate) fn set_durable_send_logical_id(&self, request_id: &[u8; 16], logical_id: &str) {
        let request_id = hex::encode(request_id);
        match self.durable_sends.lock() {
            Ok(mut guard) => {
                if let Some(record) = guard
                    .iter_mut()
                    .rev()
                    .find(|record| record.request_id.as_deref() == Some(request_id.as_str()))
                {
                    record.logical_id = Some(logical_id.to_string());
                }
            }
            Err(e) => {
                tracing::error!("durable send stage diagnostics poisoned: {e}");
            }
        }
    }

    /// #2378: keep the ACK wait of a successful durable gossip-inbox send.
    pub(crate) fn record_gossip_ack_wait(&self, agent_id: AgentId, ack_wait_ms: u64) {
        self.with_peer_diagnostics(agent_id, |peer| peer.push_gossip_ack_ms(ack_wait_ms));
    }

    /// #336 phase 1: remember how long the last durable ACK publish took.
    pub(crate) fn record_ack_publish_ms(&self, ack_publish_ms: u64) {
        match self.last_ack_publish_ms.lock() {
            Ok(mut guard) => *guard = Some(ack_publish_ms),
            Err(e) => {
                tracing::error!("durable ACK publish diagnostics poisoned: {e}");
            }
        }
    }

    /// Snapshot direct-message diagnostics for API surfaces.
    #[must_use]
    pub fn diagnostics_snapshot(&self) -> DmDiagnosticsSnapshot {
        let stats = DmDiagnosticsStats {
            outgoing_send_total: self.diagnostics.outgoing_send_total.load(Ordering::Relaxed),
            outgoing_send_succeeded: self
                .diagnostics
                .outgoing_send_succeeded
                .load(Ordering::Relaxed),
            outgoing_send_failed: self
                .diagnostics
                .outgoing_send_failed
                .load(Ordering::Relaxed),
            outgoing_path_loopback: self
                .diagnostics
                .outgoing_path_loopback
                .load(Ordering::Relaxed),
            outgoing_path_raw_quic: self
                .diagnostics
                .outgoing_path_raw_quic
                .load(Ordering::Relaxed),
            outgoing_path_gossip_inbox: self
                .diagnostics
                .outgoing_path_gossip_inbox
                .load(Ordering::Relaxed),
            outgoing_path_relayed: self
                .diagnostics
                .outgoing_path_relayed
                .load(Ordering::Relaxed),
            incoming_envelopes_total: self
                .diagnostics
                .incoming_envelopes_total
                .load(Ordering::Relaxed),
            incoming_decode_failed: self
                .diagnostics
                .incoming_decode_failed
                .load(Ordering::Relaxed),
            incoming_signature_failed: self
                .diagnostics
                .incoming_signature_failed
                .load(Ordering::Relaxed),
            incoming_trust_rejected: self
                .diagnostics
                .incoming_trust_rejected
                .load(Ordering::Relaxed),
            incoming_stranger_rate_limited: self
                .diagnostics
                .incoming_stranger_rate_limited
                .load(Ordering::Relaxed),
            incoming_queued_requests: self
                .diagnostics
                .incoming_queued_requests
                .load(Ordering::Relaxed),
            incoming_queue_dropped_cap: self
                .diagnostics
                .incoming_queue_dropped_cap
                .load(Ordering::Relaxed),
            incoming_dropped_revoked: self
                .diagnostics
                .incoming_dropped_revoked
                .load(Ordering::Relaxed),
            incoming_dropped_expired: self
                .diagnostics
                .incoming_dropped_expired
                .load(Ordering::Relaxed),
            incoming_typed_route_dropped: self
                .diagnostics
                .incoming_typed_route_dropped
                .load(Ordering::Relaxed),
            ack_publish_route_failed: self
                .diagnostics
                .ack_publish_route_failed
                .load(Ordering::Relaxed),
            ack_gossip_route_succeeded: self
                .diagnostics
                .ack_gossip_route_succeeded
                .load(Ordering::Relaxed),
            ack_gossip_route_failed: self
                .diagnostics
                .ack_gossip_route_failed
                .load(Ordering::Relaxed),
            ack_direct_hedge_sent: self
                .diagnostics
                .ack_direct_hedge_sent
                .load(Ordering::Relaxed),
            ack_direct_hedge_saved_failure: self
                .diagnostics
                .ack_direct_hedge_saved_failure
                .load(Ordering::Relaxed),
            ack_direct_hedge_skipped: self
                .diagnostics
                .ack_direct_hedge_skipped
                .load(Ordering::Relaxed),
            ack_direct_hedge_failed: self
                .diagnostics
                .ack_direct_hedge_failed
                .load(Ordering::Relaxed),
            bus_fallback_publish_no_ack: self
                .diagnostics
                .bus_fallback_publish_no_ack
                .load(Ordering::Relaxed),
            bus_fallback_publish_primary_failed: self
                .diagnostics
                .bus_fallback_publish_primary_failed
                .load(Ordering::Relaxed),
            bus_ack_publish_arrived_on_bus: self
                .diagnostics
                .bus_ack_publish_arrived_on_bus
                .load(Ordering::Relaxed),
            bus_ack_publish_no_direct: self
                .diagnostics
                .bus_ack_publish_no_direct
                .load(Ordering::Relaxed),
            bus_ack_publish_direct_failed: self
                .diagnostics
                .bus_ack_publish_direct_failed
                .load(Ordering::Relaxed),
            bus_ack_publish_direct_slow: self
                .diagnostics
                .bus_ack_publish_direct_slow
                .load(Ordering::Relaxed),
            bus_ack_skipped_direct_sent: self
                .diagnostics
                .bus_ack_skipped_direct_sent
                .load(Ordering::Relaxed),
            incoming_delivered_to_subscribe: self
                .diagnostics
                .incoming_delivered_to_subscribe
                .load(Ordering::Relaxed),
            subscriber_channel_lagged: self
                .diagnostics
                .subscriber_channel_lagged
                .load(Ordering::Relaxed),
            subscriber_events_evicted: self
                .diagnostics
                .subscriber_events_evicted
                .load(Ordering::Relaxed),
            subscriber_channel_closed: self
                .diagnostics
                .subscriber_channel_closed
                .load(Ordering::Relaxed),
        };

        let now_ms = now_unix_ms_lossy();
        let per_peer = match self.peer_diagnostics.lock() {
            Ok(guard) => guard
                .iter()
                .map(|(agent_id, peer)| {
                    (
                        hex::encode(agent_id.as_bytes()),
                        DmPeerDiagnostics {
                            avg_rtt_ms: peer.avg_rtt_ms,
                            last_send_ms_ago: peer
                                .last_send_at_ms
                                .map(|ts| now_ms.saturating_sub(ts)),
                            last_recv_ms_ago: peer
                                .last_recv_at_ms
                                .map(|ts| now_ms.saturating_sub(ts)),
                            send_succeeded: peer.send_succeeded,
                            send_failed: peer.send_failed,
                            recv_count: peer.recv_count,
                            preferred_path: peer.preferred_path.unwrap_or("unknown").to_string(),
                            observed_origin: peer.observed_origin.clone(),
                            gossip_ack_ms_recent: peer
                                .gossip_ack_ms_recent
                                .iter()
                                .copied()
                                .collect(),
                            gossip_ack_ms_p95: peer.gossip_ack_ms_p95(),
                        },
                    )
                })
                .collect(),
            Err(e) => {
                tracing::error!("direct peer diagnostics registry poisoned: {e}");
                BTreeMap::new()
            }
        };

        let (durable_sends, last_durable_send) = match self.durable_sends.lock() {
            Ok(guard) => {
                let list: Vec<DurableSendRecord> = guard.iter().cloned().collect();
                let last = list.last().cloned();
                (list, last)
            }
            Err(e) => {
                tracing::error!("durable send stage diagnostics poisoned: {e}");
                (Vec::new(), None)
            }
        };
        let last_ack_publish_ms = match self.last_ack_publish_ms.lock() {
            Ok(guard) => *guard,
            Err(e) => {
                tracing::error!("durable ACK publish diagnostics poisoned: {e}");
                None
            }
        };

        DmDiagnosticsSnapshot {
            stats,
            per_peer,
            subscriber_count: self.subscriber_count(),
            subscriber_capacity: self.subscriber_capacity,
            last_durable_send,
            durable_sends,
            last_ack_publish_ms,
        }
    }

    /// Enqueue a local loopback direct message through the normal delivery path.
    ///
    /// This is used when an agent sends a DM to its own [`AgentId`]. It avoids
    /// creating an impossible QUIC self-connection while preserving the same
    /// subscriber and pull-API fan-out semantics as a remote direct message.
    pub(crate) async fn handle_loopback(
        &self,
        machine_id: MachineId,
        agent_id: AgentId,
        payload: Vec<u8>,
    ) -> u64 {
        self.handle_incoming(
            machine_id,
            agent_id,
            payload,
            true,
            Some(TrustDecision::Accept),
            // Loopback never carries a transport observation (issue #120).
            None,
        )
        .await
    }

    /// Process an incoming direct message from the network.
    ///
    /// Called by the network layer when a direct message is received.
    /// The `verified` and `trust_decision` fields are populated by the
    /// caller based on the identity discovery cache and contact store.
    ///
    /// `observed_origin` (issue #120) is the opt-in coarsened origin token
    /// captured by the point-to-point raw-QUIC listener when the daemon has
    /// enabled `observed_prefix_enabled`; every other delivery path
    /// (gossip-inbox, relay-injected, loopback) passes `None`, and a `None`
    /// never erases a previously captured token in the per-peer diagnostics.
    ///
    /// Returns the number of subscribers that successfully received the
    /// message. Slow subscribers keep their streams open, but when a queue
    /// is full the oldest event in that subscriber's queue is evicted and
    /// counted in [`DmDiagnosticsStats`].
    pub async fn handle_incoming(
        &self,
        machine_id: MachineId,
        sender_agent_id: AgentId,
        payload: Vec<u8>,
        verified: bool,
        trust_decision: Option<TrustDecision>,
        observed_origin: Option<ObservedOrigin>,
    ) -> u64 {
        self.handle_incoming_classified(
            machine_id,
            sender_agent_id,
            payload,
            verified,
            trust_decision,
            observed_origin,
            None,
            None,
            false,
        )
        .await
    }

    /// Process an incoming direct message with optional `request_id` (32 hex),
    /// durable history `msg_id` (64 hex), and `stranger_file_offer`
    /// classification attached to the delivered event.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_incoming_classified(
        &self,
        machine_id: MachineId,
        sender_agent_id: AgentId,
        payload: Vec<u8>,
        verified: bool,
        trust_decision: Option<TrustDecision>,
        observed_origin: Option<ObservedOrigin>,
        request_id: Option<String>,
        msg_id: Option<String>,
        stranger_file_offer: bool,
    ) -> u64 {
        // N12: a sender the trust policy REJECTS (an explicitly blocked
        // contact, or a machine that fails the contact's pin) is delivered
        // to NO consumer. Every raw-prefix consumer reads this bus - SSE
        // `/direct/events`, the WS tap and the background file/welcome/
        // join-result/control/catch-up/bootstrap/meta listeners - and the
        // typed-route gate already refuses exactly these two decisions;
        // the generic fallback must not be the hole that re-admits them.
        if matches!(
            trust_decision,
            Some(TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch)
        ) {
            self.record_incoming_trust_rejected(sender_agent_id);
            tracing::debug!(
                target: "x0x::direct",
                sender = %crate::logging::LogAgentId::from(&sender_agent_id),
                "raw direct frame from a trust-rejected sender dropped before any consumer"
            );
            return 0;
        }
        self.diagnostics
            .incoming_envelopes_total
            .fetch_add(1, Ordering::Relaxed);
        let now_ms = now_unix_ms_lossy();
        self.with_peer_diagnostics(sender_agent_id, |peer| {
            peer.last_recv_at_ms = Some(now_ms);
            peer.recv_count = peer.recv_count.saturating_add(1);
            if observed_origin.is_some() {
                peer.observed_origin = observed_origin.clone();
            }
        });

        let mut msg = DirectMessage::new_verified(
            sender_agent_id,
            machine_id,
            payload,
            verified,
            trust_decision,
        )
        .with_ids(request_id, msg_id);
        msg.observed_origin = observed_origin;
        msg.stranger_file_offer = stranger_file_offer;

        let subscribers = self.subscriber_snapshot();
        let mut delivered = 0_u64;
        let mut remove_ids = Vec::new();
        for (id, queue) in subscribers {
            match queue.push_drop_oldest(msg.clone()) {
                DirectSubscriberPush::Delivered => {
                    delivered = delivered.saturating_add(1);
                }
                DirectSubscriberPush::DeliveredWithEviction => {
                    self.diagnostics
                        .subscriber_channel_lagged
                        .fetch_add(1, Ordering::Relaxed);
                    self.diagnostics
                        .subscriber_events_evicted
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        subscriber_id = id,
                        capacity = self.subscriber_capacity,
                        "direct subscriber queue full; evicted oldest buffered event"
                    );
                    delivered = delivered.saturating_add(1);
                }
                DirectSubscriberPush::Closed => {
                    self.diagnostics
                        .subscriber_channel_closed
                        .fetch_add(1, Ordering::Relaxed);
                    remove_ids.push(id);
                }
            }
        }
        if delivered > 0 {
            self.diagnostics
                .incoming_delivered_to_subscribe
                .fetch_add(1, Ordering::Relaxed);
        }
        if !remove_ids.is_empty() {
            self.remove_subscribers(&remove_ids);
        }

        // The push never waits. Back-pressure here would stall
        // `start_direct_listener` and, through it, ant-quic's reader tasks.
        self.pull_queue.push_drop_oldest(msg);

        delivered
    }

    fn update_lifecycle(
        &self,
        machine_id: MachineId,
        update: impl FnOnce(&mut DirectLifecycleState),
    ) {
        match self.lifecycle.lock() {
            Ok(mut guard) => {
                let state = guard.entry(machine_id).or_default();
                state.last_updated_at_ms = Some(now_unix_ms_lossy());
                update(state);
                if guard.len() > DIRECT_DIAGNOSTICS_MIN_RETAIN {
                    if let Some(connected) = self.connected_machine_snapshot() {
                        Self::prune_lifecycle_locked(&mut guard, &connected);
                    }
                }
            }
            Err(e) => tracing::error!("direct lifecycle registry poisoned: {e}"),
        }
    }

    fn with_peer_diagnostics(
        &self,
        agent_id: AgentId,
        update: impl FnOnce(&mut DirectPeerDiagnosticsState),
    ) {
        match self.peer_diagnostics.lock() {
            Ok(mut guard) => {
                let peer = guard.entry(agent_id).or_default();
                update(peer);
                if guard.len() > DIRECT_DIAGNOSTICS_MIN_RETAIN {
                    if let Some(connected) = self.connected_agent_snapshot() {
                        Self::prune_peer_diagnostics_locked(&mut guard, &connected);
                    }
                }
            }
            Err(e) => tracing::error!("direct peer diagnostics registry poisoned: {e}"),
        }
    }

    fn connected_agent_snapshot(&self) -> Option<HashSet<AgentId>> {
        match self.connected_agents.try_read() {
            Ok(guard) => Some(guard.keys().copied().collect()),
            Err(_) => None,
        }
    }

    fn connected_machine_snapshot(&self) -> Option<HashSet<MachineId>> {
        match self.connected_agents.try_read() {
            Ok(guard) => Some(guard.values().copied().collect()),
            Err(_) => None,
        }
    }

    fn prune_peer_diagnostics_locked(
        guard: &mut HashMap<AgentId, DirectPeerDiagnosticsState>,
        connected: &HashSet<AgentId>,
    ) {
        let limit = direct_diagnostics_retain_limit(connected.len());
        if guard.len() <= limit {
            return;
        }

        let now = now_unix_ms_lossy();
        guard.retain(|agent_id, state| {
            connected.contains(agent_id)
                || state
                    .last_activity_ms()
                    .is_some_and(|last| now.saturating_sub(last) <= DIRECT_DIAGNOSTICS_IDLE_TTL_MS)
        });

        if guard.len() <= limit {
            return;
        }
        let mut idle: Vec<(AgentId, u64)> = guard
            .iter()
            .filter(|(agent_id, _)| !connected.contains(agent_id))
            .map(|(agent_id, state)| (*agent_id, state.last_activity_ms().unwrap_or(0)))
            .collect();
        idle.sort_by_key(|(_, last)| *last);
        let remove_count = guard.len().saturating_sub(limit).min(idle.len());
        for (agent_id, _) in idle.into_iter().take(remove_count) {
            guard.remove(&agent_id);
        }
    }

    fn prune_lifecycle_locked(
        guard: &mut HashMap<MachineId, DirectLifecycleState>,
        connected: &HashSet<MachineId>,
    ) {
        let limit = direct_diagnostics_retain_limit(connected.len());
        if guard.len() <= limit {
            return;
        }

        let now = now_unix_ms_lossy();
        guard.retain(|machine_id, state| {
            connected.contains(machine_id)
                || state
                    .last_updated_at_ms
                    .is_some_and(|last| now.saturating_sub(last) <= DIRECT_DIAGNOSTICS_IDLE_TTL_MS)
        });

        if guard.len() <= limit {
            return;
        }
        let mut idle: Vec<(MachineId, u64)> = guard
            .iter()
            .filter(|(machine_id, _)| !connected.contains(machine_id))
            .map(|(machine_id, state)| (*machine_id, state.last_updated_at_ms.unwrap_or(0)))
            .collect();
        idle.sort_by_key(|(_, last)| *last);
        let remove_count = guard.len().saturating_sub(limit).min(idle.len());
        for (machine_id, _) in idle.into_iter().take(remove_count) {
            guard.remove(&machine_id);
        }
    }

    fn subscriber_snapshot(&self) -> Vec<(u64, Arc<DirectSubscriberQueue>)> {
        match self.subscribers.lock() {
            Ok(guard) => guard.iter().map(|(id, tx)| (*id, tx.clone())).collect(),
            Err(e) => {
                tracing::error!("direct subscriber registry poisoned: {e}");
                Vec::new()
            }
        }
    }

    fn remove_subscribers(&self, ids: &[u64]) {
        match self.subscribers.lock() {
            Ok(mut guard) => {
                for id in ids {
                    guard.remove(id);
                }
            }
            Err(e) => tracing::error!("direct subscriber registry poisoned: {e}"),
        }
    }

    /// Receive the next direct message (blocking).
    ///
    /// The queue holds at most [`DIRECT_PULL_QUEUE_MAX_BYTES`]; a caller that
    /// falls behind loses the oldest messages. Returns `None` once the queue is
    /// closed, as it is inside `x0xd`.
    pub async fn recv(&self) -> Option<DirectMessage> {
        self.pull_queue.recv().await
    }

    /// Close the pull queue and free what it holds. Later messages are not
    /// queued and [`Self::recv`] returns `None`. Subscribers are unaffected.
    pub(crate) fn close_pull_queue(&self) {
        self.pull_queue.close();
    }

    /// Messages and bytes held by the pull queue.
    #[cfg(test)]
    pub(crate) fn pull_queue_usage_for_test(&self) -> (usize, usize) {
        let state = self.pull_queue.state();
        (state.messages.len(), state.bytes)
    }

    /// Encode a direct message for transmission.
    ///
    /// Format: `[0x10][sender_agent_id: 32 bytes][payload]`
    pub fn encode_message(sender_agent_id: &AgentId, payload: &[u8]) -> NetworkResult<Vec<u8>> {
        if payload.len() > MAX_DIRECT_QUIC_PAYLOAD_BYTES {
            return Err(NetworkError::PayloadTooLarge {
                size: payload.len(),
                max: MAX_DIRECT_QUIC_PAYLOAD_BYTES,
            });
        }

        let mut buf = Vec::with_capacity(1 + 32 + payload.len());
        buf.push(DIRECT_MESSAGE_STREAM_TYPE);
        buf.extend_from_slice(&sender_agent_id.0);
        buf.extend_from_slice(payload);
        Ok(buf)
    }

    /// Decode a direct message from the wire.
    ///
    /// Returns (sender_agent_id, payload) on success.
    pub fn decode_message(data: &[u8]) -> NetworkResult<(AgentId, Vec<u8>)> {
        // Minimum size: 1 (type) + 32 (agent_id) = 33 bytes
        if data.len() < 33 {
            return Err(NetworkError::InvalidMessage(
                "Direct message too short".to_string(),
            ));
        }

        if data[0] != DIRECT_MESSAGE_STREAM_TYPE {
            return Err(NetworkError::InvalidMessage(format!(
                "Invalid stream type byte: expected {}, got {}",
                DIRECT_MESSAGE_STREAM_TYPE, data[0]
            )));
        }

        let mut agent_id_bytes = [0u8; 32];
        agent_id_bytes.copy_from_slice(&data[1..33]);
        let sender = AgentId(agent_id_bytes);

        let payload = data[33..].to_vec();

        Ok((sender, payload))
    }
}

impl Default for DirectMessaging {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WHY: #2378 a lost `/direct/send` id must be recoverable from
    /// `/diagnostics/dm`; the route names the logical id after the DM layer
    /// recorded the request id.
    #[test]
    fn issue2378_durable_send_record_exports_logical_and_request_id() {
        let dm = DirectMessaging::new();
        let recipient = AgentId([0x45; 32]);
        let request_id = [0xab; 16];
        dm.record_durable_send(
            recipient,
            DurableSendOutcome::Timeout(TimeoutReason::AckTimeout),
            DurableSendStages::default(),
            Some(request_id),
        );
        dm.set_durable_send_logical_id(&[0xcd; 16], "auto:other");
        let before = dm.diagnostics_snapshot();
        let record = before.last_durable_send.expect("recorded");
        assert_eq!(record.request_id, Some(hex::encode(request_id)));
        assert_eq!(record.logical_id, None, "another request id is not named");
        assert!(record.to_export_json().get("logical_id").is_none());

        dm.set_durable_send_logical_id(&request_id, "auto:1234");
        let record = dm
            .diagnostics_snapshot()
            .last_durable_send
            .expect("recorded");
        let json = record.to_export_json();
        assert_eq!(json["logical_id"], "auto:1234");
        assert_eq!(json["request_id"], hex::encode(request_id));
        assert_eq!(json["outcome"], "timeout:ack_timeout");
        let serialized = serde_json::to_value(&record).expect("serialize");
        assert_eq!(serialized["logical_id"], "auto:1234");
        assert_eq!(serialized["request_id"], hex::encode(request_id));

        let anonymous = DurableSendRecord {
            logical_id: None,
            request_id: None,
            ..record
        };
        let serialized = serde_json::to_value(&anonymous).expect("serialize");
        assert!(serialized.get("logical_id").is_none());
        assert!(serialized.get("request_id").is_none());
    }

    /// WHY: #2378 the gossip ACK samples are bounded telemetry: 16 per
    /// peer, a nearest-rank p95, and nothing exported before the first one.
    #[test]
    fn issue2378_gossip_ack_samples_are_bounded_with_p95() {
        let dm = DirectMessaging::new();
        let peer = AgentId([0x46; 32]);
        let peer_hex = hex::encode(peer.as_bytes());
        dm.record_outgoing_started(peer, None, true);
        let cold = dm.diagnostics_snapshot();
        let cold_peer = cold.per_peer.get(&peer_hex).expect("peer entry");
        assert!(cold_peer.gossip_ack_ms_recent.is_empty());
        assert_eq!(cold_peer.gossip_ack_ms_p95, None);
        let cold_json = serde_json::to_value(cold_peer).expect("serialize");
        assert!(cold_json.get("gossip_ack_ms_recent").is_none());
        assert!(cold_json.get("gossip_ack_ms_p95").is_none());

        dm.record_gossip_ack_wait(peer, 700);
        let one = dm.diagnostics_snapshot();
        let one_peer = one.per_peer.get(&peer_hex).expect("peer entry");
        assert_eq!(one_peer.gossip_ack_ms_recent, vec![700]);
        assert_eq!(one_peer.gossip_ack_ms_p95, Some(700));

        for ms in 1..=20 {
            dm.record_gossip_ack_wait(peer, ms * 100);
        }
        let snap = dm.diagnostics_snapshot();
        let entry = snap.per_peer.get(&peer_hex).expect("peer entry");
        assert_eq!(entry.gossip_ack_ms_recent.len(), GOSSIP_ACK_SAMPLES);
        assert_eq!(
            entry.gossip_ack_ms_recent,
            (5..=20).map(|ms| ms * 100).collect::<Vec<u64>>(),
            "the oldest samples fall out first"
        );
        assert_eq!(entry.gossip_ack_ms_p95, Some(2_000));

        let mut twenty = DirectPeerDiagnosticsState::default();
        for ms in 1..=20 {
            twenty.gossip_ack_ms_recent.push_back(ms);
        }
        assert_eq!(twenty.gossip_ack_ms_p95(), Some(19));
    }

    #[test]
    fn diagnostics_snapshot_includes_last_durable_send_stages() {
        let dm = DirectMessaging::new();
        let recipient = AgentId([0x44; 32]);
        let stages = DurableSendStages {
            strict_gate_ms: 10,
            publish_ms: 20,
            ack_wait_ms: 30,
            elapsed_ms: 60,
        };
        dm.record_durable_send(recipient, DurableSendOutcome::Ok, stages, None);
        dm.record_ack_publish_ms(7);
        let snap = dm.diagnostics_snapshot();
        let expected = DurableSendRecord {
            recipient: hex::encode(recipient.as_bytes()),
            outcome: "ok".to_string(),
            stages,
            logical_id: None,
            request_id: None,
        };
        assert_eq!(snap.last_durable_send, Some(expected.clone()));
        assert_eq!(snap.durable_sends, vec![expected]);
        assert_eq!(snap.last_ack_publish_ms, Some(7));
        assert_eq!(snap.stats.ack_publish_route_failed, 0);
        assert_eq!(
            snap.last_durable_send
                .expect("recorded")
                .stages
                .budget_stage(),
            "ack_wait_ms"
        );

        dm.record_ack_publish_route_failed();
        let failed = dm.diagnostics_snapshot();
        assert_eq!(failed.stats.ack_publish_route_failed, 1);
        assert_eq!(
            failed.last_ack_publish_ms,
            Some(7),
            "route-failed must not clear last_ack_publish_ms; gates compare the two"
        );
    }

    #[test]
    fn per_recipient_durable_send_records_stay_bounded_and_separate_refusals() {
        let dm = DirectMessaging::new();
        let total = MAX_DURABLE_SEND_RECORDS + 8;
        for i in 0..total {
            let mut id = [0u8; 32];
            id[0] = u8::try_from(i).expect("index fits u8");
            let stages = DurableSendStages {
                strict_gate_ms: i as u64,
                publish_ms: 10,
                ack_wait_ms: 20,
                elapsed_ms: i as u64 + 30,
            };
            let outcome = if i % 2 == 0 {
                DurableSendOutcome::Timeout(TimeoutReason::NoLivePath)
            } else {
                DurableSendOutcome::Ok
            };
            dm.record_durable_send(AgentId(id), outcome, stages, None);
        }

        let snap = dm.diagnostics_snapshot();
        assert_eq!(snap.durable_sends.len(), MAX_DURABLE_SEND_RECORDS);
        let first_retained = {
            let mut id = [0u8; 32];
            id[0] = 8;
            hex::encode(id)
        };
        let newest = {
            let mut id = [0u8; 32];
            id[0] = u8::try_from(total - 1).expect("index fits u8");
            hex::encode(id)
        };
        assert_eq!(
            snap.durable_sends.first().unwrap().recipient,
            first_retained
        );
        assert_eq!(snap.durable_sends.last().unwrap().recipient, newest);
        assert_eq!(snap.last_durable_send.as_ref().unwrap().recipient, newest);
        assert_eq!(snap.last_durable_send.as_ref().unwrap().outcome, "ok");

        let mut refused_id = [0u8; 32];
        refused_id[0] = 10;
        let refused_stages = DurableSendStages {
            strict_gate_ms: 3001,
            publish_ms: 0,
            ack_wait_ms: 0,
            elapsed_ms: 3001,
        };
        dm.record_durable_send(
            AgentId(refused_id),
            DurableSendOutcome::Refused("409:recipient_ack_semantics_unavailable"),
            refused_stages,
            None,
        );
        let after = dm.diagnostics_snapshot();
        assert_eq!(after.durable_sends.len(), MAX_DURABLE_SEND_RECORDS);
        let refused_hex = hex::encode(refused_id);
        assert_eq!(
            after
                .durable_sends
                .iter()
                .filter(|r| r.recipient == refused_hex)
                .count(),
            1
        );
        let last = after.last_durable_send.expect("last recorded");
        assert_eq!(last.recipient, refused_hex);
        assert_eq!(
            last.outcome,
            "refusal:409:recipient_ack_semantics_unavailable"
        );
        assert_eq!(last.stages, refused_stages);
        assert_eq!(
            last.to_export_json()["outcome"],
            "refusal:409:recipient_ack_semantics_unavailable"
        );
        assert_eq!(last.to_export_json()["recipient"], refused_hex);
    }

    #[test]
    fn dm_payload_digest_is_stable_and_short() {
        let payload = b"hello world".to_vec();
        let digest = dm_payload_digest_hex(&payload);
        assert_eq!(digest.len(), 16);
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(dm_payload_digest_hex(&payload), digest);

        let other = dm_payload_digest_hex(b"different");
        assert_ne!(other, digest);
    }

    #[test]
    fn inbound_peer_revoked_fails_closed_for_agent_or_machine() {
        // Issue #179: the direct-path gate must drop a DM whose sender agent
        // OR originating machine is revoked (mirrors EP3 + the relay gate).
        // Self-revocations verify from the record alone (issuer == subject),
        // so no certificate is needed.
        use crate::identity::{AgentKeypair, MachineKeypair};
        use crate::revocation::{RevocationRecord, RevocationSet, RevokedSubject};

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let revoked_agent = AgentKeypair::generate().unwrap();
        let revoked_machine = MachineKeypair::generate().unwrap();
        let clean_agent = AgentId([7u8; 32]);
        let clean_machine = MachineId([8u8; 32]);

        let mut set = RevocationSet::new();
        set.verify_and_insert(
            RevocationRecord::sign(
                RevokedSubject::Agent(revoked_agent.agent_id()),
                revoked_agent.public_key(),
                revoked_agent.secret_key(),
                now,
                None,
            )
            .unwrap(),
            None,
        )
        .unwrap();
        set.verify_and_insert(
            RevocationRecord::sign(
                RevokedSubject::Machine(revoked_machine.machine_id()),
                revoked_machine.public_key(),
                revoked_machine.secret_key(),
                now,
                None,
            )
            .unwrap(),
            None,
        )
        .unwrap();

        // Revoked agent ⇒ drop regardless of machine.
        assert!(
            inbound_peer_revoked(&set, &revoked_agent.agent_id(), &clean_machine),
            "revoked agent must be dropped on the direct path"
        );
        // Revoked machine ⇒ drop regardless of agent.
        assert!(
            inbound_peer_revoked(&set, &clean_agent, &revoked_machine.machine_id()),
            "revoked machine must be dropped on the direct path"
        );
        // Neither revoked ⇒ allow.
        assert!(
            !inbound_peer_revoked(&set, &clean_agent, &clean_machine),
            "a clean (agent, machine) pair must not be dropped"
        );
    }

    #[test]
    fn treekem_refusal_probed_only_for_a_catchup_request_from_its_requester() {
        // #1657: the refusal answers a TreeKEM catch-up request alone, and
        // only when the request's claimed requester IS the authenticated
        // sender (review round 3: the transport arm now checks what the
        // serve checks). The probe needs message_type, group_id and
        // requester_agent_id only; unknown fields of the full request
        // shape are ignored.
        let requester = AgentId([9u8; 32]);
        let group_id = "aa".repeat(32);
        let request = serde_json::json!({
            "message_type": "treekem_catchup_request",
            "group_id": group_id,
            "requester_agent_id": hex::encode(requester.as_bytes()),
            "from_revision": 0,
            "from_treekem_epoch": 0,
            "current_state_hash": "",
            "missing_prev_state_hash": null,
            "limit": 1,
        })
        .to_string();

        assert_eq!(
            treekem_catchup_refusal_probe(request.as_bytes(), &requester)
                .expect("a catch-up request from its requester gets the probe"),
            group_id,
            "the probe returns the validated group id for the refusal"
        );

        // A request that names another requester gets no refusal: the
        // reply would echo an id the request chose, not the sender.
        let mismatched = serde_json::json!({
            "message_type": "treekem_catchup_request",
            "group_id": group_id,
            "requester_agent_id": "bb",
        })
        .to_string();
        assert!(
            treekem_catchup_refusal_probe(mismatched.as_bytes(), &requester).is_none(),
            "a request whose claimed requester is not the sender keeps the silent drop"
        );

        // A payload without the requester field is not the request shape.
        let no_requester = serde_json::json!({
            "message_type": "treekem_catchup_request",
            "group_id": group_id,
        })
        .to_string();
        assert!(
            treekem_catchup_refusal_probe(no_requester.as_bytes(), &requester).is_none(),
            "a payload without requester_agent_id is not the request shape"
        );

        // Anything that is not the request shape gets no refusal: another
        // catch-up frame, a non-JSON payload, and a JSON frame whose
        // message_type is not the request tag.
        let response = serde_json::json!({
            "message_type": "treekem_catchup_response",
            "group_id": group_id,
            "requester_agent_id": hex::encode(requester.as_bytes()),
        })
        .to_string();
        assert!(
            treekem_catchup_refusal_probe(response.as_bytes(), &requester).is_none(),
            "a catch-up response must not get the refusal"
        );
        assert!(
            treekem_catchup_refusal_probe(b"\x00\x01not json", &requester).is_none(),
            "a non-JSON payload must not get the refusal"
        );
        let other_type = serde_json::json!({
            "message_type": "treekem_catchup_refusal",
            "group_id": group_id,
            "requester_agent_id": hex::encode(requester.as_bytes()),
        })
        .to_string();
        assert!(
            treekem_catchup_refusal_probe(other_type.as_bytes(), &requester).is_none(),
            "a JSON frame that is not a catch-up request must not get the refusal"
        );

        // Review round 1, finding 1 + the Engineer ruling (29 Oct 22:14
        // GMT): only an exactly-64-hex group id is echoed. A non-hex,
        // short, or oversized value declines to the silent drop, so a
        // revoked device cannot make the listener hold request-sized
        // strings in the refusal backlog, and no id but the shape every
        // generator produces is ever named.
        for group_id in ["not hex!", "aa", &"g".repeat(129), &"ab".repeat(31)] {
            let malformed = serde_json::json!({
                "message_type": "treekem_catchup_request",
                "group_id": group_id,
                "requester_agent_id": hex::encode(requester.as_bytes()),
            })
            .to_string();
            assert!(
                treekem_catchup_refusal_probe(malformed.as_bytes(), &requester).is_none(),
                "a group id that is not exactly 64 hex ({group_id:.8}…) must not get the refusal"
            );
        }
    }

    #[test]
    fn treekem_refusal_reason_round_trips_and_unknown_is_refused() {
        // #1657: the two known reasons round-trip through their snake_case
        // wire tags. A tag this node does not know (#1604 G5) decodes to
        // Unknown — decoding never fails — and the wire-compat gate refuses
        // a refusal that holds it before any asker state changes.
        assert_eq!(
            serde_json::to_value(TreeKemCatchupRefusalReason::MachineRevoked).unwrap(),
            serde_json::json!("machine_revoked")
        );
        assert_eq!(
            serde_json::to_value(TreeKemCatchupRefusalReason::BindingRevoked).unwrap(),
            serde_json::json!("binding_revoked")
        );
        assert_eq!(
            serde_json::from_value::<TreeKemCatchupRefusalReason>(serde_json::json!(
                "machine_revoked"
            ),)
            .unwrap(),
            TreeKemCatchupRefusalReason::MachineRevoked
        );
        assert_eq!(
            serde_json::from_value::<TreeKemCatchupRefusalReason>(serde_json::json!(
                "binding_revoked"
            ),)
            .unwrap(),
            TreeKemCatchupRefusalReason::BindingRevoked
        );

        let future = serde_json::json!({
            "message_type": "treekem_catchup_refusal",
            "group_id": "aa",
            "requester_agent_id": "bb",
            "reason": "some_future_reason",
        })
        .to_string();
        let refusal = serde_json::from_slice::<TreeKemCatchupRefusal>(future.as_bytes())
            .expect("an unknown reason tag must decode, not fail");
        assert_eq!(refusal.reason, TreeKemCatchupRefusalReason::Unknown);

        let holding_unknown = TreeKemCatchupRefusal::new(
            "aa".to_string(),
            "bb".to_string(),
            TreeKemCatchupRefusalReason::Unknown,
        );
        assert!(
            crate::wire_compat::reject_unknown("TreeKemCatchupRefusal", holding_unknown).is_err(),
            "a refusal holding Unknown must be refused fail-closed"
        );
        // Review round 1 (test gap): Unknown never encodes, so it can
        // never be sent, signed or re-gossiped by this node.
        assert!(
            serde_json::to_vec(&TreeKemCatchupRefusal::new(
                "aa".to_string(),
                "bb".to_string(),
                TreeKemCatchupRefusalReason::Unknown
            ))
            .is_err(),
            "a refusal holding Unknown must not be serializable"
        );
    }

    #[test]
    fn treekem_refusal_dedupe_admits_once_per_machine_and_group_window() {
        // Engineer ruling (29 Oct 22:14 GMT): per-(machine, group) dedupe.
        // One answer stands for the window, a different group or machine
        // is answered independently, and an expired window answers again.
        let replies = TreeKemRefusalReplies::default();
        let machine = MachineId([3u8; 32]);
        let other_machine = MachineId([4u8; 32]);
        let group = "ab".repeat(32);
        let other_group = "cd".repeat(32);
        assert!(
            replies.admit(machine, &group),
            "the first refusal for a (machine, group) pair is admitted"
        );
        assert!(
            !replies.admit(machine, &group),
            "the same pair inside the window is deduped"
        );
        assert!(
            replies.admit(machine, &other_group),
            "another group of the same machine is admitted"
        );
        assert!(
            replies.admit(other_machine, &group),
            "another machine with the same group is admitted"
        );
        replies.expire_for_test(machine, &group);
        assert!(
            replies.admit(machine, &group),
            "an expired window admits the pair again"
        );
        // A group id that is not exactly 64 hex is never admitted — the
        // dedupe holds the same shape rule as the probe.
        assert!(
            !replies.admit(machine, "not hex!"),
            "a malformed group id is never admitted"
        );
    }

    #[test]
    fn treekem_refusal_dedupe_holds_at_capacity() {
        // Codex rc3 P2: at the bound the window must keep deduping a
        // recorded pair — neither a full clear nor a fresh-entry drop
        // may re-admit an immediate repeat. New pairs are suppressed
        // until rows expire, and one expiry frees the window again.
        let replies = TreeKemRefusalReplies::default();
        let machine = MachineId([5u8; 32]);
        for i in 0..TREEKEM_REFUSAL_DEDUPE_CAP {
            let group = format!("{i:064x}");
            assert!(replies.admit(machine, &group), "pair {i} fills the window");
        }
        let recorded = format!("{:064x}", 0usize);
        assert!(
            !replies.admit(machine, &recorded),
            "an immediate repeat of a recorded pair stays deduped at capacity"
        );
        assert!(
            !replies.admit(machine, &format!("{:064x}", TREEKEM_REFUSAL_DEDUPE_CAP)),
            "a new pair is suppressed while the window is full"
        );
        // The window drains by TTL, so suppression is not a reset: one
        // expired row frees a slot and new pairs are answered again.
        replies.expire_for_test(machine, &recorded);
        assert!(
            replies.admit(machine, &format!("{:064x}", TREEKEM_REFUSAL_DEDUPE_CAP + 1)),
            "after an entry expires the window answers new pairs again"
        );
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        let agent_id = AgentId([42u8; 32]);
        let payload = b"hello world".to_vec();

        let encoded = DirectMessaging::encode_message(&agent_id, &payload).unwrap();

        assert_eq!(encoded[0], DIRECT_MESSAGE_STREAM_TYPE);
        assert_eq!(encoded.len(), 1 + 32 + payload.len());

        let (decoded_agent, decoded_payload) = DirectMessaging::decode_message(&encoded).unwrap();

        assert_eq!(decoded_agent, agent_id);
        assert_eq!(decoded_payload, payload);
    }

    #[test]
    fn test_decode_too_short() {
        let short_data = vec![DIRECT_MESSAGE_STREAM_TYPE; 10];
        let result = DirectMessaging::decode_message(&short_data);
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_wrong_type() {
        let mut data = vec![0x00; 50]; // Wrong type byte
        data[0] = 0x01;
        let result = DirectMessaging::decode_message(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_encode_payload_too_large() {
        let agent_id = AgentId([1u8; 32]);
        let payload = vec![0u8; MAX_DIRECT_QUIC_PAYLOAD_BYTES + 1];
        let result = DirectMessaging::encode_message(&agent_id, &payload);
        assert!(matches!(
            result,
            Err(NetworkError::PayloadTooLarge { max, .. }) if max == MAX_DIRECT_QUIC_PAYLOAD_BYTES
        ));
    }

    #[test]
    fn direct_quic_cap_fits_the_ant_quic_stream_read_limit() {
        assert_eq!(
            QUIC_STREAM_READ_LIMIT,
            ant_quic::P2pConfig::DEFAULT_MAX_MESSAGE_SIZE
        );
        assert_eq!(MAX_DIRECT_QUIC_PAYLOAD_BYTES, 4_194_247);
        let framed = DirectMessaging::encode_message(
            &AgentId([1u8; 32]),
            &vec![0u8; MAX_DIRECT_QUIC_PAYLOAD_BYTES],
        )
        .expect("a payload at the cap encodes");
        // ant-quic adds an 8-byte magic and a 16-byte request id.
        assert!(framed.len() + 24 <= ant_quic::P2pConfig::DEFAULT_MAX_MESSAGE_SIZE);
    }

    #[tokio::test]
    async fn test_register_and_lookup() {
        let dm = DirectMessaging::new();
        let agent_id = AgentId([1u8; 32]);
        let machine_id = MachineId([2u8; 32]);

        dm.register_agent(agent_id, machine_id).await;

        let lookup = dm.lookup_agent(&machine_id).await;
        assert_eq!(lookup, Some(agent_id));
    }

    #[tokio::test]
    async fn test_connection_tracking() {
        let dm = DirectMessaging::new();
        let agent_id = AgentId([1u8; 32]);
        let machine_id = MachineId([2u8; 32]);

        assert!(!dm.is_connected(&agent_id).await);

        dm.mark_connected(agent_id, machine_id).await;
        assert!(dm.is_connected(&agent_id).await);
        assert_eq!(dm.get_machine_id(&agent_id).await, Some(machine_id));

        let connected = dm.connected_agents().await;
        assert_eq!(connected, vec![agent_id]);

        dm.mark_disconnected(&agent_id).await;
        assert!(!dm.is_connected(&agent_id).await);
    }

    /// #898 regression: a raw Direct payload from machine M2 that claims
    /// agent A (verified binding on M1) must not rebind A to M2 — neither
    /// the connected map nor the machine→agent map — while a verified
    /// sender is still recorded.
    #[tokio::test]
    async fn unverified_raw_direct_claim_never_rebinds_the_agent() {
        let dm = DirectMessaging::new();
        let agent_a = AgentId([0xA1; 32]);
        let m1 = MachineId([0x01; 32]);
        let m2 = MachineId([0x02; 32]);

        assert!(dm.mark_raw_direct_sender_connected(agent_a, m1, true).await);
        assert_eq!(dm.get_machine_id(&agent_a).await, Some(m1));

        // Spoof: M2 prefixes A's id; the listener computed verified=false.
        // The BINDING assertions run FIRST: with the #898 gate reverted the
        // call both returns true and rebinds, and this test's red must come
        // from the rebind state itself, not from the boolean.
        let refused = dm
            .mark_raw_direct_sender_connected(agent_a, m2, false)
            .await;
        assert_eq!(
            dm.get_machine_id(&agent_a).await,
            Some(m1),
            "an unverified claim must not move A's connected machine (#898 rebind)"
        );
        assert_eq!(dm.lookup_agent(&m2).await, None, "M2 must not map to A");
        assert!(!refused, "and the unverified claim is refused");

        // A never-seen agent claimed unverified is not registered at all.
        let agent_b = AgentId([0xB1; 32]);
        let refused_b = dm
            .mark_raw_direct_sender_connected(agent_b, m2, false)
            .await;
        assert!(
            !dm.is_connected(&agent_b).await,
            "an unverified claim must not register a never-seen agent (#898 rebind)"
        );
        assert!(!refused_b);

        // A verified move still updates the binding.
        assert!(dm.mark_raw_direct_sender_connected(agent_a, m2, true).await);
        assert_eq!(dm.get_machine_id(&agent_a).await, Some(m2));
    }

    #[tokio::test]
    async fn test_message_subscription() {
        let dm = DirectMessaging::new();
        let mut rx = dm.subscribe();

        let sender = AgentId([1u8; 32]);
        let machine_id = MachineId([2u8; 32]);
        let payload = b"test message".to_vec();

        dm.handle_incoming(machine_id, sender, payload.clone(), true, None, None)
            .await;

        let msg = rx.recv().await.unwrap();
        assert_eq!(msg.sender, sender);
        assert_eq!(msg.machine_id, machine_id);
        assert_eq!(msg.payload, payload);
        assert!(msg.verified);
        assert!(msg.trust_decision.is_none());

        let snap = dm.diagnostics_snapshot();
        assert_eq!(snap.stats.incoming_envelopes_total, 1);
        assert_eq!(snap.stats.incoming_delivered_to_subscribe, 1);
        assert_eq!(snap.stats.subscriber_channel_lagged, 0);
    }

    #[tokio::test]
    async fn test_message_subscription_clone_gets_independent_queue() {
        let dm = DirectMessaging::new();
        let mut rx1 = dm.subscribe();
        let mut rx2 = rx1.clone();

        let sender = AgentId([3u8; 32]);
        let machine_id = MachineId([4u8; 32]);
        let payload = b"fanout".to_vec();

        dm.handle_incoming(machine_id, sender, payload.clone(), true, None, None)
            .await;

        assert_eq!(rx1.recv().await.unwrap().payload, payload);
        assert_eq!(rx2.recv().await.unwrap().payload, payload);
        assert_eq!(dm.subscriber_count(), 2);
    }

    #[tokio::test]
    async fn take_evicted_reports_each_loss_once() {
        let dm = DirectMessaging::with_subscriber_capacity(2);
        let mut rx = dm.subscribe();
        for idx in 0_u8..5 {
            dm.handle_incoming(
                MachineId([6; 32]),
                AgentId([5; 32]),
                vec![idx],
                true,
                None,
                None,
            )
            .await;
        }
        assert_eq!(rx.recv().await.unwrap().payload, vec![3]);
        assert_eq!(rx.take_evicted(), 3);
        assert_eq!(rx.take_evicted(), 0);
    }

    async fn deliver(dm: &DirectMessaging, payload: Vec<u8>) {
        dm.handle_incoming(
            MachineId([6; 32]),
            AgentId([5; 32]),
            payload,
            true,
            None,
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn closed_pull_queue_retains_nothing_and_subscribers_still_receive() {
        let dm = DirectMessaging::new();
        deliver(&dm, vec![0; 40 * 1024]).await;
        assert_eq!(dm.pull_queue_usage_for_test().0, 1);

        dm.close_pull_queue();
        assert_eq!(dm.pull_queue_usage_for_test(), (0, 0));

        let mut rx = dm.subscribe();
        for idx in 0_u32..10_000 {
            let mut payload = vec![0; 40 * 1024];
            payload[..4].copy_from_slice(&idx.to_be_bytes());
            deliver(&dm, payload).await;
            let got = rx.try_recv().expect("subscriber receives every DM");
            assert_eq!(got.payload[..4], idx.to_be_bytes());
            assert_eq!(dm.pull_queue_usage_for_test(), (0, 0));
        }
        assert!(dm.recv().await.is_none());
    }

    #[tokio::test]
    async fn closing_the_pull_queue_wakes_a_waiting_recv() {
        let dm = Arc::new(DirectMessaging::new());
        let waiter = tokio::spawn({
            let dm = Arc::clone(&dm);
            async move { dm.recv().await }
        });
        tokio::task::yield_now().await;
        dm.close_pull_queue();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("recv returns")
            .expect("join");
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn library_agent_recv_direct_delivers_and_byte_cap_holds() {
        const MESSAGE: usize = 4 * 1024 * 1024;
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = crate::Agent::builder()
            .with_identity_dir(dir.path())
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key_path(dir.path().join("agent.key"))
            .with_agent_cert_path(dir.path().join("agent.cert"))
            .with_contact_store_path(dir.path().join("contacts.json"))
            .with_peer_cache_disabled()
            .build()
            .await
            .expect("agent");
        assert!(agent.network().is_none(), "this test must open no network");
        let dm = agent.direct_messaging_for_test();

        deliver(dm, b"hello".to_vec()).await;
        let got = agent.recv_direct().await.expect("recv_direct delivers");
        assert_eq!(got.payload, b"hello");

        for idx in 0_u32..400 {
            let mut payload = vec![0; MESSAGE];
            payload[..4].copy_from_slice(&idx.to_be_bytes());
            deliver(dm, payload).await;
            let (messages, bytes) = dm.pull_queue_usage_for_test();
            assert!(messages >= 1);
            assert!(bytes >= messages * MESSAGE);
            assert!(bytes <= DIRECT_PULL_QUEUE_MAX_BYTES, "{bytes} bytes held");
        }

        // Per-message overhead leaves room for three 4 MiB payloads, not four.
        for expected in 397_u32..400 {
            let got = agent.recv_direct().await.expect("newest messages survive");
            assert_eq!(got.payload[..4], expected.to_be_bytes());
        }
        assert_eq!(dm.pull_queue_usage_for_test(), (0, 0));
    }

    #[tokio::test]
    async fn pull_queue_bounds_message_count_and_refuses_an_oversized_message() {
        let queue = DirectPullQueue::new(2, 4096);
        let msg = |payload| DirectMessage::new(AgentId([5; 32]), MachineId([6; 32]), payload);
        for idx in 0_u8..3 {
            queue.push_drop_oldest(msg(vec![idx]));
        }
        queue.push_drop_oldest(msg(vec![9; 4096]));
        assert_eq!(queue.recv().await.unwrap().payload, vec![1]);
        assert_eq!(queue.recv().await.unwrap().payload, vec![2]);
        assert_eq!(queue.state().bytes, 0);
    }

    #[tokio::test]
    async fn concurrent_pull_receivers_each_get_a_message() {
        let dm = Arc::new(DirectMessaging::new());
        let waiters: Vec<_> = (0..4)
            .map(|_| {
                let dm = Arc::clone(&dm);
                tokio::spawn(async move { dm.recv().await })
            })
            .collect();
        tokio::task::yield_now().await;
        for idx in 0_u8..4 {
            deliver(&dm, vec![idx]).await;
        }
        let mut got = Vec::new();
        for waiter in waiters {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
                .await
                .expect("no lost wakeup")
                .expect("join")
                .expect("message");
            got.push(msg.payload[0]);
        }
        got.sort_unstable();
        assert_eq!(got, vec![0, 1, 2, 3]);
    }

    #[tokio::test]
    async fn dm_subscriber_bounded_drop_oldest_keeps_stream_alive() {
        let dm = DirectMessaging::with_subscriber_capacity(2);
        let mut lagging_rx = dm.subscribe();
        let sender = AgentId([5u8; 32]);
        let machine_id = MachineId([6u8; 32]);

        for idx in 0_u64..=2 {
            dm.handle_incoming(
                machine_id,
                sender,
                idx.to_be_bytes().to_vec(),
                true,
                None,
                None,
            )
            .await;
        }

        let snap = dm.diagnostics_snapshot();
        assert_eq!(snap.stats.subscriber_channel_lagged, 1);
        assert_eq!(snap.stats.subscriber_events_evicted, 1);
        assert_eq!(snap.subscriber_count, 1);

        let first = lagging_rx.recv().await.unwrap();
        assert_eq!(first.payload, 1_u64.to_be_bytes().to_vec());
        let second = lagging_rx.recv().await.unwrap();
        assert_eq!(second.payload, 2_u64.to_be_bytes().to_vec());
    }

    #[test]
    fn x0x_0041_current_generation_tracks_established_and_replaced() {
        let dm = DirectMessaging::new();
        let machine_id = MachineId([0xAB; 32]);
        assert_eq!(dm.current_generation(&machine_id), None);
        dm.record_lifecycle_established(machine_id, Some(7));
        assert_eq!(dm.current_generation(&machine_id), Some(7));
        dm.record_lifecycle_replaced(machine_id, 9);
        assert_eq!(dm.current_generation(&machine_id), Some(9));
    }

    #[tokio::test]
    async fn x0x_0041_subscribe_lifecycle_replaced_broadcasts_supersede() {
        let dm = DirectMessaging::new();
        let mut rx = dm.subscribe_lifecycle_replaced();
        let machine_a = MachineId([0xA1; 32]);
        let machine_b = MachineId([0xB2; 32]);

        // Established events do NOT fire on the prefer-newest channel.
        dm.record_lifecycle_established(machine_a, Some(1));
        // Use try_recv to confirm no event has been queued.
        match rx.try_recv() {
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {}
            other => panic!("expected Empty for Established, got {other:?}"),
        }

        dm.record_lifecycle_replaced(machine_a, 2);
        let (m, gen) = rx.recv().await.expect("Replaced event");
        assert_eq!(m, machine_a);
        assert_eq!(gen, 2);

        // Supersede on a different peer also lands on the broadcast.
        dm.record_lifecycle_replaced(machine_b, 5);
        let (m, gen) = rx.recv().await.expect("Replaced event");
        assert_eq!(m, machine_b);
        assert_eq!(gen, 5);
    }

    #[test]
    fn test_lifecycle_blocks_only_current_generation() {
        let dm = DirectMessaging::new();
        let machine_id = MachineId([7u8; 32]);

        dm.record_lifecycle_established(machine_id, Some(1));
        assert!(dm.lifecycle_block_reason(&machine_id).is_none());

        dm.record_lifecycle_replaced(machine_id, 2);
        dm.record_lifecycle_blocked(machine_id, Some(1), "closed: superseded");
        assert!(dm.lifecycle_block_reason(&machine_id).is_none());

        dm.record_lifecycle_blocked(machine_id, Some(2), "closed: timed out");
        assert_eq!(
            dm.lifecycle_block_reason(&machine_id).as_deref(),
            Some("closed: timed out")
        );

        dm.record_lifecycle_established(machine_id, Some(3));
        assert!(dm.lifecycle_block_reason(&machine_id).is_none());
    }

    #[test]
    fn direct_diagnostics_prune_idle_entries_to_scaled_bound() {
        fn agent_id_from_u32(id: u32) -> AgentId {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&id.to_be_bytes());
            AgentId(bytes)
        }

        let now = now_unix_ms_lossy();
        let connected = agent_id_from_u32(1);
        let mut connected_set = HashSet::new();
        connected_set.insert(connected);

        let mut guard = HashMap::new();
        guard.insert(
            connected,
            DirectPeerDiagnosticsState {
                last_recv_at_ms: Some(0),
                ..DirectPeerDiagnosticsState::default()
            },
        );
        for id in 2..1100 {
            guard.insert(
                agent_id_from_u32(id),
                DirectPeerDiagnosticsState {
                    last_recv_at_ms: Some(now),
                    ..DirectPeerDiagnosticsState::default()
                },
            );
        }

        DirectMessaging::prune_peer_diagnostics_locked(&mut guard, &connected_set);

        assert!(guard.len() <= DIRECT_DIAGNOSTICS_MIN_RETAIN);
        assert!(guard.contains_key(&connected));
    }

    #[test]
    fn test_direct_message_payload_str() {
        let msg = DirectMessage::new(AgentId([1u8; 32]), MachineId([2u8; 32]), b"hello".to_vec());
        assert_eq!(msg.payload_str(), Some("hello"));

        let binary_msg =
            DirectMessage::new(AgentId([1u8; 32]), MachineId([2u8; 32]), vec![0xff, 0xfe]);
        assert!(binary_msg.payload_str().is_none());
    }

    #[test]
    fn test_direct_message_with_ids_and_getters() {
        let base = DirectMessage::new(AgentId([1u8; 32]), MachineId([2u8; 32]), b"hi".to_vec());
        assert_eq!(base.request_id(), None);
        assert_eq!(base.msg_id(), None);

        let req_id = "ab".repeat(16);
        let msg_id = "cd".repeat(32);
        let with_ids = base.with_ids(Some(req_id.clone()), Some(msg_id.clone()));
        assert_eq!(with_ids.request_id(), Some(req_id.as_str()));
        assert_eq!(with_ids.msg_id(), Some(msg_id.as_str()));
    }

    // ------------------------------------------------------------------
    // Issue #120 — opt-in observed-origin token plumbing
    // ------------------------------------------------------------------

    fn test_observed_origin() -> ObservedOrigin {
        ObservedOrigin {
            observed_prefix: "203.0.113.0/24".to_string(),
            direct: true,
            cgnat: false,
        }
    }

    #[tokio::test]
    async fn handle_incoming_observed_origin_reaches_subscriber_and_diagnostics() {
        let dm = DirectMessaging::new();
        let mut rx = dm.subscribe();
        let sender = AgentId([7u8; 32]);
        let machine_id = MachineId([8u8; 32]);
        let origin = test_observed_origin();

        dm.handle_incoming(
            machine_id,
            sender,
            b"hello".to_vec(),
            true,
            None,
            Some(origin.clone()),
        )
        .await;

        // The fan-out message carries the token …
        let msg = rx.recv().await.unwrap();
        assert_eq!(msg.observed_origin, Some(origin.clone()));

        // … and the per-peer diagnostics row exposes it for /diagnostics/dm.
        let snap = dm.diagnostics_snapshot();
        let row = snap
            .per_peer
            .get(&hex::encode(sender.as_bytes()))
            .expect("sender diagnostics row");
        assert_eq!(row.observed_origin, Some(origin));
    }

    #[tokio::test]
    async fn handle_incoming_none_origin_never_clobbers_existing_token() {
        // WHY: gossip-inbox and loopback deliveries always pass None; a later
        // gossip-path DM from the same agent must not erase the token a
        // point-to-point delivery captured.
        let dm = DirectMessaging::new();
        let sender = AgentId([9u8; 32]);
        let machine_id = MachineId([10u8; 32]);
        let origin = test_observed_origin();

        dm.handle_incoming(
            machine_id,
            sender,
            b"p2p".to_vec(),
            true,
            None,
            Some(origin.clone()),
        )
        .await;
        dm.handle_incoming(machine_id, sender, b"gossip".to_vec(), true, None, None)
            .await;

        let snap = dm.diagnostics_snapshot();
        let row = snap
            .per_peer
            .get(&hex::encode(sender.as_bytes()))
            .expect("sender diagnostics row");
        assert_eq!(row.observed_origin, Some(origin));
    }

    #[tokio::test]
    async fn dm_peer_diagnostics_omits_observed_origin_key_when_absent() {
        // WHY (issue #120 acceptance): with the token absent the serialized
        // per-peer row must be byte-identical to before the field existed —
        // no `"observed_origin": null`.
        let dm = DirectMessaging::new();
        let sender = AgentId([11u8; 32]);
        let machine_id = MachineId([12u8; 32]);
        dm.handle_incoming(machine_id, sender, b"x".to_vec(), true, None, None)
            .await;

        let snap = dm.diagnostics_snapshot();
        let json = serde_json::to_string(&snap.per_peer).expect("serialize per_peer");
        assert!(
            !json.contains("observed_origin"),
            "absent token must not serialize: {json}"
        );

        // And when present, the row carries the masked token.
        let origin = test_observed_origin();
        dm.handle_incoming(machine_id, sender, b"y".to_vec(), true, None, Some(origin))
            .await;
        let snap = dm.diagnostics_snapshot();
        let json = serde_json::to_string(&snap.per_peer).expect("serialize per_peer");
        let needle = "\"observed_origin\":{\"observed_prefix\":\"203.0.113.0/24\",\"direct\":true,\"cgnat\":false}";
        assert!(
            json.contains(needle),
            "present token serializes masked: {json}"
        );
    }

    #[test]
    fn classify_dm_bus_payload_kind_covers_all_families() {
        let push = crate::leaf_protocol::LeafFilterMessage::Push {
            topic_id: [1u8; 32],
            payload: vec![2u8; 64],
        }
        .encode()
        .unwrap();
        assert_eq!(
            classify_dm_bus_payload_kind(&push),
            DmBusPayloadKind::LeafFilterPush
        );
        let sub = crate::leaf_protocol::LeafFilterMessage::Request {
            request_id: 1,
            op: crate::leaf_protocol::LeafFilterOp::UnsubscribeAll,
        }
        .encode()
        .unwrap();
        assert_eq!(
            classify_dm_bus_payload_kind(&sub),
            DmBusPayloadKind::LeafFilterControl
        );
        let ltp = crate::leaf_protocol::LeafLightPushMessage::Response {
            request_id: 1,
            status: crate::leaf_protocol::LeafLightPushStatus::Accepted,
        }
        .encode()
        .unwrap();
        assert_eq!(
            classify_dm_bus_payload_kind(&ltp),
            DmBusPayloadKind::LeafLightPush
        );
        assert_eq!(
            classify_dm_bus_payload_kind(
                br#"{"type":"file-chunk","transfer_id":"t","sequence":0,"data":"AA=="}"#
            ),
            DmBusPayloadKind::FileChunk
        );
        assert_eq!(
            classify_dm_bus_payload_kind(br#"{"type":"file-offer","transfer_id":"t"}"#),
            DmBusPayloadKind::FileControl
        );
        assert_eq!(
            classify_dm_bus_payload_kind(b" \n\t\r{\"type\":\"file-offer\",\"transfer_id\":\"t\"}"),
            DmBusPayloadKind::FileControl
        );
        assert_eq!(
            classify_dm_bus_payload_kind(b"X0X-KV-DELTA-V1\nbody"),
            DmBusPayloadKind::KvDelta
        );
        assert_eq!(
            classify_dm_bus_payload_kind(b"X0X-GROUP-PUBLIC-V1\nbody"),
            DmBusPayloadKind::GroupControl
        );
        assert_eq!(
            classify_dm_bus_payload_kind(b"hello world"),
            DmBusPayloadKind::Text
        );
        assert_eq!(
            classify_dm_bus_payload_kind(&[0xff, 0xfe, 0x00]),
            DmBusPayloadKind::Other
        );
    }

    #[test]
    fn classify_dm_bus_payload_kind_leaf_prefix_text_is_quiet() {
        let _guard = crate::wire_compat::unknown_variant_test_guard();
        let before_flt = crate::wire_compat::unknown_variant_count("LeafFilterMessage");
        let before_ltp = crate::wire_compat::unknown_variant_count("LeafLightPushMessage");

        assert_eq!(
            classify_dm_bus_payload_kind(b"X0XFLT is how my message starts"),
            DmBusPayloadKind::LeafFilterControl
        );
        assert_eq!(
            classify_dm_bus_payload_kind(b"X0XFLT\x01\x63"),
            DmBusPayloadKind::LeafFilterControl
        );
        assert_eq!(
            classify_dm_bus_payload_kind(b"X0XLTP hello"),
            DmBusPayloadKind::LeafLightPush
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
    fn dm_bus_payload_kinds_counters_record_msgs_and_bytes() {
        let dm = DirectMessaging::new();
        dm.record_dm_bus_wire_observed(DmBusWireKind::Payload, 41_000);
        dm.record_dm_bus_wire_observed(DmBusWireKind::Ack, 17_500);
        dm.record_dm_bus_local_sent(DmBusPayloadKind::LeafFilterPush, 42_700);
        dm.record_dm_bus_local_sent(DmBusPayloadKind::Text, 19_000);
        dm.record_dm_bus_local_received(DmBusPayloadKind::FileChunk, 60_000);
        dm.record_dm_bus_local_received(DmBusPayloadKind::Ack, 17_500);

        let snap = dm.dm_bus_payload_kinds_snapshot();
        assert_eq!(
            snap.wire_observed["payload"],
            DmBusKindCount {
                msgs: 1,
                bytes: 41_000
            }
        );
        assert_eq!(
            snap.wire_observed["ack"],
            DmBusKindCount {
                msgs: 1,
                bytes: 17_500
            }
        );
        assert_eq!(
            snap.local_sent["leaf_filter_push"],
            DmBusKindCount {
                msgs: 1,
                bytes: 42_700
            }
        );
        assert_eq!(
            snap.local_sent["text"],
            DmBusKindCount {
                msgs: 1,
                bytes: 19_000
            }
        );
        assert_eq!(
            snap.local_received["file_chunk"],
            DmBusKindCount {
                msgs: 1,
                bytes: 60_000
            }
        );
        assert_eq!(
            snap.local_received["ack"],
            DmBusKindCount {
                msgs: 1,
                bytes: 17_500
            }
        );
    }

    #[test]
    fn protocol_outbound_sends_do_not_mark_recent_user_dm_peer() {
        let _guard = crate::wire_compat::unknown_variant_test_guard();
        let kp = crate::identity::AgentKeypair::generate().expect("agent kp");

        let leaf_push = crate::leaf_protocol::LeafFilterMessage::Push {
            topic_id: [0xAB; 32],
            payload: b"gossip-frame".to_vec(),
        }
        .encode()
        .expect("encode leaf push");

        let mut kv_delta = crate::history::classify::KV_STORE_DELTA_DM_PREFIX.to_vec();
        kv_delta.extend_from_slice(
            &bincode::serialize(&crate::kv::KvStoreDirectDelta {
                store_id: "s".to_string(),
                peer_id: saorsa_gossip_types::PeerId::new([1; 32]),
                delta: crate::kv::KvStoreDelta::new(1),
            })
            .expect("encode kv delta"),
        );

        let pub_msg = crate::groups::GroupPublicMessage::sign(
            "g".into(),
            "h".into(),
            1,
            &kp,
            None,
            crate::groups::GroupPublicMessageKind::Chat,
            "hi".into(),
            1,
            None,
            None,
            None,
        )
        .expect("sign group public");
        let mut group_public = crate::history::classify::GROUP_PUBLIC_MESSAGE_DM_PREFIX.to_vec();
        group_public.extend_from_slice(&serde_json::to_vec(&pub_msg).expect("encode group public"));

        assert!(!is_user_dm_payload(&leaf_push));
        assert!(!is_user_dm_payload(b"X0XLTP\x01payload"));
        // #2608: a decodable KV delta / group-public frame stays protocol. The
        // printable prefix+newline+body lines used here before are plain text
        // and now count as user DMs (asserted in the #2608 test below).
        assert!(!is_user_dm_payload(&kv_delta));
        assert!(!is_user_dm_payload(&group_public));
        assert!(!is_user_dm_payload(b"X0X-KV-DELTA-V1\n\x00\xff"));
        assert!(!is_user_dm_payload(b"X0X-GROUP-PUBLIC-V1\n\x00\xff"));
        let mut share_grant_v1 = crate::share_grant::SHARE_GRANT_DM_PREFIX.to_vec();
        share_grant_v1.extend_from_slice(b"body");
        assert!(!is_user_dm_payload(&share_grant_v1));
        assert!(!is_user_dm_payload(
            br#"{"type":"offer","group_id":"g","welcome_id":"w"}"#
        ));
        assert!(!is_user_dm_payload(
            br#"{"message_type":"treekem_catchup_request","group_id":"g"}"#
        ));
        assert!(!is_user_dm_payload(
            br#"{"type":"file-chunk","transfer_id":"t","sequence":0,"data":"AA=="}"#
        ));

        let unknown_before = crate::wire_compat::unknown_variant_count("LeafFilterMessage");
        // #2608: malformed binary frames carry a control version byte; the
        // printable "X0XFLT bad version" line used here before is plain text.
        assert!(!is_user_dm_payload(b"X0XFLT\x02bad version"));
        assert!(!is_user_dm_payload(b"X0XFLT\x01\x63"));
        assert_eq!(
            crate::wire_compat::unknown_variant_count("LeafFilterMessage"),
            unknown_before,
            "is_user_dm_payload must not increment unknown_variant_count"
        );

        assert!(is_user_dm_payload(b"hello peer"));
        assert!(is_user_dm_payload(br#"{"text":"hi"}"#));
        assert!(is_user_dm_payload(
            br#"{"type":"file-offer","transfer_id":"t"}"#
        ));
        assert!(is_user_dm_payload(&[0x01, 0x02, 0xff]));

        let dm = DirectMessaging::new();
        let protocol_peer = AgentId([0x71; 32]);
        let user_peer = AgentId([0x72; 32]);

        dm.record_outgoing_started(protocol_peer, None, is_user_dm_payload(&leaf_push));
        dm.record_outgoing_started(protocol_peer, None, is_user_dm_payload(&kv_delta));
        dm.record_outgoing_started(user_peer, None, is_user_dm_payload(b"hello peer"));

        let snap = dm.diagnostics_snapshot();
        assert!(
            snap.per_peer
                .get(&hex::encode(protocol_peer.as_bytes()))
                .and_then(|p| p.last_send_ms_ago)
                .is_some(),
            "diagnostics should still record last_send_at_ms for protocol sends"
        );

        let recent = dm.recent_outbound_dm_agents(0);
        assert!(
            !recent.contains_key(&protocol_peer),
            "protocol-only outbound sends must not make peer eligible as recent DM"
        );
        assert!(
            recent.contains_key(&user_peer),
            "user outbound DM must make peer eligible as recent DM"
        );
    }

    /// #2608: plain chat text that starts with a registered typed-DM prefix
    /// must count as a user DM, while real and malformed protocol frames that
    /// start with the same prefix must not.
    #[test]
    fn issue2608_typed_prefix_plain_text_counts_as_user_dm_while_frames_do_not() {
        let _guard = crate::wire_compat::unknown_variant_test_guard();
        let before_flt = crate::wire_compat::unknown_variant_count("LeafFilterMessage");
        let before_ltp = crate::wire_compat::unknown_variant_count("LeafLightPushMessage");
        let before_neg = crate::wire_compat::unknown_variant_count("NegentropySyncPacket");

        let kp = crate::identity::AgentKeypair::generate().expect("agent kp");
        let leaf_filter = crate::leaf_protocol::LeafFilterMessage::Request {
            request_id: 1,
            op: crate::leaf_protocol::LeafFilterOp::Ping,
        }
        .encode()
        .expect("encode leaf filter");
        let leaf_lightpush = crate::leaf_protocol::LeafLightPushMessage::Request {
            request_id: 2,
            topic: "t".to_string(),
            payload: b"leaf publish".to_vec(),
        }
        .encode()
        .expect("encode leaf lightpush");
        let neg_close = crate::negentropy_carrier::NegentropySyncPacket {
            session_id: [0x66; 16],
            namespace: crate::negentropy_carrier::NegentropyNamespace::DirectoryCards,
            kind: crate::negentropy_carrier::NegentropyPacketKind::Close,
            frame: Vec::new(),
        }
        .encode()
        .expect("encode negentropy close");
        let v4_env =
            crate::wire_v4::V4Envelope::seal(&kp, [0x44; 32], 1_700_000_000, b"v4 payload")
                .expect("seal v4")
                .encode()
                .expect("encode v4");
        let v4_batch = crate::wire_v4::V4BatchEnvelope::seal(
            &kp,
            1_700_000_000,
            &[crate::wire_v4::V4BatchInputItem {
                topic_id: [0x55; 32],
                item_created_at_secs: 1_700_000_000,
                payload: b"batch item",
            }],
        )
        .expect("seal v4 batch")
        .encode()
        .expect("encode v4 batch");

        struct PrefixCase<'a> {
            prefix: &'a str,
            valid_frame: Vec<u8>,
            malformed_frames: &'a [&'a [u8]],
        }

        let cases = [
            PrefixCase {
                prefix: "X0XFLT",
                valid_frame: leaf_filter,
                malformed_frames: &[b"X0XFLT\x02\x00", b"X0XFLT\x01\x63", b"X0XFLT\xff\xfe"],
            },
            PrefixCase {
                prefix: "X0XLTP",
                valid_frame: leaf_lightpush,
                malformed_frames: &[b"X0XLTP\x02\x00", b"X0XLTP\x01payload"],
            },
            PrefixCase {
                prefix: "X0XNS1",
                valid_frame: neg_close,
                malformed_frames: &[b"X0XNS1\x02\x00", b"X0XNS1\x02\x01", b"X0XNS1\x01\x63"],
            },
            PrefixCase {
                prefix: "X0XV4E",
                valid_frame: v4_env,
                malformed_frames: &[b"X0XV4E\x04bad", b"X0XV4E\x05bad", b"X0XV4E\xff\xfe"],
            },
            PrefixCase {
                prefix: "X0XV4B",
                valid_frame: v4_batch,
                malformed_frames: &[b"X0XV4B\x04bad", b"X0XV4B\x05bad", b"X0XV4B\xff\xfe"],
            },
        ];

        // The bug: on base main every one of these plain-text messages was
        // rejected by the prefix-only shortcut.
        for case in &cases {
            let prefix = case.prefix;
            for text in [
                format!("{prefix} hello"),
                prefix.to_string(),
                format!("{prefix}\nsecond line"),
                format!("{prefix} caf\u{00e9}"),
            ] {
                assert!(
                    is_user_dm_payload(text.as_bytes()),
                    "plain text {text:?} must count as user DM"
                );
                assert!(
                    !crate::history::classify::classify_dm_content(text.as_bytes()).is_protocol,
                    "plain text {text:?} must stay non-protocol in history classification"
                );
            }
            assert!(
                !is_user_dm_payload(&case.valid_frame),
                "real {prefix} frame must not count as user DM"
            );
            for malformed in case.malformed_frames {
                assert!(
                    !is_user_dm_payload(malformed),
                    "malformed {prefix} frame {malformed:?} must fail closed"
                );
            }
        }

        // Printable newline-delimited prefix collisions are user text too.
        assert!(is_user_dm_payload(b"X0X-KV-DELTA-V1\nordinary message"));
        assert!(is_user_dm_payload(b"X0X-GROUP-PUBLIC-V1\nordinary message"));
        assert!(is_user_dm_payload(
            b"X0X-GROUP-PREDECESSOR-RELAY-V1\nordinary message"
        ));
        assert!(is_user_dm_payload(
            b"X0X-PUBLIC-GROUP-BOOTSTRAP-V2\nordinary message"
        ));
        // NUL-delimited families fail closed on the NUL byte, even when the
        // rest is ordinary text.
        assert!(!is_user_dm_payload(b"x0x-exec-v1\0ordinary message"));
        assert!(!is_user_dm_payload(b"x0x-sharegrant-v1\0body"));

        // End to end at the diagnostics seam the reconnector reads.
        let dm = DirectMessaging::new();
        let text_peer = AgentId([0x73; 32]);
        let malformed_peer = AgentId([0x74; 32]);
        dm.record_outgoing_started(text_peer, None, is_user_dm_payload(b"X0XFLT hello"));
        dm.record_outgoing_started(malformed_peer, None, is_user_dm_payload(b"X0XFLT\x02bad"));
        let recent = dm.recent_outbound_dm_agents(0);
        assert!(
            recent.contains_key(&text_peer),
            "plain text starting with X0XFLT must mark a recent user DM"
        );
        assert!(
            !recent.contains_key(&malformed_peer),
            "malformed X0XFLT frame must not mark a recent user DM"
        );

        assert_eq!(
            crate::wire_compat::unknown_variant_count("LeafFilterMessage"),
            before_flt,
            "is_user_dm_payload must not increment unknown_variant_count"
        );
        assert_eq!(
            crate::wire_compat::unknown_variant_count("LeafLightPushMessage"),
            before_ltp
        );
        assert_eq!(
            crate::wire_compat::unknown_variant_count("NegentropySyncPacket"),
            before_neg
        );
    }

    #[test]
    fn outgoing_path_relayed_counts_transport_relayed_raw_quic_and_keeps_direct_separate() {
        let dm = DirectMessaging::new();
        let peer_a = AgentId([0x11; 32]);
        let peer_b = AgentId([0x22; 32]);
        let relay = AgentId([0x99; 32]);

        dm.record_outgoing_succeeded_with_transport(peer_a, DmPath::RawQuic, false);
        dm.record_outgoing_succeeded_with_transport(peer_a, DmPath::RawQuicAcked, false);
        dm.record_outgoing_succeeded_with_transport(peer_b, DmPath::RawQuic, true);
        dm.record_outgoing_succeeded_with_transport(peer_b, DmPath::RawQuicAcked, true);
        dm.record_outgoing_succeeded_with_transport(peer_a, DmPath::Loopback, true);
        dm.record_outgoing_succeeded_with_transport(peer_a, DmPath::GossipInbox, true);
        dm.record_outgoing_succeeded(peer_b, DmPath::Relayed { via: relay });

        let snap = dm.diagnostics_snapshot();
        assert_eq!(snap.stats.outgoing_send_succeeded, 7);
        assert_eq!(snap.stats.outgoing_path_raw_quic, 2);
        assert_eq!(snap.stats.outgoing_path_relayed, 3);
        assert_eq!(snap.stats.outgoing_path_loopback, 1);
        assert_eq!(snap.stats.outgoing_path_gossip_inbox, 1);

        let peer_a_hex = hex::encode(peer_a.as_bytes());
        let peer_b_hex = hex::encode(peer_b.as_bytes());
        assert_eq!(snap.per_peer[&peer_a_hex].preferred_path, "gossip_inbox");
        assert_eq!(snap.per_peer[&peer_b_hex].preferred_path, "relayed");

        let peer_c = AgentId([0x33; 32]);
        dm.record_outgoing_succeeded_with_transport(peer_c, DmPath::RawQuicAcked, true);
        let snap2 = dm.diagnostics_snapshot();
        assert_eq!(
            snap2.per_peer[&hex::encode(peer_c.as_bytes())].preferred_path,
            "relayed"
        );
    }

    #[tokio::test]
    async fn incoming_trust_rejected_counts_only_rejected_not_delivered_dms() {
        let dm = DirectMessaging::new();
        let mut rx = dm.subscribe();
        let sender = AgentId([0x44; 32]);
        let machine = MachineId([0x55; 32]);

        for decision in [
            Some(TrustDecision::Accept),
            Some(TrustDecision::Unknown),
            Some(TrustDecision::AcceptWithFlag),
            None,
        ] {
            let delivered = dm
                .handle_incoming(machine, sender, b"ok".to_vec(), true, decision, None)
                .await;
            assert_eq!(delivered, 1);
            assert!(rx.try_recv().is_some());
        }

        let mid = dm.diagnostics_snapshot().stats;
        assert_eq!(mid.incoming_envelopes_total, 4);
        assert_eq!(mid.incoming_delivered_to_subscribe, 4);
        assert_eq!(mid.incoming_trust_rejected, 0);

        for decision in [
            Some(TrustDecision::RejectBlocked),
            Some(TrustDecision::RejectMachineMismatch),
        ] {
            let delivered = dm
                .handle_incoming(machine, sender, b"blocked".to_vec(), true, decision, None)
                .await;
            assert_eq!(delivered, 0);
            assert!(rx.try_recv().is_none());
        }

        let after = dm.diagnostics_snapshot().stats;
        assert_eq!(after.incoming_envelopes_total, 4);
        assert_eq!(after.incoming_delivered_to_subscribe, 4);
        assert_eq!(after.incoming_trust_rejected, 2);
    }
}
