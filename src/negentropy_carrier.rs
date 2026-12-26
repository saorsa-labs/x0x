//! Typed-DM carrier and bounded session manager for live Negentropy (`X0XNS1`)
//! range reconciliation (`#2188`, Wave 4 Slice 6).
//!
//! Wraps [`crate::negentropy::NegentropySession`] frames (`X0XNEG`) with a
//! 16-byte session identifier, typed reconciliation namespace, and packet kind
//! (`Request`, `Response`, `Close`) inside the typed-DM carrier cap
//! ([`crate::dm::BASELINE_MAX_PAYLOAD_BYTES`] = 49,152 B). Initiator and responder
//! session tables use separate bounded pools so inbound floods cannot starve
//! locally initiated reconciliations.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::identity::AgentId;
use crate::negentropy::{
    NegentropyError, NegentropySession, NegentropyStorage, MIN_NEGENTROPY_FRAME_BYTES,
    NEGENTROPY_WIRE_PREFIX,
};

/// Wire prefix for multiplexed Negentropy sync carrier frames.
pub const NEGENTROPY_SYNC_PREFIX: &[u8] = b"X0XNS1";

/// Current wire version byte for `X0XNS1` carrier frames.
pub const NEGENTROPY_SYNC_VERSION: u8 = 1;

/// Hard upper bound on serialized `X0XNS1` carrier frame size (matches typed-DM
/// [`crate::dm::BASELINE_MAX_PAYLOAD_BYTES`] = 49,152 B).
pub const MAX_NEGENTROPY_SYNC_WIRE_BYTES: usize = crate::dm::BASELINE_MAX_PAYLOAD_BYTES;

/// Maximum inner `X0XNEG` frame budget so the outer `X0XNS1` carrier always
/// fits within [`MAX_NEGENTROPY_SYNC_WIRE_BYTES`].
pub const MAX_NEGENTROPY_INNER_FRAME_BYTES: usize = MAX_NEGENTROPY_SYNC_WIRE_BYTES - 128;

/// Maximum concurrent locally initiated Negentropy sessions across all peers.
pub const MAX_INITIATOR_NEGENTROPY_SESSIONS: usize = 32;

/// Maximum concurrent inbound responder Negentropy sessions across all peers.
pub const MAX_RESPONDER_NEGENTROPY_SESSIONS: usize = 64;

/// Maximum concurrent Negentropy sessions per remote peer per pool.
pub const MAX_NEGENTROPY_SESSIONS_PER_PEER: usize = 4;

/// Inactivity timeout after which a stale Negentropy session is evicted.
pub const NEGENTROPY_SESSION_TTL: Duration = Duration::from_secs(60);

/// Set namespace being reconciled by a Negentropy session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NegentropyNamespace {
    /// Public/shard group directory cards.
    DirectoryCards,
    /// Ordered history records of a single named group.
    GroupHistory {
        /// 32-byte canonical group identifier.
        group_id: [u8; 32],
    },
    /// Active identity announcements.
    IdentityAnnouncements,
    /// Application-defined 32-byte namespace hash.
    Custom([u8; 32]),
}

/// Role/lifecycle phase of an `X0XNS1` carrier packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NegentropyPacketKind {
    /// Initiator → responder reconciliation frame.
    Request,
    /// Responder → initiator reconciliation reply.
    Response,
    /// Initiator → responder explicit close sent upon convergence so the
    /// responder immediately reaps its session slot without waiting for TTL.
    Close,
}

/// Wire packet carried under the `X0XNS1` typed-DM prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegentropySyncPacket {
    /// Initiator-generated 16-byte session identifier.
    pub session_id: [u8; 16],
    /// Reconciled dataset namespace.
    pub namespace: NegentropyNamespace,
    /// Packet direction and lifecycle kind.
    pub kind: NegentropyPacketKind,
    /// Exact `X0XNEG` v1 frame produced by [`NegentropySession`] (empty for [`NegentropyPacketKind::Close`]).
    pub frame: Vec<u8>,
}

/// Errors produced by the Negentropy sync carrier and session manager.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NegentropyCarrierError {
    /// Carrier frame exceeds [`MAX_NEGENTROPY_SYNC_WIRE_BYTES`].
    #[error("negentropy sync carrier frame exceeds maximum size ({0} bytes)")]
    FrameTooLarge(usize),

    /// Wire prefix does not match `X0XNS1`.
    #[error("invalid negentropy sync carrier prefix")]
    InvalidPrefix,

    /// Wire version byte is unsupported.
    #[error("unsupported negentropy sync carrier version {0}")]
    UnsupportedVersion(u8),

    /// Unknown `postcard` enum discriminant (counted via `wire_compat`).
    #[error("unknown negentropy sync carrier enum variant")]
    UnknownVariant,

    /// `postcard` encode failed.
    #[error("negentropy sync carrier encode failed: {0}")]
    Encode(String),

    /// `postcard` decode failed.
    #[error("negentropy sync carrier decode failed: {0}")]
    Decode(String),

    /// Trailing bytes remained after canonical `postcard` body (ADR 0085).
    #[error("negentropy sync carrier frame contains {0} trailing byte(s)")]
    TrailingBytes(usize),

    /// Embedded inner frame violates `X0XNEG` prefix, cap, or `Close` emptiness rule.
    #[error("invalid inner negentropy frame")]
    InvalidInnerFrame,

    /// Session quota (global or per-peer) exceeded.
    #[error("negentropy session quota exceeded")]
    SessionQuotaExceeded,

    /// Caller refused access to the requested namespace without consuming a slot.
    #[error("negentropy namespace denied for peer")]
    NamespaceDenied,

    /// Session ID already exists locally in the initiator pool.
    #[error("negentropy session already exists")]
    DuplicateSession,

    /// Packet referenced an unknown, expired, mismatched-peer, or mismatched-namespace session.
    #[error("unknown or mismatched negentropy session")]
    UnknownSession,

    /// Packet kind does not match the called handler.
    #[error("unexpected negentropy packet direction")]
    WrongDirection,

    /// Underlying [`NegentropySession`] protocol error.
    #[error(transparent)]
    Protocol(#[from] NegentropyError),
}

fn detect_negentropy_unknown_variant(body: &[u8]) -> Option<String> {
    let mut pos = 16usize;
    if body.len() <= pos {
        return None;
    }
    let ns_tag = crate::wire_compat::read_varint(body, &mut pos)?;
    if ns_tag >= 4 {
        return Some(format!("NegentropyNamespace variant {ns_tag}"));
    }
    if ns_tag == 1 || ns_tag == 3 {
        pos = pos.checked_add(32)?;
    }
    let kind_tag = crate::wire_compat::read_varint(body, &mut pos)?;
    if kind_tag >= 3 {
        return Some(format!("NegentropyPacketKind variant {kind_tag}"));
    }
    None
}

impl NegentropySyncPacket {
    /// Encode into a versioned `X0XNS1` wire frame capped at
    /// [`MAX_NEGENTROPY_SYNC_WIRE_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, NegentropyCarrierError> {
        self.validate()?;
        let body =
            postcard::to_stdvec(self).map_err(|e| NegentropyCarrierError::Encode(e.to_string()))?;
        let total = NEGENTROPY_SYNC_PREFIX
            .len()
            .saturating_add(1)
            .saturating_add(body.len());
        if total > MAX_NEGENTROPY_SYNC_WIRE_BYTES {
            return Err(NegentropyCarrierError::FrameTooLarge(total));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(NEGENTROPY_SYNC_PREFIX);
        out.push(NEGENTROPY_SYNC_VERSION);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Strictly decode a versioned `X0XNS1` wire frame (ADR 0085 exact body consumption).
    pub fn decode(bytes: &[u8]) -> Result<Self, NegentropyCarrierError> {
        Self::decode_inner(bytes, true)
    }

    /// Decode a versioned `X0XNS1` wire frame without logging or incrementing
    /// `wire_compat` unknown-variant counters.
    ///
    /// Use in local/speculative classifiers where user text starting with
    /// `X0XNS1` may be probed alongside real Negentropy sync frames.
    pub fn decode_quiet(bytes: &[u8]) -> Result<Self, NegentropyCarrierError> {
        Self::decode_inner(bytes, false)
    }

    fn decode_inner(bytes: &[u8], report_unknown: bool) -> Result<Self, NegentropyCarrierError> {
        if bytes.len() > MAX_NEGENTROPY_SYNC_WIRE_BYTES {
            return Err(NegentropyCarrierError::FrameTooLarge(bytes.len()));
        }
        if bytes.len() < NEGENTROPY_SYNC_PREFIX.len() + 1
            || !bytes.starts_with(NEGENTROPY_SYNC_PREFIX)
        {
            return Err(NegentropyCarrierError::InvalidPrefix);
        }
        let version = bytes[NEGENTROPY_SYNC_PREFIX.len()];
        if version != NEGENTROPY_SYNC_VERSION {
            if report_unknown {
                let _ = crate::wire_compat::note_unknown(
                    "NegentropySyncPacket",
                    format!("negentropy sync version {version}"),
                );
            }
            return Err(NegentropyCarrierError::UnsupportedVersion(version));
        }
        let body = &bytes[NEGENTROPY_SYNC_PREFIX.len() + 1..];
        let (packet, remainder) = postcard::take_from_bytes::<Self>(body).map_err(|e| {
            if let Some(detail) = detect_negentropy_unknown_variant(body) {
                if report_unknown {
                    let _ = crate::wire_compat::note_unknown("NegentropySyncPacket", detail);
                }
                NegentropyCarrierError::UnknownVariant
            } else {
                NegentropyCarrierError::Decode(e.to_string())
            }
        })?;
        if !remainder.is_empty() {
            return Err(NegentropyCarrierError::TrailingBytes(remainder.len()));
        }
        packet.validate()?;
        Ok(packet)
    }

    fn validate(&self) -> Result<(), NegentropyCarrierError> {
        match self.kind {
            NegentropyPacketKind::Close => {
                if !self.frame.is_empty() {
                    return Err(NegentropyCarrierError::InvalidInnerFrame);
                }
            }
            NegentropyPacketKind::Request | NegentropyPacketKind::Response => {
                if self.frame.len() > MAX_NEGENTROPY_INNER_FRAME_BYTES
                    || !self.frame.starts_with(NEGENTROPY_WIRE_PREFIX)
                {
                    return Err(NegentropyCarrierError::InvalidInnerFrame);
                }
            }
        }
        Ok(())
    }
}

/// Outcome of processing one inbound `X0XNS1` packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegentropyInboundOutcome {
    /// Reply packet to transmit back to the peer (`Response`, follow-up
    /// `Request`, or explicit `Close` upon initiator convergence).
    pub reply: Option<NegentropySyncPacket>,
    /// Newly discovered local IDs that the remote peer lacks.
    pub have_ids: Vec<[u8; 32]>,
    /// Newly discovered remote IDs that this node lacks.
    pub need_ids: Vec<[u8; 32]>,
    /// `true` once reconciliation has converged and the local session was removed.
    pub done: bool,
}

#[derive(Debug)]
struct ActiveSession {
    peer: AgentId,
    namespace: NegentropyNamespace,
    session: NegentropySession,
    last_activity: Instant,
}

/// Bounded multi-peer manager for concurrent `X0XNS1` Negentropy sessions with
/// isolated initiator and responder session pools.
#[derive(Debug, Default)]
pub struct NegentropySyncManager {
    initiator_sessions: HashMap<(AgentId, [u8; 16]), ActiveSession>,
    responder_sessions: HashMap<(AgentId, [u8; 16]), ActiveSession>,
}

impl NegentropySyncManager {
    /// Create an empty session manager.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Evict sessions that have been idle longer than [`NEGENTROPY_SESSION_TTL`].
    pub fn evict_expired(&mut self, now: Instant) {
        self.initiator_sessions
            .retain(|_, s| now.saturating_duration_since(s.last_activity) < NEGENTROPY_SESSION_TTL);
        self.responder_sessions
            .retain(|_, s| now.saturating_duration_since(s.last_activity) < NEGENTROPY_SESSION_TTL);
    }

    /// Number of active locally initiated sessions.
    #[must_use]
    pub fn active_initiator_count(&self) -> usize {
        self.initiator_sessions.len()
    }

    /// Number of active inbound responder sessions.
    #[must_use]
    pub fn active_responder_count(&self) -> usize {
        self.responder_sessions.len()
    }

    /// Total active sessions across both pools.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.initiator_sessions.len() + self.responder_sessions.len()
    }

    fn clamp_frame_budget(max_frame_bytes: usize) -> usize {
        max_frame_bytes.clamp(MIN_NEGENTROPY_FRAME_BYTES, MAX_NEGENTROPY_INNER_FRAME_BYTES)
    }

    /// Start an initiator session for `(peer, namespace)` in the dedicated
    /// initiator pool and return the initial `X0XNS1` `Request` packet.
    pub fn start_session(
        &mut self,
        peer: AgentId,
        session_id: [u8; 16],
        namespace: NegentropyNamespace,
        storage: NegentropyStorage,
        max_frame_bytes: usize,
        now: Instant,
    ) -> Result<NegentropySyncPacket, NegentropyCarrierError> {
        self.evict_expired(now);
        let key = (peer, session_id);
        if self.initiator_sessions.contains_key(&key) {
            return Err(NegentropyCarrierError::DuplicateSession);
        }
        if self.initiator_sessions.len() >= MAX_INITIATOR_NEGENTROPY_SESSIONS {
            return Err(NegentropyCarrierError::SessionQuotaExceeded);
        }
        let peer_count = self
            .initiator_sessions
            .keys()
            .filter(|(p, _)| *p == peer)
            .count();
        if peer_count >= MAX_NEGENTROPY_SESSIONS_PER_PEER {
            return Err(NegentropyCarrierError::SessionQuotaExceeded);
        }
        let mut session =
            NegentropySession::new_initiator(storage, Self::clamp_frame_budget(max_frame_bytes))?;
        let frame = session.initiate()?;
        self.initiator_sessions.insert(
            key,
            ActiveSession {
                peer,
                namespace,
                session,
                last_activity: now,
            },
        );
        Ok(NegentropySyncPacket {
            session_id,
            namespace,
            kind: NegentropyPacketKind::Request,
            frame,
        })
    }

    /// Process an inbound `Request` or `Close` packet from `peer` on the responder.
    ///
    /// - `Close` immediately removes any matching `(peer, session_id, namespace)`
    ///   responder session.
    /// - On a new `Request`, invokes fallible `build_storage(peer, namespace)`;
    ///   returning `None` rejects with [`NegentropyCarrierError::NamespaceDenied`]
    ///   without consuming a responder slot.
    /// - If the peer already holds [`MAX_NEGENTROPY_SESSIONS_PER_PEER`] responder
    ///   sessions (e.g. a prior `Close` was lost), evicts that peer's oldest
    ///   idle responder session so honest peers reconciling >4 groups never
    ///   stall on their own finished sessions.
    pub fn handle_request<F>(
        &mut self,
        peer: AgentId,
        packet: &NegentropySyncPacket,
        max_frame_bytes: usize,
        now: Instant,
        build_storage: F,
    ) -> Result<NegentropyInboundOutcome, NegentropyCarrierError>
    where
        F: FnOnce(AgentId, NegentropyNamespace) -> Option<NegentropyStorage>,
    {
        self.evict_expired(now);
        let key = (peer, packet.session_id);
        match packet.kind {
            NegentropyPacketKind::Close => {
                if let Some(entry) = self.responder_sessions.get(&key) {
                    if entry.peer == peer && entry.namespace == packet.namespace {
                        self.responder_sessions.remove(&key);
                    }
                }
                return Ok(NegentropyInboundOutcome {
                    reply: None,
                    have_ids: Vec::new(),
                    need_ids: Vec::new(),
                    done: true,
                });
            }
            NegentropyPacketKind::Response => {
                return Err(NegentropyCarrierError::WrongDirection);
            }
            NegentropyPacketKind::Request => {}
        }

        if !self.responder_sessions.contains_key(&key) {
            let peer_count = self
                .responder_sessions
                .keys()
                .filter(|(p, _)| *p == peer)
                .count();
            let evict_peer_oldest = if peer_count >= MAX_NEGENTROPY_SESSIONS_PER_PEER {
                self.responder_sessions
                    .iter()
                    .filter(|((p, _), _)| *p == peer)
                    .min_by_key(|(_, s)| s.last_activity)
                    .map(|(k, _)| *k)
            } else {
                None
            };
            if evict_peer_oldest.is_none()
                && self.responder_sessions.len() >= MAX_RESPONDER_NEGENTROPY_SESSIONS
            {
                return Err(NegentropyCarrierError::SessionQuotaExceeded);
            }
            let Some(storage) = build_storage(peer, packet.namespace) else {
                return Err(NegentropyCarrierError::NamespaceDenied);
            };
            let session = NegentropySession::new_responder(
                storage,
                Self::clamp_frame_budget(max_frame_bytes),
            )?;
            if let Some(old_key) = evict_peer_oldest {
                self.responder_sessions.remove(&old_key);
            }
            self.responder_sessions.insert(
                key,
                ActiveSession {
                    peer,
                    namespace: packet.namespace,
                    session,
                    last_activity: now,
                },
            );
        }

        let entry = self
            .responder_sessions
            .get_mut(&key)
            .ok_or(NegentropyCarrierError::UnknownSession)?;
        if entry.peer != peer || entry.namespace != packet.namespace {
            return Err(NegentropyCarrierError::UnknownSession);
        }
        entry.last_activity = now;
        let step = match entry.session.reconcile(&packet.frame) {
            Ok(step) => step,
            Err(err) => {
                self.responder_sessions.remove(&key);
                return Err(NegentropyCarrierError::Protocol(err));
            }
        };
        let done = step.done;
        if done {
            self.responder_sessions.remove(&key);
        }
        let reply = step.next_message.map(|frame| NegentropySyncPacket {
            session_id: packet.session_id,
            namespace: packet.namespace,
            kind: NegentropyPacketKind::Response,
            frame,
        });
        Ok(NegentropyInboundOutcome {
            reply,
            have_ids: step.have_ids,
            need_ids: step.need_ids,
            done,
        })
    }

    /// Process an inbound `Response` packet from `peer` on the initiator.
    ///
    /// When reconciliation converges (`done == true`), removes the local
    /// initiator session and emits a [`NegentropyPacketKind::Close`] packet so
    /// the responder can reap its slot immediately.
    pub fn handle_response(
        &mut self,
        peer: AgentId,
        packet: &NegentropySyncPacket,
        now: Instant,
    ) -> Result<NegentropyInboundOutcome, NegentropyCarrierError> {
        if packet.kind != NegentropyPacketKind::Response {
            return Err(NegentropyCarrierError::WrongDirection);
        }
        self.evict_expired(now);
        let key = (peer, packet.session_id);
        let entry = self
            .initiator_sessions
            .get_mut(&key)
            .ok_or(NegentropyCarrierError::UnknownSession)?;
        if entry.peer != peer || entry.namespace != packet.namespace {
            return Err(NegentropyCarrierError::UnknownSession);
        }
        entry.last_activity = now;
        let step = match entry.session.reconcile(&packet.frame) {
            Ok(step) => step,
            Err(err) => {
                self.initiator_sessions.remove(&key);
                return Err(NegentropyCarrierError::Protocol(err));
            }
        };
        let done = step.done;
        let reply = if done {
            self.initiator_sessions.remove(&key);
            Some(NegentropySyncPacket {
                session_id: packet.session_id,
                namespace: packet.namespace,
                kind: NegentropyPacketKind::Close,
                frame: Vec::new(),
            })
        } else {
            step.next_message.map(|frame| NegentropySyncPacket {
                session_id: packet.session_id,
                namespace: packet.namespace,
                kind: NegentropyPacketKind::Request,
                frame,
            })
        };
        Ok(NegentropyInboundOutcome {
            reply,
            have_ids: step.have_ids,
            need_ids: step.need_ids,
            done,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::negentropy::NegentropyItem;

    fn agent(byte: u8) -> AgentId {
        AgentId([byte; 32])
    }

    fn item(ts: u64, seed: u32) -> NegentropyItem {
        let mut h = blake3::Hasher::new();
        h.update(&ts.to_le_bytes());
        h.update(&seed.to_le_bytes());
        NegentropyItem::new(ts, *h.finalize().as_bytes())
    }

    #[test]
    fn negentropy_carrier_multi_round_sync_converges_and_reaps_both_sides_immediately() {
        let now = Instant::now();
        let alice = agent(1);
        let bob = agent(2);
        let ns = NegentropyNamespace::GroupHistory {
            group_id: [0xAB; 32],
        };

        let mut alice_items = Vec::new();
        let mut bob_items = Vec::new();
        for i in 0..200u32 {
            let it = item(1_700_000_000 + u64::from(i), i);
            alice_items.push(it);
            bob_items.push(it);
        }
        let mut expected_alice_only = HashSet::new();
        let mut expected_bob_only = HashSet::new();
        for i in 200..212u32 {
            let it = item(1_700_001_000 + u64::from(i), i);
            alice_items.push(it);
            expected_alice_only.insert(it.id);
        }
        for i in 300..315u32 {
            let it = item(1_700_002_000 + u64::from(i), i);
            bob_items.push(it);
            expected_bob_only.insert(it.id);
        }

        let mut alice_mgr = NegentropySyncManager::new();
        let mut bob_mgr = NegentropySyncManager::new();

        let mut next_req = alice_mgr
            .start_session(
                bob,
                [0x11; 16],
                ns,
                NegentropyStorage::from_items(alice_items),
                usize::MAX,
                now,
            )
            .expect("start session");

        let mut alice_have = HashSet::new();
        let mut alice_need = HashSet::new();
        let mut rounds = 0;

        loop {
            rounds += 1;
            assert!(rounds <= 16, "reconciliation must converge quickly");
            let wire_req = next_req.encode().expect("encode req");
            assert!(wire_req.starts_with(NEGENTROPY_SYNC_PREFIX));
            assert!(wire_req.len() <= crate::dm::BASELINE_MAX_PAYLOAD_BYTES);
            let decoded_req = NegentropySyncPacket::decode(&wire_req).expect("decode req");

            let resp_out = bob_mgr
                .handle_request(alice, &decoded_req, usize::MAX, now, |_, _| {
                    Some(NegentropyStorage::from_items(bob_items.clone()))
                })
                .expect("bob handle_request");
            let reply_pkt = resp_out.reply.expect("bob replies");

            let wire_resp = reply_pkt.encode().expect("encode resp");
            assert!(wire_resp.len() <= crate::dm::BASELINE_MAX_PAYLOAD_BYTES);
            let decoded_resp = NegentropySyncPacket::decode(&wire_resp).expect("decode resp");

            let init_out = alice_mgr
                .handle_response(bob, &decoded_resp, now)
                .expect("alice handle_response");
            alice_have.extend(init_out.have_ids);
            alice_need.extend(init_out.need_ids);
            if init_out.done {
                let close_pkt = init_out.reply.expect("explicit Close packet");
                assert_eq!(close_pkt.kind, NegentropyPacketKind::Close);
                let close_wire = close_pkt.encode().expect("encode close");
                let decoded_close =
                    NegentropySyncPacket::decode(&close_wire).expect("decode close");
                let close_out = bob_mgr
                    .handle_request(alice, &decoded_close, 4096, now, |_, _| {
                        panic!("Close must not invoke build_storage")
                    })
                    .expect("bob handles close");
                assert!(close_out.done);
                assert!(close_out.reply.is_none());
                break;
            }
            next_req = init_out.reply.expect("follow-up request");
        }

        assert_eq!(alice_have, expected_alice_only);
        assert_eq!(alice_need, expected_bob_only);
        assert_eq!(alice_mgr.active_session_count(), 0);
        assert_eq!(bob_mgr.active_session_count(), 0);
    }

    #[test]
    fn negentropy_carrier_isolates_pools_evicts_stale_peer_responder_and_denies_namespace() {
        let now = Instant::now();
        let alice = agent(1);
        let bob = agent(2);
        let mallory = agent(3);
        let mut mgr = NegentropySyncManager::new();

        let pkt = mgr
            .start_session(
                bob,
                [0x22; 16],
                NegentropyNamespace::DirectoryCards,
                NegentropyStorage::from_items(vec![item(10, 1)]),
                4096,
                now,
            )
            .expect("start");
        let wire = pkt.encode().expect("encode");
        let mut trailing = wire.clone();
        trailing.push(0x01);
        assert_eq!(
            NegentropySyncPacket::decode(&trailing),
            Err(NegentropyCarrierError::TrailingBytes(1))
        );

        let mut future = wire;
        future[NEGENTROPY_SYNC_PREFIX.len()] = 9;
        assert_eq!(
            NegentropySyncPacket::decode(&future),
            Err(NegentropyCarrierError::UnsupportedVersion(9))
        );

        let mut bad_enum = Vec::from(NEGENTROPY_SYNC_PREFIX);
        bad_enum.push(NEGENTROPY_SYNC_VERSION);
        bad_enum.extend_from_slice(&[0u8; 16]);
        bad_enum.push(99);
        assert_eq!(
            NegentropySyncPacket::decode(&bad_enum),
            Err(NegentropyCarrierError::UnknownVariant)
        );

        let spoofed_resp = NegentropySyncPacket {
            session_id: [0x22; 16],
            namespace: NegentropyNamespace::DirectoryCards,
            kind: NegentropyPacketKind::Response,
            frame: pkt.frame.clone(),
        };
        assert_eq!(
            mgr.handle_response(mallory, &spoofed_resp, now),
            Err(NegentropyCarrierError::UnknownSession)
        );

        let denied = mgr.handle_request(mallory, &pkt, 4096, now, |_, _| None);
        assert_eq!(denied, Err(NegentropyCarrierError::NamespaceDenied));
        assert_eq!(mgr.active_responder_count(), 0);

        // Fill responder pool completely across 16 peers; local start_session
        // still succeeds because initiator and responder pools are isolated.
        for peer_byte in 10u8..26u8 {
            let p = agent(peer_byte);
            for slot in 0..MAX_NEGENTROPY_SESSIONS_PER_PEER {
                let mut req = pkt.clone();
                req.session_id = [slot as u8; 16];
                mgr.handle_request(p, &req, 4096, now, |_, _| {
                    Some(NegentropyStorage::from_items(vec![item(99, 99)]))
                })
                .expect("responder admits");
            }
        }
        assert_eq!(
            mgr.active_responder_count(),
            MAX_RESPONDER_NEGENTROPY_SESSIONS
        );

        // A 5th differing group sync from an existing peer evicts its own oldest
        // responder slot rather than deadlocking on lost Close frames.
        let mut fifth = pkt.clone();
        fifth.session_id = [0x99; 16];
        mgr.handle_request(
            agent(10),
            &fifth,
            4096,
            now + Duration::from_secs(1),
            |_, _| Some(NegentropyStorage::from_items(vec![item(99, 99)])),
        )
        .expect("5th sync evicts peer's oldest idle responder slot");
        assert_eq!(
            mgr.active_responder_count(),
            MAX_RESPONDER_NEGENTROPY_SESSIONS
        );

        // A brand-new peer is rejected when responder pool is full.
        assert_eq!(
            mgr.handle_request(alice, &pkt, 4096, now, |_, _| {
                Some(NegentropyStorage::from_items(vec![item(99, 99)]))
            }),
            Err(NegentropyCarrierError::SessionQuotaExceeded)
        );

        // Local initiator pool is unaffected by full responder pool.
        assert!(mgr
            .start_session(
                alice,
                [0xAA; 16],
                NegentropyNamespace::DirectoryCards,
                NegentropyStorage::from_items(Vec::new()),
                4096,
                now,
            )
            .is_ok());
    }

    #[test]
    fn capability_bits_26_and_27_are_route_gated_fail_closed_and_recognized_as_typed_prefixes() {
        let _guard = crate::wire_compat::unknown_variant_test_guard();
        use crate::dm::{CapabilityRegistry, DmError};
        use crate::dm_capability::CapabilityStore;
        use crate::dm_inbox::recognized_production_typed_prefix;
        use crate::leaf_protocol::{
            LeafFilterMessage, LeafFilterOp, LeafLightPushMessage, LEAF_FILTER_PREFIX,
            LEAF_LIGHTPUSH_PREFIX,
        };

        assert!(!CapabilityRegistry::current().supports(CapabilityRegistry::NEGENTROPY_SYNC_V1));
        assert!(
            !CapabilityRegistry::current().supports(CapabilityRegistry::LEAF_FILTER_LIGHTPUSH_V1)
        );

        let with_neg = CapabilityRegistry::advertised([NEGENTROPY_SYNC_PREFIX]);
        assert!(with_neg.supports(CapabilityRegistry::NEGENTROPY_SYNC_V1));
        assert!(!with_neg.supports(CapabilityRegistry::LEAF_FILTER_LIGHTPUSH_V1));

        let with_only_flt = CapabilityRegistry::advertised([LEAF_FILTER_PREFIX]);
        assert!(!with_only_flt.supports(CapabilityRegistry::LEAF_FILTER_LIGHTPUSH_V1));

        let with_leaf = CapabilityRegistry::advertised([LEAF_FILTER_PREFIX, LEAF_LIGHTPUSH_PREFIX]);
        assert!(with_leaf.supports(CapabilityRegistry::LEAF_FILTER_LIGHTPUSH_V1));
        assert!(!with_leaf.supports(CapabilityRegistry::NEGENTROPY_SYNC_V1));

        assert!(recognized_production_typed_prefix(b"X0XNS1\x01"));
        assert!(recognized_production_typed_prefix(b"X0XFLT\x01"));
        assert!(recognized_production_typed_prefix(b"X0XLTP\x01"));

        let store = CapabilityStore::new();
        let peer = agent(7);
        let now = Instant::now();
        assert!(matches!(
            store.require_payload_capability_at(&peer, b"X0XNS1\x01body", now),
            Err(DmError::RecipientCapabilityUnavailable {
                capability: "negentropy_sync_v1"
            })
        ));
        assert!(matches!(
            store.require_payload_capability_at(&peer, b"X0XFLT\x01body", now),
            Err(DmError::RecipientCapabilityUnavailable {
                capability: "leaf_filter_lightpush_v1"
            })
        ));
        assert!(matches!(
            store.require_payload_capability_at(&peer, b"X0XLTP\x01body", now),
            Err(DmError::RecipientCapabilityUnavailable {
                capability: "leaf_filter_lightpush_v1"
            })
        ));

        // Verified advert without bits 26/27 returns RecipientUpgradeRequired.
        let legacy_reg = CapabilityRegistry::current();
        assert!(matches!(
            legacy_reg.require_payload(b"X0XNS1\x01body"),
            Err(DmError::RecipientUpgradeRequired {
                capability: "negentropy_sync_v1"
            })
        ));
        assert!(matches!(
            legacy_reg.require_payload(b"X0XFLT\x01body"),
            Err(DmError::RecipientUpgradeRequired {
                capability: "leaf_filter_lightpush_v1"
            })
        ));
        assert!(matches!(
            legacy_reg.require_payload(b"X0XLTP\x01body"),
            Err(DmError::RecipientUpgradeRequired {
                capability: "leaf_filter_lightpush_v1"
            })
        ));

        let mut bad_flt = LeafFilterMessage::Request {
            request_id: 1,
            op: LeafFilterOp::Ping,
        }
        .encode()
        .expect("encode flt");
        bad_flt[LEAF_FILTER_PREFIX.len()] = 9;
        assert_eq!(
            LeafFilterMessage::decode(&bad_flt),
            Err(crate::leaf_protocol::LeafProtocolError::UnsupportedVersion(
                9
            ))
        );

        let mut bad_ltp = LeafLightPushMessage::Request {
            request_id: 1,
            topic: "x0x.t".to_string(),
            payload: vec![1],
        }
        .encode()
        .expect("encode ltp");
        bad_ltp[LEAF_LIGHTPUSH_PREFIX.len()] = 9;
        assert_eq!(
            LeafLightPushMessage::decode(&bad_ltp),
            Err(crate::leaf_protocol::LeafProtocolError::UnsupportedVersion(
                9
            ))
        );

        let mut bad_ns = NegentropySyncPacket {
            session_id: [1; 16],
            namespace: NegentropyNamespace::DirectoryCards,
            kind: NegentropyPacketKind::Request,
            frame: b"X0XNEG\x01".to_vec(),
        }
        .encode()
        .expect("encode ns");
        bad_ns[NEGENTROPY_SYNC_PREFIX.len()] = 9;
        assert_eq!(
            NegentropySyncPacket::decode(&bad_ns),
            Err(NegentropyCarrierError::UnsupportedVersion(9))
        );
    }
}
