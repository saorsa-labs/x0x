//! Typed DM carrier and bounded session manager for live Negentropy (`X0XNS1`)
//! range reconciliation (`#2188`, Wave 4 Slice 6).
//!
//! Wraps [`crate::negentropy::NegentropySession`] frames (`X0XNEG`) with a
//! 16-byte session identifier, typed reconciliation namespace, and responder
//! direction flag so peers can multiplex concurrent multi-round `O(d log N)`
//! reconciliations over direct streams without full-snapshot `StateRequest`
//! floods.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::identity::AgentId;
use crate::negentropy::{
    NegentropyError, NegentropyRole, NegentropySession, NegentropyStorage,
    MAX_NEGENTROPY_WIRE_BYTES, MIN_NEGENTROPY_FRAME_BYTES, NEGENTROPY_WIRE_PREFIX,
};

/// Wire prefix for multiplexed Negentropy sync carrier frames.
pub const NEGENTROPY_SYNC_PREFIX: &[u8] = b"X0XNS1";

/// Current wire version byte for `X0XNS1` carrier frames.
pub const NEGENTROPY_SYNC_VERSION: u8 = 1;

/// Hard upper bound on serialized `X0XNS1` carrier frame size (256 KiB + 128 B header).
pub const MAX_NEGENTROPY_SYNC_WIRE_BYTES: usize = MAX_NEGENTROPY_WIRE_BYTES + 128;

/// Maximum concurrent Negentropy sessions retained locally across all peers.
pub const MAX_CONCURRENT_NEGENTROPY_SESSIONS: usize = 64;

/// Maximum concurrent Negentropy sessions per remote peer.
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

/// Wire packet carried under the `X0XNS1` typed-DM prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegentropySyncPacket {
    /// Initiator-generated 16-byte session identifier.
    pub session_id: [u8; 16],
    /// Reconciled dataset namespace.
    pub namespace: NegentropyNamespace,
    /// `false` for initiator → responder, `true` for responder → initiator.
    pub is_response: bool,
    /// Exact `X0XNEG` v1 frame produced by [`NegentropySession`].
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

    /// `postcard` encode failed.
    #[error("negentropy sync carrier encode failed: {0}")]
    Encode(String),

    /// `postcard` decode failed.
    #[error("negentropy sync carrier decode failed: {0}")]
    Decode(String),

    /// Trailing bytes remained after canonical `postcard` body (ADR 0085).
    #[error("negentropy sync carrier frame contains {0} trailing byte(s)")]
    TrailingBytes(usize),

    /// Embedded inner frame does not start with `X0XNEG` or exceeds cap.
    #[error("invalid inner negentropy frame")]
    InvalidInnerFrame,

    /// Session quota (global or per-peer) exceeded.
    #[error("negentropy session quota exceeded")]
    SessionQuotaExceeded,

    /// Session ID already exists locally.
    #[error("negentropy session already exists")]
    DuplicateSession,

    /// Packet referenced an unknown, expired, mismatched-peer, or mismatched-namespace session.
    #[error("unknown or mismatched negentropy session")]
    UnknownSession,

    /// Direction flag (`is_response`) does not match local session role.
    #[error("unexpected negentropy packet direction")]
    WrongDirection,

    /// Underlying [`NegentropySession`] protocol error.
    #[error(transparent)]
    Protocol(#[from] NegentropyError),
}

impl NegentropySyncPacket {
    /// Encode into a versioned `X0XNS1` wire frame.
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
            let _ = crate::wire_compat::note_unknown(
                "NegentropySyncPacket",
                format!("negentropy sync version {version}"),
            );
            return Err(NegentropyCarrierError::UnsupportedVersion(version));
        }
        let body = &bytes[NEGENTROPY_SYNC_PREFIX.len() + 1..];
        let (packet, remainder) = postcard::take_from_bytes::<Self>(body)
            .map_err(|e| NegentropyCarrierError::Decode(e.to_string()))?;
        if !remainder.is_empty() {
            return Err(NegentropyCarrierError::TrailingBytes(remainder.len()));
        }
        packet.validate()?;
        Ok(packet)
    }

    fn validate(&self) -> Result<(), NegentropyCarrierError> {
        if self.frame.len() > MAX_NEGENTROPY_WIRE_BYTES
            || !self.frame.starts_with(NEGENTROPY_WIRE_PREFIX)
        {
            return Err(NegentropyCarrierError::InvalidInnerFrame);
        }
        Ok(())
    }
}

/// Outcome of processing one inbound `X0XNS1` packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegentropyInboundOutcome {
    /// Reply packet to transmit back to the peer, if another round is required.
    pub reply: Option<NegentropySyncPacket>,
    /// Newly discovered local IDs that the remote peer lacks.
    pub have_ids: Vec<[u8; 32]>,
    /// Newly discovered remote IDs that this node lacks.
    pub need_ids: Vec<[u8; 32]>,
    /// `true` once reconciliation has converged and the session was removed.
    pub done: bool,
}

#[derive(Debug)]
struct ActiveSession {
    peer: AgentId,
    namespace: NegentropyNamespace,
    role: NegentropyRole,
    session: NegentropySession,
    last_activity: Instant,
}

/// Bounded multi-peer manager for concurrent `X0XNS1` Negentropy sessions.
#[derive(Debug, Default)]
pub struct NegentropySyncManager {
    sessions: HashMap<(AgentId, [u8; 16]), ActiveSession>,
}

impl NegentropySyncManager {
    /// Create an empty session manager.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Evict sessions that have been idle longer than [`NEGENTROPY_SESSION_TTL`].
    pub fn evict_expired(&mut self, now: Instant) {
        self.sessions
            .retain(|_, s| now.saturating_duration_since(s.last_activity) < NEGENTROPY_SESSION_TTL);
    }

    /// Number of active sessions currently tracked.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    fn check_quota(&mut self, peer: AgentId, now: Instant) -> Result<(), NegentropyCarrierError> {
        self.evict_expired(now);
        if self.sessions.len() >= MAX_CONCURRENT_NEGENTROPY_SESSIONS {
            return Err(NegentropyCarrierError::SessionQuotaExceeded);
        }
        let peer_count = self.sessions.keys().filter(|(p, _)| *p == peer).count();
        if peer_count >= MAX_NEGENTROPY_SESSIONS_PER_PEER {
            return Err(NegentropyCarrierError::SessionQuotaExceeded);
        }
        Ok(())
    }

    /// Start an initiator session for `(peer, namespace)` and return the initial
    /// `X0XNS1` request packet.
    pub fn start_session(
        &mut self,
        peer: AgentId,
        session_id: [u8; 16],
        namespace: NegentropyNamespace,
        storage: NegentropyStorage,
        max_frame_bytes: usize,
        now: Instant,
    ) -> Result<NegentropySyncPacket, NegentropyCarrierError> {
        self.check_quota(peer, now)?;
        let key = (peer, session_id);
        if self.sessions.contains_key(&key) {
            return Err(NegentropyCarrierError::DuplicateSession);
        }
        let mut session = NegentropySession::new_initiator(
            storage,
            max_frame_bytes.clamp(MIN_NEGENTROPY_FRAME_BYTES, MAX_NEGENTROPY_WIRE_BYTES),
        )?;
        let frame = session.initiate()?;
        self.sessions.insert(
            key,
            ActiveSession {
                peer,
                namespace,
                role: NegentropyRole::Initiator,
                session,
                last_activity: now,
            },
        );
        Ok(NegentropySyncPacket {
            session_id,
            namespace,
            is_response: false,
            frame,
        })
    }

    /// Process an inbound initiator request (`is_response == false`) on the responder.
    ///
    /// Lazily constructs a responder session via `build_storage` on the first
    /// packet of `session_id` (enforcing global and per-peer session quotas).
    pub fn handle_request<F>(
        &mut self,
        peer: AgentId,
        packet: &NegentropySyncPacket,
        max_frame_bytes: usize,
        now: Instant,
        build_storage: F,
    ) -> Result<NegentropyInboundOutcome, NegentropyCarrierError>
    where
        F: FnOnce(NegentropyNamespace) -> NegentropyStorage,
    {
        if packet.is_response {
            return Err(NegentropyCarrierError::WrongDirection);
        }
        self.evict_expired(now);
        let key = (peer, packet.session_id);
        if !self.sessions.contains_key(&key) {
            self.check_quota(peer, now)?;
            let storage = build_storage(packet.namespace);
            let session = NegentropySession::new_responder(
                storage,
                max_frame_bytes.clamp(MIN_NEGENTROPY_FRAME_BYTES, MAX_NEGENTROPY_WIRE_BYTES),
            )?;
            self.sessions.insert(
                key,
                ActiveSession {
                    peer,
                    namespace: packet.namespace,
                    role: NegentropyRole::Responder,
                    session,
                    last_activity: now,
                },
            );
        }

        let entry = self
            .sessions
            .get_mut(&key)
            .ok_or(NegentropyCarrierError::UnknownSession)?;
        if entry.peer != peer
            || entry.namespace != packet.namespace
            || entry.role != NegentropyRole::Responder
        {
            return Err(NegentropyCarrierError::UnknownSession);
        }
        entry.last_activity = now;
        let step = match entry.session.reconcile(&packet.frame) {
            Ok(step) => step,
            Err(err) => {
                self.sessions.remove(&key);
                return Err(NegentropyCarrierError::Protocol(err));
            }
        };
        let done = step.done;
        if done {
            self.sessions.remove(&key);
        }
        let reply = step.next_message.map(|frame| NegentropySyncPacket {
            session_id: packet.session_id,
            namespace: packet.namespace,
            is_response: true,
            frame,
        });
        Ok(NegentropyInboundOutcome {
            reply,
            have_ids: step.have_ids,
            need_ids: step.need_ids,
            done,
        })
    }

    /// Process an inbound responder reply (`is_response == true`) on the initiator.
    pub fn handle_response(
        &mut self,
        peer: AgentId,
        packet: &NegentropySyncPacket,
        now: Instant,
    ) -> Result<NegentropyInboundOutcome, NegentropyCarrierError> {
        if !packet.is_response {
            return Err(NegentropyCarrierError::WrongDirection);
        }
        self.evict_expired(now);
        let key = (peer, packet.session_id);
        let entry = self
            .sessions
            .get_mut(&key)
            .ok_or(NegentropyCarrierError::UnknownSession)?;
        if entry.peer != peer
            || entry.namespace != packet.namespace
            || entry.role != NegentropyRole::Initiator
        {
            return Err(NegentropyCarrierError::UnknownSession);
        }
        entry.last_activity = now;
        let step = match entry.session.reconcile(&packet.frame) {
            Ok(step) => step,
            Err(err) => {
                self.sessions.remove(&key);
                return Err(NegentropyCarrierError::Protocol(err));
            }
        };
        let done = step.done;
        if done {
            self.sessions.remove(&key);
        }
        let reply = step.next_message.map(|frame| NegentropySyncPacket {
            session_id: packet.session_id,
            namespace: packet.namespace,
            is_response: false,
            frame,
        });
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
    fn negentropy_carrier_multi_round_sync_converges_and_reaps_sessions() {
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
                4096,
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
            let decoded_req = NegentropySyncPacket::decode(&wire_req).expect("decode req");

            let resp_out = bob_mgr
                .handle_request(alice, &decoded_req, 4096, now, |_| {
                    NegentropyStorage::from_items(bob_items.clone())
                })
                .expect("bob handle_request");
            let reply_pkt = resp_out.reply.expect("bob replies");

            let wire_resp = reply_pkt.encode().expect("encode resp");
            let decoded_resp = NegentropySyncPacket::decode(&wire_resp).expect("decode resp");

            let init_out = alice_mgr
                .handle_response(bob, &decoded_resp, now)
                .expect("alice handle_response");
            alice_have.extend(init_out.have_ids);
            alice_need.extend(init_out.need_ids);
            if init_out.done {
                assert!(init_out.reply.is_none());
                break;
            }
            next_req = init_out.reply.expect("follow-up request");
        }

        assert_eq!(alice_have, expected_alice_only);
        assert_eq!(alice_need, expected_bob_only);
        assert_eq!(alice_mgr.active_session_count(), 0);
        bob_mgr.evict_expired(now + NEGENTROPY_SESSION_TTL + Duration::from_secs(1));
        assert_eq!(bob_mgr.active_session_count(), 0);
    }

    #[test]
    fn negentropy_carrier_enforces_adr0085_trailing_bytes_peer_binding_and_quotas() {
        let now = Instant::now();
        let bob = agent(2);
        let mallory = agent(3);
        let mut alice_mgr = NegentropySyncManager::new();

        let pkt = alice_mgr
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

        let spoofed_resp = NegentropySyncPacket {
            session_id: [0x22; 16],
            namespace: NegentropyNamespace::DirectoryCards,
            is_response: true,
            frame: pkt.frame.clone(),
        };
        assert_eq!(
            alice_mgr.handle_response(mallory, &spoofed_resp, now),
            Err(NegentropyCarrierError::UnknownSession)
        );

        for idx in 1..MAX_NEGENTROPY_SESSIONS_PER_PEER {
            alice_mgr
                .start_session(
                    bob,
                    [idx as u8; 16],
                    NegentropyNamespace::DirectoryCards,
                    NegentropyStorage::from_items(Vec::new()),
                    4096,
                    now,
                )
                .expect("within per-peer quota");
        }
        assert_eq!(
            alice_mgr.start_session(
                bob,
                [0xFF; 16],
                NegentropyNamespace::DirectoryCards,
                NegentropyStorage::from_items(Vec::new()),
                4096,
                now,
            ),
            Err(NegentropyCarrierError::SessionQuotaExceeded)
        );
        assert!(alice_mgr
            .start_session(
                bob,
                [0xFF; 16],
                NegentropyNamespace::DirectoryCards,
                NegentropyStorage::from_items(Vec::new()),
                4096,
                now + NEGENTROPY_SESSION_TTL + Duration::from_secs(1),
            )
            .is_ok());
    }

    #[test]
    fn capability_bits_26_and_27_are_route_gated_fail_closed_and_recognized_as_typed_prefixes() {
        use crate::dm::CapabilityRegistry;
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
            Err(crate::dm::DmError::RecipientCapabilityUnavailable {
                capability: "negentropy_sync_v1"
            })
        ));
        assert!(matches!(
            store.require_payload_capability_at(&peer, b"X0XFLT\x01body", now),
            Err(crate::dm::DmError::RecipientCapabilityUnavailable {
                capability: "leaf_filter_lightpush_v1"
            })
        ));
        assert!(matches!(
            store.require_payload_capability_at(&peer, b"X0XLTP\x01body", now),
            Err(crate::dm::DmError::RecipientCapabilityUnavailable {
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
            is_response: false,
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
