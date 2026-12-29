//! Call lifecycle signalling (ADR-0073 slice 1, #892).
//!
//! This module holds the *lifecycle*: invite, accept, reject, hangup, the
//! 30 s missed-call timeout, and the access-control gate that decides
//! whether an invite rings. Media attaches to an accepted call through
//! `GET /calls/:id/media` (`voice` feature), which asks
//! [`crate::calls::CallRegistry::media_session`] for admission.
//!
//! # Wire format (ADR-0073 decision 2)
//!
//! Lifecycle frames are additive `x0x_call_*` extension frames on the
//! existing voice DM channel: the payload is
//! [`crate::history::classify::VOICE_SIGNALING_DM_PREFIX`]
//! (`x0x-voice-sig-v1\n`) followed by a JSON object whose `"type"` tag is
//! one of `x0x_call_invite`, `x0x_call_accept`, `x0x_call_reject`,
//! `x0x_call_hangup`. Every frame carries `call_id` and the media kinds.
//! The prefix keeps them Ephemeral under ADR-0023. Old peers ignore them:
//! a pre-extension `X0xSignaling` reader fails `SignalingMessage` decoding
//! on the unknown tag and drops the frame, and the ADR-0042 datagram
//! advert listener only matches its own `x0x_datagram_cap` tag.
//!
//! # Access control (ADR-0073 decision 4)
//!
//! An invite rings only if the caller passes the gates its media would
//! hit: the identity gate (`streams::stream_gate` — not revoked, not
//! expired, trust `Accept`) and, when the connect ACL is Enabled, the
//! `stream_acl_gate` pair check. Anything else is refused without
//! ringing, counted, and surfaced locally as `call.state{ended: refused}`
//! (at most one event per peer per minute; the counters see every refusal).
//! [`crate::calls::CallRegistry::on_invite`] is the single enforcement point that turns
//! a gate verdict into "ring" or "refuse".
//!
//! The outbound gate applies those same checks before an invite or an
//! accept is sent. A callee that fails only on trust is admitted when it
//! holds a live `Call` ShareGrant (#1120). Revocation, expiry, pairing
//! and an Enabled connect ACL stay in force.
//!
//! After a restart the discovery cache is empty, so both gates also accept a
//! usable ADR 0089 evidence record as proof of the peer's machine (#2913).
//! The media gate does not.
//!
//! A refused caller is told nothing, with one exception: a locally trusted
//! caller refused as `not_verified` gets a hangup with the reason
//! [`crate::calls::NOT_VERIFIED_REASON`], so that it does not keep ringing.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::NetworkError;
use crate::identity::{AgentId, MachineId};

pub use crate::history::classify::VOICE_SIGNALING_DM_PREFIX as CALL_FRAME_PREFIX;

/// Unanswered invites end as `missed` after this long (ADR-0073 §3).
pub const INVITE_TIMEOUT_MS: u64 = 30_000;

/// `reason` of the hangup that tells a trusted caller its invite could not
/// be verified yet. Peers that do not know it see an ordinary hangup.
pub const NOT_VERIFIED_REASON: &str = "not_verified";

/// Maximum concurrently live (not ended) calls. Bounds memory against an
/// invite flood from gate-passing peers; excess invites are dropped and
/// counted, excess outgoing calls are refused with [`CallError::TooManyCalls`].
pub const MAX_LIVE_CALLS: usize = 8;

/// Maximum incoming calls one peer may have ringing at once, so a single
/// peer cannot hold every [`MAX_LIVE_CALLS`] slot. Excess invites are
/// dropped and counted.
pub const MAX_RINGING_PER_PEER: usize = 2;

/// Minimum spacing of local `refused` events for one peer. Refusals in
/// between are counted but not broadcast.
pub const REFUSED_EVENT_INTERVAL_MS: u64 = 60_000;

/// Peers tracked for [`REFUSED_EVENT_INTERVAL_MS`]. An unverified caller's
/// agent id is self-asserted, so a flood can use a fresh id per invite;
/// once this many peers are inside the interval, refusals from further
/// peers are only counted.
const MAX_REFUSED_EVENT_PEERS: usize = 64;

/// Ended calls retained for `GET /calls` (oldest pruned first).
pub const MAX_ENDED_RETAINED: usize = 32;

/// Most entries kept from a `video_codecs` list.
pub const MAX_VIDEO_CODECS: usize = 16;

/// Longest `video_codecs` entry, in bytes.
pub const MAX_VIDEO_CODEC_LEN: usize = 64;

/// Whether a `video_codecs` list is within bounds: at most
/// [`MAX_VIDEO_CODECS`] entries of 1 to [`MAX_VIDEO_CODEC_LEN`] ASCII
/// letters, digits, `.`, `-` or `_`. Clients may show a peer's names, so
/// markup is refused. The names themselves are for the applications.
#[must_use]
pub fn valid_video_codecs(codecs: &[String]) -> bool {
    codecs.len() <= MAX_VIDEO_CODECS
        && codecs.iter().all(|codec| {
            (1..=MAX_VIDEO_CODEC_LEN).contains(&codec.len())
                && codec
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
}

/// The list to keep from a peer. One out of bounds counts as absent, so it
/// cannot stop the call from ringing.
fn peer_video_codecs(codecs: &[String]) -> Vec<String> {
    if valid_video_codecs(codecs) {
        codecs.to_vec()
    } else {
        Vec::new()
    }
}

/// Media kinds a call carries. Slice 1 always requests audio; `video` is
/// the caller's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaKinds {
    /// Audio requested.
    #[serde(default)]
    pub audio: bool,
    /// Video requested.
    #[serde(default)]
    pub video: bool,
}

/// What an invite asks for. [`MediaKinds`] alone converts into an offer that
/// names no video codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallOffer<'a> {
    /// Requested media kinds.
    pub media: MediaKinds,
    /// Video codecs the caller can use, best first.
    pub video_codecs: &'a [String],
}

impl From<MediaKinds> for CallOffer<'_> {
    fn from(media: MediaKinds) -> Self {
        Self {
            media,
            video_codecs: &[],
        }
    }
}

/// One `x0x_call_*` lifecycle frame. Unknown fields are ignored so richer
/// future frames still decode (additive contract).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
#[non_exhaustive]
pub enum CallFrame {
    /// Caller → callee: ring.
    #[serde(rename = "x0x_call_invite")]
    Invite {
        /// Call identifier (32 lowercase hex chars).
        call_id: String,
        /// Requested media kinds.
        media: MediaKinds,
        /// Video codecs the caller can use, best first.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        video_codecs: Vec<String>,
    },
    /// Callee → caller: answered.
    #[serde(rename = "x0x_call_accept")]
    Accept {
        /// Call identifier.
        call_id: String,
        /// Media kinds the callee accepts.
        media: MediaKinds,
        /// Video codecs the callee chose from the caller's list, best first.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        video_codecs: Vec<String>,
    },
    /// Callee → caller: declined.
    #[serde(rename = "x0x_call_reject")]
    Reject {
        /// Call identifier.
        call_id: String,
        /// Media kinds of the declined call.
        media: MediaKinds,
    },
    /// Either side: end the call (also cancels a ringing invite).
    #[serde(rename = "x0x_call_hangup")]
    Hangup {
        /// Call identifier.
        call_id: String,
        /// Media kinds of the ended call.
        media: MediaKinds,
        /// Optional machine-readable reason (e.g. `missed`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

impl CallFrame {
    /// The frame's call identifier.
    #[must_use]
    pub fn call_id(&self) -> &str {
        match self {
            Self::Invite { call_id, .. }
            | Self::Accept { call_id, .. }
            | Self::Reject { call_id, .. }
            | Self::Hangup { call_id, .. } => call_id,
        }
    }

    /// Encode as a DM payload (`prefix || json`).
    ///
    /// # Errors
    /// Returns the serde error if encoding fails (it cannot for these types).
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        let body = serde_json::to_vec(self)?;
        let mut payload = Vec::with_capacity(CALL_FRAME_PREFIX.len() + body.len());
        payload.extend_from_slice(CALL_FRAME_PREFIX);
        payload.extend_from_slice(&body);
        Ok(payload)
    }

    /// Decode a DM payload. Returns `None` for anything that is not a
    /// well-formed `x0x_call_*` frame with a valid `call_id` — other voice
    /// signalling (upstream `SignalingMessage`s, the datagram advert,
    /// future extensions) is left to its own consumers.
    #[must_use]
    pub fn decode(payload: &[u8]) -> Option<Self> {
        let body = payload.strip_prefix(CALL_FRAME_PREFIX)?;
        // #1604: an unknown `x0x_call_*` frame is counted and logged; other
        // signalling under the same prefix stays quiet.
        let frame: Self = crate::wire_compat::decode_json("CallFrame", "x0x_call_", body).ok()?;
        is_valid_call_id(frame.call_id()).then_some(frame)
    }
}

/// A fresh random call identifier (128 bits, lowercase hex).
#[must_use]
pub fn new_call_id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

/// Whether `id` has the call-id shape (exactly 32 lowercase hex chars).
#[must_use]
pub fn is_valid_call_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Which side placed the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallDirection {
    /// This daemon placed the call.
    Outgoing,
    /// A peer called this daemon.
    Incoming,
}

/// Call lifecycle state (ADR-0073 §3 `call.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallState {
    /// Invite sent / received, not yet answered.
    Ringing,
    /// Answered; no media frame has moved yet. A daemon built without the
    /// `voice` feature has no media path, so its calls stay here.
    Connecting,
    /// Media has flowed through this daemon in at least one direction.
    Active,
    /// Ended; see [`EndReason`].
    Ended,
}

/// Why a call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// This side hung up (or cancelled its ringing invite).
    Hangup,
    /// The peer hung up.
    RemoteHangup,
    /// This side declined the incoming invite.
    Rejected,
    /// The peer declined our invite.
    RemoteRejected,
    /// The peer could not verify us yet, so our invite did not ring. This
    /// can happen soon after the peer restarts; the call can be retried.
    NotVerified,
    /// Nobody answered within [`INVITE_TIMEOUT_MS`].
    Missed,
    /// The caller failed the access-control gate; it never rang.
    Refused,
    /// A lifecycle frame could not be delivered to the peer.
    Failed,
}

/// Why an invite (or outgoing call) was refused at the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallRefusal {
    /// Peer agent or machine is revoked.
    Revoked,
    /// No verified identity binding (unknown machine, expired cert, dead
    /// pairing, or unverified DM).
    NotVerified,
    /// Trust decision is not `Accept` (Unknown, Known, blocked, machine
    /// mismatch).
    Untrusted,
    /// Connect ACL is Enabled and the `(agent, machine)` pair is unlisted.
    NotInConnectAcl,
}

impl CallRefusal {
    /// Map a stream-gate error onto a refusal reason. Anything that is not
    /// an explicit revoke / trust / ACL denial fails closed as
    /// [`CallRefusal::NotVerified`].
    #[must_use]
    pub fn from_gate_error(err: &NetworkError) -> Self {
        match err {
            NetworkError::PeerRevoked { .. } => Self::Revoked,
            NetworkError::PeerTrustRejected { .. } => Self::Untrusted,
            NetworkError::PeerNotInConnectAcl { .. } => Self::NotInConnectAcl,
            _ => Self::NotVerified,
        }
    }
}

/// Serializable view of one call — the `call` object in REST responses
/// and the `data` of `call.incoming` / `call.state` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallSnapshot {
    /// Call identifier.
    pub call_id: String,
    /// The remote agent (64 lowercase hex chars).
    pub peer: String,
    /// Which side placed the call.
    pub direction: CallDirection,
    /// Requested media kinds.
    pub media: MediaKinds,
    /// Video codecs the caller offered, best first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub video_codecs: Vec<String>,
    /// Video codecs the callee accepted, best first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub accepted_video_codecs: Vec<String>,
    /// Lifecycle state.
    pub state: CallState,
    /// Set iff `state == ended`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<EndReason>,
    /// Set on `refused` events: which gate refused the caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<CallRefusal>,
    /// Unix ms when the call was created locally.
    pub created_at_ms: u64,
    /// Unix ms of the last state change.
    pub updated_at_ms: u64,
}

/// A local event for the `/events` SSE and `/ws` channels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallEvent {
    /// `call.incoming` — an invite passed the gate and is ringing.
    Incoming(CallSnapshot),
    /// `call.state` — a lifecycle transition.
    State(CallSnapshot),
}

impl CallEvent {
    /// Event type name on the wire.
    #[must_use]
    pub fn event_type(&self) -> &'static str {
        match self {
            Self::Incoming(_) => "call.incoming",
            Self::State(_) => "call.state",
        }
    }

    /// The snapshot carried by the event.
    #[must_use]
    pub fn snapshot(&self) -> &CallSnapshot {
        match self {
            Self::Incoming(s) | Self::State(s) => s,
        }
    }
}

/// Errors from local lifecycle actions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// No call with that id.
    #[error("call not found")]
    NotFound,
    /// The action is not valid in the call's current state/direction.
    #[error("call is {0:?}; action not allowed")]
    InvalidState(CallState),
    /// [`MAX_LIVE_CALLS`] live calls already exist.
    #[error("too many live calls")]
    TooManyCalls,
}

/// Counters exposed on `GET /calls` (`stats`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CallStats {
    /// Invites received (any outcome).
    pub invites_received: u64,
    /// Invites that passed the gate and rang.
    pub invites_rang: u64,
    /// Invites refused at the gate (sum of the `refused_*` counters).
    pub invites_refused: u64,
    /// Refusals: revoked caller.
    pub refused_revoked: u64,
    /// Refusals: unverified caller.
    pub refused_not_verified: u64,
    /// Refusals: untrusted caller (Unknown trust included).
    pub refused_untrusted: u64,
    /// Refusals: connect-ACL pair not listed.
    pub refused_not_in_connect_acl: u64,
    /// Invites dropped because [`MAX_LIVE_CALLS`] were live.
    pub invites_dropped_capacity: u64,
    /// Invites dropped because the caller already had
    /// [`MAX_RINGING_PER_PEER`] calls ringing.
    pub invites_dropped_peer_limit: u64,
    /// Refusals that raised no local event (see
    /// [`REFUSED_EVENT_INTERVAL_MS`]); each is also in `invites_refused`.
    pub refused_events_suppressed: u64,
    /// Duplicate or colliding invites ignored.
    pub invites_ignored: u64,
    /// Calls that ended as missed.
    pub missed: u64,
}

#[derive(Debug, Clone)]
struct CallRecord {
    peer: AgentId,
    direction: CallDirection,
    media: MediaKinds,
    video_codecs: Vec<String>,
    accepted_video_codecs: Vec<String>,
    state: CallState,
    reason: Option<EndReason>,
    created_at_ms: u64,
    updated_at_ms: u64,
    /// Cancelled when the call ends, which closes its media session.
    ended: CancellationToken,
}

/// Outcome of a remote frame: local events plus an optional reply frame.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FrameOutcome {
    /// Events to broadcast locally.
    pub events: Vec<CallEvent>,
    /// Frame to send back to the peer, if any.
    pub reply: Option<CallFrame>,
}

/// Pure call-lifecycle state machine. Time is passed in (unix ms) so the
/// timeout path is unit-testable; the daemon owns I/O.
#[derive(Debug, Default)]
pub struct CallRegistry {
    calls: HashMap<String, CallRecord>,
    stats: CallStats,
    /// When each peer last raised a local `refused` event (unix ms).
    refused_event_at: HashMap<AgentId, u64>,
}

impl CallRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Counters snapshot.
    #[must_use]
    pub fn stats(&self) -> CallStats {
        self.stats
    }

    /// Snapshot of one call.
    #[must_use]
    pub fn get(&self, call_id: &str) -> Option<CallSnapshot> {
        self.calls.get(call_id).map(|r| snapshot(call_id, r))
    }

    /// All retained calls, newest first.
    #[must_use]
    pub fn list(&self) -> Vec<CallSnapshot> {
        let mut out: Vec<CallSnapshot> = self.calls.iter().map(|(id, r)| snapshot(id, r)).collect();
        out.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.call_id.cmp(&b.call_id))
        });
        out
    }

    fn live_count(&self) -> usize {
        self.calls
            .values()
            .filter(|r| r.state != CallState::Ended)
            .count()
    }

    fn ringing_from(&self, peer: &AgentId) -> usize {
        self.calls
            .values()
            .filter(|r| {
                r.peer == *peer
                    && r.direction == CallDirection::Incoming
                    && r.state == CallState::Ringing
            })
            .count()
    }

    /// Whether a refusal of `caller` may raise a local event now, recording
    /// it if so.
    fn admit_refused_event(&mut self, caller: AgentId, now_ms: u64) -> bool {
        // `now_ms` is wall-clock: `abs_diff` lets an entry lapse after a
        // backwards clock step instead of muting the peer until it catches up.
        self.refused_event_at
            .retain(|_, at| now_ms.abs_diff(*at) < REFUSED_EVENT_INTERVAL_MS);
        if self.refused_event_at.contains_key(&caller)
            || self.refused_event_at.len() >= MAX_REFUSED_EVENT_PEERS
        {
            return false;
        }
        self.refused_event_at.insert(caller, now_ms);
        true
    }

    /// Place an outgoing call. The caller has already cleared the
    /// outbound gate and sends the returned invite frame.
    ///
    /// # Errors
    /// [`CallError::TooManyCalls`] when [`MAX_LIVE_CALLS`] are live.
    pub fn start_outgoing<'a>(
        &mut self,
        peer: AgentId,
        offer: impl Into<CallOffer<'a>>,
        now_ms: u64,
    ) -> Result<(CallFrame, Vec<CallEvent>), CallError> {
        let CallOffer {
            media,
            video_codecs,
        } = offer.into();
        if self.live_count() >= MAX_LIVE_CALLS {
            return Err(CallError::TooManyCalls);
        }
        let call_id = new_call_id();
        self.calls.insert(
            call_id.clone(),
            CallRecord {
                peer,
                direction: CallDirection::Outgoing,
                media,
                video_codecs: video_codecs.to_vec(),
                accepted_video_codecs: Vec::new(),
                state: CallState::Ringing,
                reason: None,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
                ended: CancellationToken::new(),
            },
        );
        self.prune_ended();
        let event = CallEvent::State(self.snapshot_of(&call_id)?);
        let invite = CallFrame::Invite {
            call_id,
            media,
            video_codecs: video_codecs.to_vec(),
        };
        Ok((invite, vec![event]))
    }

    /// **The ring decision.** Handle an inbound invite from `caller` whose
    /// access-control verdict is `gate` (computed by the daemon from the
    /// real identity + connect-ACL gates). A refused caller never rings:
    /// no `call.incoming` is produced, the refusal is counted, and only a
    /// local `call.state{ended: refused}` event is returned, at most once
    /// per peer per [`REFUSED_EVENT_INTERVAL_MS`]. This sends nothing to the
    /// refused caller (no trust-state leak); the daemon tells only a trusted
    /// caller that it is not verified yet ([`NOT_VERIFIED_REASON`]).
    pub fn on_invite<'a>(
        &mut self,
        caller: AgentId,
        gate: Result<(), CallRefusal>,
        call_id: &str,
        offer: impl Into<CallOffer<'a>>,
        now_ms: u64,
    ) -> Vec<CallEvent> {
        let CallOffer {
            media,
            video_codecs,
        } = offer.into();
        self.stats.invites_received = self.stats.invites_received.saturating_add(1);
        if let Err(refusal) = gate {
            self.count_refusal(refusal);
            if !self.admit_refused_event(caller, now_ms) {
                self.stats.refused_events_suppressed =
                    self.stats.refused_events_suppressed.saturating_add(1);
                return Vec::new();
            }
            return vec![CallEvent::State(CallSnapshot {
                call_id: call_id.to_owned(),
                peer: hex::encode(caller.0),
                direction: CallDirection::Incoming,
                media,
                video_codecs: Vec::new(),
                accepted_video_codecs: Vec::new(),
                state: CallState::Ended,
                reason: Some(EndReason::Refused),
                refusal: Some(refusal),
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            })];
        }
        if !is_valid_call_id(call_id) || self.calls.contains_key(call_id) {
            // Duplicate (retransmit) or colliding id: never re-ring.
            self.stats.invites_ignored = self.stats.invites_ignored.saturating_add(1);
            return Vec::new();
        }
        if self.ringing_from(&caller) >= MAX_RINGING_PER_PEER {
            self.stats.invites_dropped_peer_limit =
                self.stats.invites_dropped_peer_limit.saturating_add(1);
            return Vec::new();
        }
        if self.live_count() >= MAX_LIVE_CALLS {
            self.stats.invites_dropped_capacity =
                self.stats.invites_dropped_capacity.saturating_add(1);
            return Vec::new();
        }
        self.calls.insert(
            call_id.to_owned(),
            CallRecord {
                peer: caller,
                direction: CallDirection::Incoming,
                media,
                video_codecs: peer_video_codecs(video_codecs),
                accepted_video_codecs: Vec::new(),
                state: CallState::Ringing,
                reason: None,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
                ended: CancellationToken::new(),
            },
        );
        self.prune_ended();
        self.stats.invites_rang = self.stats.invites_rang.saturating_add(1);
        self.get(call_id)
            .map(CallEvent::Incoming)
            .into_iter()
            .collect()
    }

    fn count_refusal(&mut self, refusal: CallRefusal) {
        let s = &mut self.stats;
        s.invites_refused = s.invites_refused.saturating_add(1);
        let slot = match refusal {
            CallRefusal::Revoked => &mut s.refused_revoked,
            CallRefusal::NotVerified => &mut s.refused_not_verified,
            CallRefusal::Untrusted => &mut s.refused_untrusted,
            CallRefusal::NotInConnectAcl => &mut s.refused_not_in_connect_acl,
        };
        *slot = slot.saturating_add(1);
    }

    /// Answer a ringing incoming call. Returns the peer and the accept
    /// frame to send, which names `video_codecs` as the accepted ones.
    ///
    /// # Errors
    /// [`CallError::NotFound`] / [`CallError::InvalidState`].
    pub fn accept(
        &mut self,
        call_id: &str,
        video_codecs: &[String],
        now_ms: u64,
    ) -> Result<(AgentId, CallFrame, Vec<CallEvent>), CallError> {
        let rec = self.calls.get_mut(call_id).ok_or(CallError::NotFound)?;
        if rec.direction != CallDirection::Incoming || rec.state != CallState::Ringing {
            return Err(CallError::InvalidState(rec.state));
        }
        rec.state = CallState::Connecting;
        rec.accepted_video_codecs = video_codecs.to_vec();
        rec.updated_at_ms = now_ms;
        let (peer, media) = (rec.peer, rec.media);
        let event = CallEvent::State(self.snapshot_of(call_id)?);
        Ok((
            peer,
            CallFrame::Accept {
                call_id: call_id.to_owned(),
                media,
                video_codecs: video_codecs.to_vec(),
            },
            vec![event],
        ))
    }

    /// Decline a ringing incoming call.
    ///
    /// # Errors
    /// [`CallError::NotFound`] / [`CallError::InvalidState`].
    pub fn reject(
        &mut self,
        call_id: &str,
        now_ms: u64,
    ) -> Result<(AgentId, CallFrame, Vec<CallEvent>), CallError> {
        let rec = self.calls.get(call_id).ok_or(CallError::NotFound)?;
        if rec.direction != CallDirection::Incoming || rec.state != CallState::Ringing {
            return Err(CallError::InvalidState(rec.state));
        }
        let (peer, media) = (rec.peer, rec.media);
        let event = self.end(call_id, EndReason::Rejected, now_ms)?;
        Ok((
            peer,
            CallFrame::Reject {
                call_id: call_id.to_owned(),
                media,
            },
            vec![event],
        ))
    }

    /// Hang up (or cancel) any live call.
    ///
    /// # Errors
    /// [`CallError::NotFound`] / [`CallError::InvalidState`] (already ended).
    pub fn hangup(
        &mut self,
        call_id: &str,
        now_ms: u64,
    ) -> Result<(AgentId, CallFrame, Vec<CallEvent>), CallError> {
        let rec = self.calls.get(call_id).ok_or(CallError::NotFound)?;
        if rec.state == CallState::Ended {
            return Err(CallError::InvalidState(rec.state));
        }
        let (peer, media) = (rec.peer, rec.media);
        let event = self.end(call_id, EndReason::Hangup, now_ms)?;
        Ok((
            peer,
            CallFrame::Hangup {
                call_id: call_id.to_owned(),
                media,
                reason: None,
            },
            vec![event],
        ))
    }

    /// Admit a media session to an accepted call. Returns the call's peer,
    /// which is the only agent the session may reach, and a token that is
    /// cancelled when the call ends for any reason.
    ///
    /// # Errors
    /// [`CallError::NotFound`], or [`CallError::InvalidState`] unless the
    /// call is `connecting` or `active`.
    pub fn media_session(&self, call_id: &str) -> Result<(AgentId, CancellationToken), CallError> {
        let rec = self.calls.get(call_id).ok_or(CallError::NotFound)?;
        match rec.state {
            CallState::Connecting | CallState::Active => Ok((rec.peer, rec.ended.clone())),
            state @ (CallState::Ringing | CallState::Ended) => Err(CallError::InvalidState(state)),
        }
    }

    /// Record that media flowed: `connecting` becomes `active`. No-op (no
    /// event) in any other state.
    pub fn media_flowing(&mut self, call_id: &str, now_ms: u64) -> Option<CallEvent> {
        let rec = self.calls.get_mut(call_id)?;
        if rec.state != CallState::Connecting {
            return None;
        }
        rec.state = CallState::Active;
        rec.updated_at_ms = now_ms;
        Some(CallEvent::State(snapshot(call_id, rec)))
    }

    /// Mark a live call ended because a lifecycle frame could not be
    /// delivered. No-op (no event) if the call is already ended.
    pub fn fail(&mut self, call_id: &str, now_ms: u64) -> Vec<CallEvent> {
        match self.calls.get(call_id) {
            Some(rec) if rec.state != CallState::Ended => self
                .end(call_id, EndReason::Failed, now_ms)
                .ok()
                .into_iter()
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Handle a non-invite frame from `from`. Invites go through
    /// [`Self::on_invite`]. A frame naming a call with a different peer is
    /// ignored — a third party cannot end or answer someone else's call.
    pub fn on_remote_frame(
        &mut self,
        from: AgentId,
        frame: &CallFrame,
        now_ms: u64,
    ) -> FrameOutcome {
        let call_id = frame.call_id();
        let Some(rec) = self.calls.get(call_id) else {
            // Late accept for a call we no longer know: tell the peer to
            // stop so it does not sit in `connecting` forever.
            return match frame {
                CallFrame::Accept { media, .. } => FrameOutcome {
                    events: Vec::new(),
                    reply: Some(CallFrame::Hangup {
                        call_id: call_id.to_owned(),
                        media: *media,
                        reason: Some("ended".to_owned()),
                    }),
                },
                _ => FrameOutcome::default(),
            };
        };
        if rec.peer != from {
            return FrameOutcome::default();
        }
        let (direction, state, media) = (rec.direction, rec.state, rec.media);
        match frame {
            CallFrame::Accept { video_codecs, .. } => {
                if direction == CallDirection::Outgoing && state == CallState::Ringing {
                    if let Some(rec) = self.calls.get_mut(call_id) {
                        rec.state = CallState::Connecting;
                        rec.accepted_video_codecs = peer_video_codecs(video_codecs);
                        rec.updated_at_ms = now_ms;
                    }
                    return FrameOutcome {
                        events: self
                            .snapshot_of(call_id)
                            .map(CallEvent::State)
                            .into_iter()
                            .collect(),
                        reply: None,
                    };
                }
                if state == CallState::Ended {
                    // Accept raced our timeout/hangup: tell the callee.
                    return FrameOutcome {
                        events: Vec::new(),
                        reply: Some(CallFrame::Hangup {
                            call_id: call_id.to_owned(),
                            media,
                            reason: Some("ended".to_owned()),
                        }),
                    };
                }
                FrameOutcome::default()
            }
            CallFrame::Reject { .. } => {
                if direction == CallDirection::Outgoing && state == CallState::Ringing {
                    return FrameOutcome {
                        events: self
                            .end(call_id, EndReason::RemoteRejected, now_ms)
                            .into_iter()
                            .collect(),
                        reply: None,
                    };
                }
                FrameOutcome::default()
            }
            CallFrame::Hangup { reason, .. } => {
                if state == CallState::Ended {
                    return FrameOutcome::default();
                }
                let unverified = direction == CallDirection::Outgoing
                    && state == CallState::Ringing
                    && reason.as_deref() == Some(NOT_VERIFIED_REASON);
                let end_reason = if unverified {
                    EndReason::NotVerified
                } else {
                    EndReason::RemoteHangup
                };
                FrameOutcome {
                    events: self.end(call_id, end_reason, now_ms).into_iter().collect(),
                    reply: None,
                }
            }
            CallFrame::Invite { .. } => FrameOutcome::default(),
        }
    }

    /// End every call that has been ringing for at least
    /// [`INVITE_TIMEOUT_MS`] as `missed`. Returns the events plus, for our
    /// own unanswered invites, the hangup frames that stop the callee's
    /// ring.
    pub fn expire(&mut self, now_ms: u64) -> (Vec<CallEvent>, Vec<(AgentId, CallFrame)>) {
        let expired: Vec<String> = self
            .calls
            .iter()
            .filter(|(_, r)| {
                r.state == CallState::Ringing
                    && now_ms.saturating_sub(r.created_at_ms) >= INVITE_TIMEOUT_MS
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut events = Vec::with_capacity(expired.len());
        let mut frames = Vec::new();
        for call_id in expired {
            let Some(rec) = self.calls.get(&call_id) else {
                continue;
            };
            if rec.direction == CallDirection::Outgoing {
                frames.push((
                    rec.peer,
                    CallFrame::Hangup {
                        call_id: call_id.clone(),
                        media: rec.media,
                        reason: Some("missed".to_owned()),
                    },
                ));
            }
            if let Ok(event) = self.end(&call_id, EndReason::Missed, now_ms) {
                self.stats.missed = self.stats.missed.saturating_add(1);
                events.push(event);
            }
        }
        (events, frames)
    }

    fn end(
        &mut self,
        call_id: &str,
        reason: EndReason,
        now_ms: u64,
    ) -> Result<CallEvent, CallError> {
        let rec = self.calls.get_mut(call_id).ok_or(CallError::NotFound)?;
        rec.state = CallState::Ended;
        rec.reason = Some(reason);
        rec.updated_at_ms = now_ms;
        rec.ended.cancel();
        let event = CallEvent::State(self.snapshot_of(call_id)?);
        self.prune_ended();
        Ok(event)
    }

    fn snapshot_of(&self, call_id: &str) -> Result<CallSnapshot, CallError> {
        self.get(call_id).ok_or(CallError::NotFound)
    }

    fn prune_ended(&mut self) {
        let mut ended: Vec<(u64, String)> = self
            .calls
            .iter()
            .filter(|(_, r)| r.state == CallState::Ended)
            .map(|(id, r)| (r.updated_at_ms, id.clone()))
            .collect();
        if ended.len() <= MAX_ENDED_RETAINED {
            return;
        }
        ended.sort();
        let excess = ended.len() - MAX_ENDED_RETAINED;
        for (_, id) in ended.into_iter().take(excess) {
            self.calls.remove(&id);
        }
    }
}

fn snapshot(call_id: &str, r: &CallRecord) -> CallSnapshot {
    CallSnapshot {
        call_id: call_id.to_owned(),
        peer: hex::encode(r.peer.0),
        direction: r.direction,
        media: r.media,
        video_codecs: r.video_codecs.clone(),
        accepted_video_codecs: r.accepted_video_codecs.clone(),
        state: r.state,
        reason: r.reason,
        refusal: None,
        created_at_ms: r.created_at_ms,
        updated_at_ms: r.updated_at_ms,
    }
}

impl crate::Agent {
    /// Inbound call gate (ADR-0073 decision 4): the verdict for an invite
    /// or accept from `caller` whose DM arrived from `machine`.
    ///
    /// Applies exactly the gates the call's media will hit on the inbound
    /// accept path — every agent on the machine must clear
    /// `streams::stream_gate` (revoked → expired → trust `Accept`) and,
    /// when the connect ACL is Enabled, `streams::stream_acl_gate` — plus
    /// the DM must be signature-verified and `caller` must be one of the
    /// machine's live agents.
    ///
    /// ADR-0070 / #924 × ADR-0073 (#980): a caller that fails ONLY on trust
    /// (never on revocation, expiry or the connect ACL) is admitted when it
    /// holds a live, unrevoked, unexpired `ShareGrant` carrying `Call` for
    /// this daemon's agent — the same `OwnerTrust::grant_access` lookup the
    /// Connect grant uses. Nothing else is bypassed: see
    /// `Agent::gate_peer_machine_inbound_with_call_grant`.
    pub(crate) async fn call_gate_inbound(
        &self,
        caller: &AgentId,
        machine: &MachineId,
        dm_verified: bool,
    ) -> Result<(), CallRefusal> {
        Self::call_gate_inbound_with(
            &self.identity_discovery_cache,
            &self.contact_store,
            &self.revocation_set,
            &self.move_state,
            &self.connect_policy,
            &self.owner_trust,
            caller,
            machine,
            dm_verified,
        )
        .await
    }

    /// [`Self::call_gate_inbound`] over explicit state, so the verdict is
    /// unit-testable without a network.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call_gate_inbound_with(
        discovery_cache: &std::sync::Arc<
            tokio::sync::RwLock<std::collections::HashMap<AgentId, crate::DiscoveredAgent>>,
        >,
        contact_store: &std::sync::Arc<tokio::sync::RwLock<crate::contacts::ContactStore>>,
        revocation_set: &std::sync::Arc<tokio::sync::RwLock<crate::revocation::RevocationSet>>,
        move_state: &std::sync::Arc<tokio::sync::RwLock<crate::key_move::MoveState>>,
        connect_policy: &std::sync::Arc<
            std::sync::RwLock<std::sync::Arc<crate::connect::ConnectPolicy>>,
        >,
        owner_trust: &crate::owner_trust::OwnerTrust,
        caller: &AgentId,
        machine: &MachineId,
        dm_verified: bool,
    ) -> Result<(), CallRefusal> {
        if !dm_verified {
            return Err(CallRefusal::NotVerified);
        }
        let agents = Self::gate_peer_machine_inbound_with_call_grant(
            discovery_cache,
            contact_store,
            revocation_set,
            move_state,
            connect_policy,
            owner_trust,
            machine,
            Some(caller),
        )
        .await
        .map_err(|e| CallRefusal::from_gate_error(&e))?;
        if !agents.contains(caller) {
            return Err(CallRefusal::NotVerified);
        }
        Ok(())
    }

    /// Whether a caller refused as [`CallRefusal::NotVerified`] may be told
    /// so. The claimed agent can be false, so only a contact that this
    /// daemon already accepts qualifies, and never a revoked one. Strangers,
    /// `Known` and blocked callers learn nothing.
    pub(crate) async fn may_notify_unverified_caller(
        contact_store: &tokio::sync::RwLock<crate::contacts::ContactStore>,
        revocation_set: &tokio::sync::RwLock<crate::revocation::RevocationSet>,
        caller: &AgentId,
        machine: &MachineId,
    ) -> bool {
        let decision = {
            let contacts = contact_store.read().await;
            crate::trust::TrustEvaluator::new(&contacts).evaluate(&crate::trust::TrustContext {
                agent_id: caller,
                machine_id: machine,
            })
        };
        if decision != crate::trust::TrustDecision::Accept {
            return false;
        }
        let revoked = revocation_set.read().await;
        !revoked.revocation_resync_required()
            && !revoked.is_agent_revoked(caller)
            && !revoked.is_machine_revoked(machine)
            && !revoked.is_binding_revoked(caller, machine)
    }

    /// Media gate: the gates the peer's media streams hit in both
    /// directions. Stricter than the call gates, because a `Call` grant
    /// rings but does not open a media lane.
    ///
    /// #2913: consults persisted ADR 0089 evidence when the discovery cache
    /// is cold after a restart, without promoting `Call` grants.
    #[cfg(feature = "voice")]
    pub(crate) async fn call_media_gate(&self, peer: &AgentId) -> Result<(), CallRefusal> {
        self.call_media_gate_machine(peer).await.map(|_| ())
    }

    /// Evidence-aware media gate returning the cleared peer machine (#2913).
    #[cfg(feature = "voice")]
    pub(crate) async fn call_media_gate_machine(
        &self,
        peer: &AgentId,
    ) -> Result<MachineId, CallRefusal> {
        let routing = {
            let cache = self.identity_discovery_cache.read().await;
            cache.get(peer).map(|entry| entry.machine_id)
        };
        let (machine, evidence) = match routing {
            Some(routing) => (
                self.authorized_routing_machine(peer, Some(routing)).await,
                None,
            ),
            None => {
                let evidence = self.owner_trust.evidence_pairing(peer).await;
                (evidence.as_ref().map(|pairing| pairing.machine), evidence)
            }
        };
        let Some(machine) = machine else {
            return Err(CallRefusal::NotVerified);
        };
        Self::call_gate_outbound_with_mode(
            &self.identity_discovery_cache,
            &self.contact_store,
            &self.revocation_set,
            &self.move_state,
            &self.connect_policy,
            &self.owner_trust,
            peer,
            &machine,
            evidence,
            false,
        )
        .await?;
        Self::gate_peer_machine_inbound_for_call_media(
            &self.identity_discovery_cache,
            &self.contact_store,
            &self.revocation_set,
            &self.move_state,
            &self.connect_policy,
            &self.owner_trust,
            &machine,
            peer,
        )
        .await
        .map(|_| machine)
        .map_err(|e| CallRefusal::from_gate_error(&e))
    }

    /// Outbound call gate: the callee must pass the same identity gate as
    /// `gate_peer_outbound` and, when the connect ACL is Enabled, be
    /// listed — by an exact pair, an owner principal, or a Connect grant
    /// against a grant principal.
    ///
    /// ADR-0070 / #1120: a callee that fails only on trust is admitted when
    /// it holds a live, unrevoked, unexpired `ShareGrant` carrying `Call`
    /// for this daemon's agent. The lookup is `OwnerTrust::grant_access`,
    /// the same one [`Self::call_gate_inbound`] uses. Revocation, cert
    /// expiry, ADR-0043 pairing, `Blocked`, a machine-pin mismatch and an
    /// Enabled connect ACL are not bypassed by `Call` alone. A current
    /// `Connect` grant is the `principal = "grant"` listing, the same
    /// selector the inbound call gate uses. A `Call` grant does not open a
    /// stream or a media lane.
    pub(crate) async fn call_gate_outbound(&self, callee: &AgentId) -> Result<(), CallRefusal> {
        // ADR 0115: the machine is the one `gate_peer_outbound` would use.
        // Resolution stays here so the verdict below can be driven without
        // a network.
        let routing = {
            let cache = self.identity_discovery_cache.read().await;
            cache.get(callee).map(|entry| entry.machine_id)
        };
        let (machine, evidence) = match routing {
            Some(routing) => (
                self.authorized_routing_machine(callee, Some(routing)).await,
                None,
            ),
            None => {
                let evidence = self.owner_trust.evidence_pairing(callee).await;
                (evidence.as_ref().map(|pairing| pairing.machine), evidence)
            }
        };
        let Some(machine) = machine else {
            return Err(CallRefusal::NotVerified);
        };
        Self::call_gate_outbound_with(
            &self.identity_discovery_cache,
            &self.contact_store,
            &self.revocation_set,
            &self.move_state,
            &self.connect_policy,
            &self.owner_trust,
            callee,
            &machine,
            evidence,
        )
        .await
    }

    /// [`Self::call_gate_outbound`] for a machine the ADR 0115 routing
    /// check already authorised. Unit tests drive this directly. `evidence`
    /// is used only when the discovery cache has no entry for the callee.
    ///
    /// Gate order matches `gate_peer_outbound`: revocation, then cert
    /// expiry, then trust, then ADR-0043 pairing, then the connect ACL.
    /// The trust step promotes `Unknown` and `AcceptWithFlag` to `Accept`
    /// when `grant_access` reports a live `Call` cap (#1120).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call_gate_outbound_with(
        discovery_cache: &std::sync::Arc<
            tokio::sync::RwLock<std::collections::HashMap<AgentId, crate::DiscoveredAgent>>,
        >,
        contact_store: &std::sync::Arc<tokio::sync::RwLock<crate::contacts::ContactStore>>,
        revocation_set: &std::sync::Arc<tokio::sync::RwLock<crate::revocation::RevocationSet>>,
        move_state: &std::sync::Arc<tokio::sync::RwLock<crate::key_move::MoveState>>,
        connect_policy: &std::sync::Arc<
            std::sync::RwLock<std::sync::Arc<crate::connect::ConnectPolicy>>,
        >,
        owner_trust: &crate::owner_trust::OwnerTrust,
        callee: &AgentId,
        machine: &MachineId,
        evidence: Option<crate::owner_trust::EvidencePairing>,
    ) -> Result<(), CallRefusal> {
        Self::call_gate_outbound_with_mode(
            discovery_cache,
            contact_store,
            revocation_set,
            move_state,
            connect_policy,
            owner_trust,
            callee,
            machine,
            evidence,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_gate_outbound_with_mode(
        discovery_cache: &std::sync::Arc<
            tokio::sync::RwLock<std::collections::HashMap<AgentId, crate::DiscoveredAgent>>,
        >,
        contact_store: &std::sync::Arc<tokio::sync::RwLock<crate::contacts::ContactStore>>,
        revocation_set: &std::sync::Arc<tokio::sync::RwLock<crate::revocation::RevocationSet>>,
        move_state: &std::sync::Arc<tokio::sync::RwLock<crate::key_move::MoveState>>,
        connect_policy: &std::sync::Arc<
            std::sync::RwLock<std::sync::Arc<crate::connect::ConnectPolicy>>,
        >,
        owner_trust: &crate::owner_trust::OwnerTrust,
        callee: &AgentId,
        machine: &MachineId,
        evidence: Option<crate::owner_trust::EvidencePairing>,
        allow_call_grant: bool,
    ) -> Result<(), CallRefusal> {
        let cached = {
            let cache = discovery_cache.read().await;
            cache.get(callee).map(|entry| entry.cert_not_after)
        };
        let cert_not_after = match cached {
            Some(expiry) => expiry,
            // #2913: evidence is read for this one verdict and never cached.
            // An incomplete revocation set cannot vouch for a stored record.
            None => {
                if revocation_set.read().await.revocation_resync_required() {
                    return Err(CallRefusal::NotVerified);
                }
                match evidence {
                    Some(pairing) if pairing.machine == *machine => pairing.cert_not_after,
                    _ => return Err(CallRefusal::NotVerified),
                }
            }
        };
        let expired = crate::identity::is_expired(cert_not_after, Self::unix_timestamp_secs());
        let pair = owner_trust
            .evaluate_pair(
                contact_store,
                discovery_cache,
                revocation_set,
                callee,
                machine,
            )
            .await;
        let access = owner_trust
            .grant_access(
                contact_store,
                discovery_cache,
                revocation_set,
                callee,
                machine,
            )
            .await;
        // #1120: the same promotion as the inbound call gate.
        // `with_owner_trust` raises Unknown and AcceptWithFlag only.
        // Blocked and a machine-pin mismatch stay denied. `grant_access`
        // is already empty for those denials, and for a revoked, expired
        // or unbound grant. On media gates (`allow_call_grant == false`),
        // a `Call` grant rings only and never opens a media lane (#2913).
        let trust_decision = pair
            .decision
            .with_owner_trust(allow_call_grant && access.call);
        let (revoked_agent, revoked_machine) = {
            let revoked = revocation_set.read().await;
            (
                revoked.is_agent_revoked(callee),
                revoked.is_machine_revoked(machine),
            )
        };
        if let Err(err) = crate::streams::stream_gate(
            callee,
            Some(trust_decision),
            revoked_agent,
            revoked_machine,
            expired,
        ) {
            return Err(CallRefusal::from_gate_error(&err));
        }
        let pairing = {
            let revoked = revocation_set.read().await;
            let placements = move_state.read().await;
            crate::key_move::enforce_pairing(&revoked, placements.placement_view(), callee, machine)
        };
        if let Some(denial) = pairing {
            tracing::info!(
                target: "x0x::streams",
                agent = %hex::encode(callee.as_bytes()),
                machine = %hex::encode(machine.as_bytes()),
                outcome = "deny_pairing",
                reason = ?denial,
                "outbound call pairing denied (ADR-0043 B/P gate)"
            );
            return Err(CallRefusal::NotVerified);
        }
        let policy = {
            let guard = connect_policy
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::sync::Arc::clone(&guard)
        };
        // ADR-0070 §1: an owner-trusted callee is listed by a
        // `principal = "owner"` ACL entry, exactly as on the inbound path.
        // ADR-0070 §2: a current Connect grant lists the callee when the
        // ACL has a `principal = "grant"` entry. A callee admitted by a
        // Call grant is not Connect-grant-only, matching the inbound call
        // gate, so a Disabled policy does not refuse them for that reason.
        let owner_trusted: &[AgentId] = if pair.owner_trusted {
            std::slice::from_ref(callee)
        } else {
            &[]
        };
        let agents = std::slice::from_ref(callee);
        let has_connect_grant = !access.connect_ports.is_empty();
        let acl_result = if has_connect_grant {
            // Same grant-only rule as the inbound call gate: a Call grant
            // is itself the rule for ringing, so a Disabled policy does not
            // refuse the callee for lacking a Connect-only identity.
            let grant_only: &[AgentId] =
                if pair.decision != crate::trust::TrustDecision::Accept && !access.call {
                    agents
                } else {
                    &[]
                };
            crate::streams::stream_acl_gate_with_grants(
                &policy,
                agents,
                owner_trusted,
                agents,
                grant_only,
                machine,
            )
        } else {
            crate::streams::stream_acl_gate(&policy, agents, owner_trusted, machine)
        };
        acl_result.map_err(|err| CallRefusal::from_gate_error(&err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contacts::{Contact, ContactStore, IdentityType, TrustLevel};
    use crate::trust::{TrustContext, TrustEvaluator};

    const T0: u64 = 1_000_000;
    const AV: MediaKinds = MediaKinds {
        audio: true,
        video: true,
    };

    fn agent(b: u8) -> AgentId {
        AgentId([b; 32])
    }

    fn id(b: u8) -> String {
        hex::encode([b; 16])
    }

    /// The verdict the daemon computes for `caller`, built from the REAL
    /// trust evaluator and the REAL identity gate (`streams::stream_gate`)
    /// — not a hand-written `Err`. Caller is clean (not revoked, not
    /// expired); only the contact store's trust level varies.
    fn real_gate_verdict(store: &ContactStore, caller: &AgentId) -> Result<(), CallRefusal> {
        let machine = MachineId([7u8; 32]);
        let decision = TrustEvaluator::new(store).evaluate(&TrustContext {
            agent_id: caller,
            machine_id: &machine,
        });
        crate::streams::stream_gate(caller, Some(decision), false, false, false)
            .map_err(|e| CallRefusal::from_gate_error(&e))
    }

    fn store_with(caller: AgentId, trust: Option<TrustLevel>) -> (tempfile::TempDir, ContactStore) {
        let dir = tempfile::tempdir().expect("tmpdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));
        if let Some(trust_level) = trust {
            store.add(Contact {
                agent_id: caller,
                trust_level,
                label: None,
                added_at: 0,
                last_seen: None,
                identity_type: IdentityType::Anonymous,
                machines: Vec::new(),
                dm_capabilities: None,
            });
        }
        (dir, store)
    }

    fn has_incoming(events: &[CallEvent]) -> bool {
        events.iter().any(|e| matches!(e, CallEvent::Incoming(_)))
    }

    // WHY: ADR-0073 decision 4 / acceptance (e) — an Unknown-trust caller
    // must NEVER ring, and the refusal must be counted. This drives the
    // ring decision (`on_invite`) with the verdict the real trust
    // evaluator + stream gate produce for a caller absent from contacts.
    // If `on_invite` ignored the gate verdict, the `!has_incoming`
    // assertion fails (an Incoming event would be produced) and so do the
    // counter assertions (`invites_refused` would stay 0, `invites_rang`
    // would be 1).
    #[test]
    fn unknown_trust_caller_never_rings_and_is_counted() {
        let caller = agent(0xAA);
        let (_dir, store) = store_with(caller, None);
        let verdict = real_gate_verdict(&store, &caller);
        assert_eq!(
            verdict,
            Err(CallRefusal::Untrusted),
            "Unknown trust must fail the gate"
        );

        let mut reg = CallRegistry::new();
        let events = reg.on_invite(caller, verdict, &id(1), AV, T0);

        assert!(
            !has_incoming(&events),
            "an Unknown-trust caller rang: {events:?}"
        );
        let stats = reg.stats();
        assert_eq!(stats.invites_refused, 1, "refusal not counted");
        assert_eq!(
            stats.refused_untrusted, 1,
            "refusal not attributed to trust"
        );
        assert_eq!(stats.invites_rang, 0);
        // Only the local refused event, and no call record retained.
        assert_eq!(events.len(), 1);
        let snap = events[0].snapshot();
        assert_eq!(events[0].event_type(), "call.state");
        assert_eq!(snap.state, CallState::Ended);
        assert_eq!(snap.reason, Some(EndReason::Refused));
        assert_eq!(snap.refusal, Some(CallRefusal::Untrusted));
        assert!(reg.get(&id(1)).is_none());
        assert!(reg.list().is_empty());
    }

    // WHY: Known is not Trusted — AcceptWithFlag must not ring either
    // (mirrors stream_gate: only plain Accept passes).
    #[test]
    fn known_but_not_trusted_caller_never_rings() {
        let caller = agent(0xAB);
        let (_dir, store) = store_with(caller, Some(TrustLevel::Known));
        let mut reg = CallRegistry::new();
        let events = reg.on_invite(caller, real_gate_verdict(&store, &caller), &id(2), AV, T0);
        assert!(!has_incoming(&events));
        assert_eq!(reg.stats().refused_untrusted, 1);
    }

    // Control for the two tests above: the same path with a Trusted
    // contact DOES ring. Without this, a registry that never rings would
    // pass the refusal tests.
    #[test]
    fn trusted_caller_rings() {
        let caller = agent(0xAC);
        let (_dir, store) = store_with(caller, Some(TrustLevel::Trusted));
        let verdict = real_gate_verdict(&store, &caller);
        assert_eq!(verdict, Ok(()));
        let mut reg = CallRegistry::new();
        let events = reg.on_invite(caller, verdict, &id(3), AV, T0);
        assert!(has_incoming(&events), "a Trusted caller must ring");
        assert_eq!(events[0].event_type(), "call.incoming");
        assert_eq!(events[0].snapshot().state, CallState::Ringing);
        let stats = reg.stats();
        assert_eq!((stats.invites_rang, stats.invites_refused), (1, 0));
    }

    #[test]
    fn every_refusal_reason_is_counted_separately() {
        let mut reg = CallRegistry::new();
        for (i, r) in [
            CallRefusal::Revoked,
            CallRefusal::NotVerified,
            CallRefusal::Untrusted,
            CallRefusal::NotInConnectAcl,
        ]
        .into_iter()
        .enumerate()
        {
            let events = reg.on_invite(agent(1), Err(r), &id(10 + i as u8), AV, T0);
            assert!(!has_incoming(&events));
        }
        let s = reg.stats();
        assert_eq!(s.invites_refused, 4);
        assert_eq!(
            (
                s.refused_revoked,
                s.refused_not_verified,
                s.refused_untrusted,
                s.refused_not_in_connect_acl
            ),
            (1, 1, 1, 1)
        );
    }

    // WHY: the full happy path on BOTH ends must reach ended within one
    // frame each way (acceptance (f)). Drives two registries through the
    // wire frames they hand each other.
    #[test]
    fn offer_accept_hangup_lifecycle() {
        let (alice, bob) = (agent(1), agent(2));
        let mut a = CallRegistry::new();
        let mut b = CallRegistry::new();

        let (invite, ev) = a.start_outgoing(bob, AV, T0).expect("start");
        assert_eq!(ev[0].snapshot().state, CallState::Ringing);
        assert_eq!(ev[0].snapshot().direction, CallDirection::Outgoing);
        let wire = CallFrame::decode(&invite.encode().expect("encode")).expect("decode");
        let CallFrame::Invite { call_id, media, .. } = wire else {
            panic!("expected invite, got {wire:?}");
        };

        let ev = b.on_invite(alice, Ok(()), &call_id, media, T0 + 10);
        assert!(has_incoming(&ev));

        let (to, accept, ev) = b.accept(&call_id, &[], T0 + 20).expect("accept");
        assert_eq!(to, alice);
        assert_eq!(ev[0].snapshot().state, CallState::Connecting);
        let out = a.on_remote_frame(bob, &accept, T0 + 30);
        assert_eq!(out.reply, None);
        assert_eq!(out.events[0].snapshot().state, CallState::Connecting);

        let (to, hangup, ev) = a.hangup(&call_id, T0 + 40).expect("hangup");
        assert_eq!(to, bob);
        assert_eq!(ev[0].snapshot().reason, Some(EndReason::Hangup));
        let out = b.on_remote_frame(alice, &hangup, T0 + 50);
        assert_eq!(out.events[0].snapshot().state, CallState::Ended);
        assert_eq!(
            out.events[0].snapshot().reason,
            Some(EndReason::RemoteHangup)
        );

        // Ended is terminal.
        assert_eq!(
            a.hangup(&call_id, T0 + 60).map(|_| ()),
            Err(CallError::InvalidState(CallState::Ended))
        );
        assert_eq!(
            b.accept(&call_id, &[], T0 + 60).map(|_| ()),
            Err(CallError::InvalidState(CallState::Ended))
        );
    }

    #[test]
    fn reject_ends_both_sides() {
        let (alice, bob) = (agent(1), agent(2));
        let mut a = CallRegistry::new();
        let mut b = CallRegistry::new();
        let (invite, _) = a.start_outgoing(bob, AV, T0).expect("start");
        let call_id = invite.call_id().to_owned();
        b.on_invite(alice, Ok(()), &call_id, AV, T0);
        let (_, reject, ev) = b.reject(&call_id, T0 + 5).expect("reject");
        assert_eq!(ev[0].snapshot().reason, Some(EndReason::Rejected));
        let out = a.on_remote_frame(bob, &reject, T0 + 6);
        assert_eq!(
            out.events[0].snapshot().reason,
            Some(EndReason::RemoteRejected)
        );
        // The caller cannot "accept" its own outgoing call.
        let (invite2, _) = a.start_outgoing(bob, AV, T0).expect("start");
        assert!(matches!(
            a.accept(invite2.call_id(), &[], T0),
            Err(CallError::InvalidState(_))
        ));
    }

    // WHY: ADR-0073 §3 — unanswered invites end as `missed` after 30 s on
    // both sides, and the caller tells the callee so its ring stops.
    #[test]
    fn unanswered_invite_times_out_as_missed() {
        let (alice, bob) = (agent(1), agent(2));
        let mut a = CallRegistry::new();
        let mut b = CallRegistry::new();
        let (invite, _) = a.start_outgoing(bob, AV, T0).expect("start");
        let call_id = invite.call_id().to_owned();
        b.on_invite(alice, Ok(()), &call_id, AV, T0);

        // One ms before the deadline nothing expires.
        let (ev, frames) = a.expire(T0 + INVITE_TIMEOUT_MS - 1);
        assert!(ev.is_empty() && frames.is_empty());

        let (ev, frames) = a.expire(T0 + INVITE_TIMEOUT_MS);
        assert_eq!(ev[0].snapshot().reason, Some(EndReason::Missed));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, bob);
        assert!(matches!(&frames[0].1, CallFrame::Hangup { reason: Some(r), .. } if r == "missed"));
        assert_eq!(a.stats().missed, 1);

        // Callee expires independently (its own clock) and sends nothing.
        let (ev, frames) = b.expire(T0 + INVITE_TIMEOUT_MS);
        assert_eq!(ev[0].snapshot().reason, Some(EndReason::Missed));
        assert!(frames.is_empty());

        // A late accept after the caller's timeout gets a hangup back.
        let late = CallFrame::Accept {
            call_id,
            media: AV,
            video_codecs: Vec::new(),
        };
        let out = a.on_remote_frame(bob, &late, T0 + INVITE_TIMEOUT_MS + 1);
        assert!(matches!(out.reply, Some(CallFrame::Hangup { .. })));
        assert!(out.events.is_empty());
    }

    #[test]
    fn third_party_frames_and_duplicate_invites_are_ignored() {
        let (alice, mallory) = (agent(1), agent(3));
        let mut b = CallRegistry::new();
        let call_id = id(9);
        assert!(has_incoming(&b.on_invite(alice, Ok(()), &call_id, AV, T0)));
        // Retransmitted invite never re-rings.
        assert!(b.on_invite(alice, Ok(()), &call_id, AV, T0).is_empty());
        assert_eq!(b.stats().invites_ignored, 1);
        // Mallory cannot hang up Alice's call.
        let hangup = CallFrame::Hangup {
            call_id: call_id.clone(),
            media: AV,
            reason: None,
        };
        assert_eq!(
            b.on_remote_frame(mallory, &hangup, T0),
            FrameOutcome::default()
        );
        assert_eq!(b.get(&call_id).map(|s| s.state), Some(CallState::Ringing));
    }

    #[test]
    fn live_calls_are_bounded() {
        let mut reg = CallRegistry::new();
        for i in 0..MAX_LIVE_CALLS {
            reg.on_invite(agent(10 + i as u8), Ok(()), &id(i as u8), AV, T0);
        }
        assert_eq!(
            reg.start_outgoing(agent(2), AV, T0).map(|_| ()),
            Err(CallError::TooManyCalls)
        );
        assert!(reg.on_invite(agent(1), Ok(()), &id(200), AV, T0).is_empty());
        assert_eq!(reg.stats().invites_dropped_capacity, 1);
    }

    // WHY: one trusted peer must not hold every call slot by ringing with
    // fresh ids; everyone else's calls would be dropped for 30 s at a time.
    #[test]
    fn one_peer_cannot_occupy_every_call_slot() {
        let (flooder, friend) = (agent(1), agent(2));
        let mut reg = CallRegistry::new();
        for i in 0..MAX_LIVE_CALLS {
            let events = reg.on_invite(flooder, Ok(()), &id(i as u8), AV, T0);
            assert_eq!(has_incoming(&events), i < MAX_RINGING_PER_PEER);
        }
        let dropped = (MAX_LIVE_CALLS - MAX_RINGING_PER_PEER) as u64;
        assert_eq!(reg.stats().invites_dropped_peer_limit, dropped);
        assert_eq!(reg.stats().invites_dropped_capacity, 0);
        assert_eq!(reg.stats().invites_rang, MAX_RINGING_PER_PEER as u64);
        assert!(has_incoming(&reg.on_invite(
            friend,
            Ok(()),
            &id(100),
            AV,
            T0
        )));
        assert!(reg.start_outgoing(flooder, AV, T0).is_ok());
    }

    // WHY: the limit is on calls ringing now. Answering, ending or timing
    // out a call frees the peer's slot, and calls we place do not use it.
    #[test]
    fn peer_ring_limit_frees_up_and_ignores_outgoing_calls() {
        let peer = agent(1);
        let mut reg = CallRegistry::new();
        for _ in 0..MAX_RINGING_PER_PEER {
            reg.start_outgoing(peer, AV, T0).expect("outgoing");
        }
        assert!(has_incoming(&reg.on_invite(peer, Ok(()), &id(1), AV, T0)));
        assert!(has_incoming(&reg.on_invite(peer, Ok(()), &id(2), AV, T0)));
        assert!(reg.on_invite(peer, Ok(()), &id(3), AV, T0).is_empty());

        reg.accept(&id(1), &[], T0).expect("accept");
        assert!(has_incoming(&reg.on_invite(peer, Ok(()), &id(4), AV, T0)));
        reg.reject(&id(2), T0).expect("reject");
        assert!(has_incoming(&reg.on_invite(peer, Ok(()), &id(5), AV, T0)));
        assert!(reg.on_invite(peer, Ok(()), &id(6), AV, T0).is_empty());

        let later = T0 + INVITE_TIMEOUT_MS;
        reg.expire(later);
        assert!(has_incoming(&reg.on_invite(
            peer,
            Ok(()),
            &id(7),
            AV,
            later
        )));
    }

    // WHY: refused invites reach every local SSE/WS subscriber, so an
    // untrusted peer could flood the UI. The counters must stay exact.
    #[test]
    fn refused_events_are_limited_per_peer_but_always_counted() {
        let (spammer, other) = (agent(1), agent(2));
        let refused = Err(CallRefusal::Untrusted);
        let mut reg = CallRegistry::new();
        assert_eq!(reg.on_invite(spammer, refused, &id(0), AV, T0).len(), 1);
        for i in 1..=9 {
            assert!(reg
                .on_invite(spammer, refused, &id(i), AV, T0 + u64::from(i))
                .is_empty());
        }
        assert_eq!(reg.on_invite(other, refused, &id(10), AV, T0).len(), 1);
        let edge = T0 + REFUSED_EVENT_INTERVAL_MS;
        assert!(reg
            .on_invite(spammer, refused, &id(11), AV, edge - 1)
            .is_empty());
        assert_eq!(reg.on_invite(spammer, refused, &id(12), AV, edge).len(), 1);

        let stats = reg.stats();
        assert_eq!(stats.invites_received, 13);
        assert_eq!(stats.invites_refused, 13);
        assert_eq!(stats.refused_untrusted, 13);
        assert_eq!(stats.refused_events_suppressed, 10);
        // A peer that becomes trusted rings at once.
        assert!(has_incoming(&reg.on_invite(
            spammer,
            Ok(()),
            &id(13),
            AV,
            edge
        )));
    }

    // WHY: an unverified caller picks its own agent id, so a fresh id per
    // invite must not bypass the limit or grow the table without bound.
    #[test]
    fn refused_events_are_bounded_across_forged_peers() {
        let refused = Err(CallRefusal::NotVerified);
        let mut reg = CallRegistry::new();
        let events: usize = (0..200u8)
            .map(|b| reg.on_invite(agent(b), refused, &id(b), AV, T0).len())
            .sum();
        assert_eq!(events, MAX_REFUSED_EVENT_PEERS);
        assert_eq!(reg.refused_event_at.len(), MAX_REFUSED_EVENT_PEERS);
        assert_eq!(reg.stats().refused_not_verified, 200);

        let later = T0 + REFUSED_EVENT_INTERVAL_MS;
        assert_eq!(
            reg.on_invite(agent(250), refused, &id(1), AV, later).len(),
            1
        );
        assert_eq!(reg.refused_event_at.len(), 1, "lapsed entries are pruned");
    }

    #[test]
    fn a_backwards_clock_step_does_not_mute_refused_events() {
        let refused = Err(CallRefusal::Untrusted);
        let late = T0 + 10 * REFUSED_EVENT_INTERVAL_MS;
        let mut reg = CallRegistry::new();
        assert_eq!(reg.on_invite(agent(1), refused, &id(1), AV, late).len(), 1);
        assert_eq!(reg.on_invite(agent(1), refused, &id(2), AV, T0).len(), 1);
    }

    // WHY: REST/event JSON shapes are protocol surface for the GUI and
    // agents (ADR-0073 §3). Pin them.
    #[test]
    fn snapshot_and_event_json_shapes_are_pinned() {
        let mut reg = CallRegistry::new();
        let ev = reg.on_invite(agent(0x01), Ok(()), &id(0x0c), AV, 42);
        let json = serde_json::to_value(ev[0].snapshot()).expect("json");
        assert_eq!(
            json,
            serde_json::json!({
                "call_id": "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
                "peer": "01".repeat(32),
                "direction": "incoming",
                "media": {"audio": true, "video": true},
                "state": "ringing",
                "created_at_ms": 42,
                "updated_at_ms": 42,
            })
        );
        let (_, _, ev) = reg.reject(&id(0x0c), 43).expect("reject");
        let json = serde_json::to_value(ev[0].snapshot()).expect("json");
        assert_eq!(json["state"], "ended");
        assert_eq!(json["reason"], "rejected");

        let refused = reg.on_invite(agent(2), Err(CallRefusal::Untrusted), &id(0x0d), AV, 44);
        let json = serde_json::to_value(refused[0].snapshot()).expect("json");
        assert_eq!(json["reason"], "refused");
        assert_eq!(json["refusal"], "untrusted");

        let stats = serde_json::to_value(reg.stats()).expect("json");
        for key in [
            "invites_received",
            "invites_rang",
            "invites_refused",
            "refused_revoked",
            "refused_not_verified",
            "refused_untrusted",
            "refused_not_in_connect_acl",
            "invites_dropped_capacity",
            "invites_dropped_peer_limit",
            "refused_events_suppressed",
            "invites_ignored",
            "missed",
        ] {
            assert!(stats.get(key).is_some(), "stats missing {key}");
        }
    }

    // WHY: the frame names and field set are the ADR-0073 wire contract;
    // renaming them silently breaks calls between versions.
    #[test]
    fn frame_wire_shape_is_pinned() {
        let frame = CallFrame::Invite {
            call_id: id(0xab),
            media: MediaKinds {
                audio: true,
                video: false,
            },
            video_codecs: Vec::new(),
        };
        let payload = frame.encode().expect("encode");
        assert!(payload.starts_with(b"x0x-voice-sig-v1\n"));
        let body: serde_json::Value =
            serde_json::from_slice(&payload[CALL_FRAME_PREFIX.len()..]).expect("json");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "x0x_call_invite",
                "call_id": id(0xab),
                "media": {"audio": true, "video": false},
            })
        );
        for (tag, f) in [
            (
                "x0x_call_accept",
                CallFrame::Accept {
                    call_id: id(1),
                    media: AV,
                    video_codecs: Vec::new(),
                },
            ),
            (
                "x0x_call_reject",
                CallFrame::Reject {
                    call_id: id(1),
                    media: AV,
                },
            ),
            (
                "x0x_call_hangup",
                CallFrame::Hangup {
                    call_id: id(1),
                    media: AV,
                    reason: None,
                },
            ),
        ] {
            let v = serde_json::to_value(&f).expect("json");
            assert_eq!(v["type"], tag);
            assert_eq!(CallFrame::decode(&f.encode().expect("encode")), Some(f));
        }
        // A malformed call_id (34 chars) is rejected by the shape check.
        let mut newer = CALL_FRAME_PREFIX.to_vec();
        newer.extend_from_slice(
            br#"{"type":"x0x_call_hangup","call_id":"0101010101010101010101010101010101","media":{"audio":true},"future":1}"#,
        );
        assert_eq!(CallFrame::decode(&newer), None);
        // Additive: unknown fields from a newer peer still decode.
        let mut newer_ok = CALL_FRAME_PREFIX.to_vec();
        newer_ok.extend_from_slice(
            format!(r#"{{"type":"x0x_call_hangup","call_id":"{}","media":{{"audio":true}},"future":1}}"#, id(1)).as_bytes(),
        );
        assert!(matches!(
            CallFrame::decode(&newer_ok),
            Some(CallFrame::Hangup { .. })
        ));
        // Not ours: upstream signalling, the datagram advert, no prefix.
        let mut upstream = CALL_FRAME_PREFIX.to_vec();
        upstream.extend_from_slice(br#"{"type":"connection_ready","session_id":"s"}"#);
        assert_eq!(CallFrame::decode(&upstream), None);
        let mut advert = CALL_FRAME_PREFIX.to_vec();
        advert.extend_from_slice(br#"{"type":"x0x_datagram_cap","datagram":true}"#);
        assert_eq!(CallFrame::decode(&advert), None);
        assert_eq!(CallFrame::decode(br#"{"type":"x0x_call_invite"}"#), None);
    }

    #[test]
    fn video_codecs_are_offered_accepted_and_reported() {
        let codecs = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let (offer, chosen) = (codecs(&["vp8", "avc1.42E01F", "av1"]), codecs(&["vp8"]));
        let (mut a, mut b) = (CallRegistry::new(), CallRegistry::new());
        let over_wire = |frame: &CallFrame| {
            CallFrame::decode(&frame.encode().expect("encode")).expect("decode")
        };

        let offered = CallOffer {
            media: AV,
            video_codecs: &offer,
        };
        let (invite, _) = a.start_outgoing(agent(2), offered, T0).expect("start");
        let CallFrame::Invite {
            call_id,
            media,
            video_codecs,
        } = over_wire(&invite)
        else {
            panic!("expected an invite");
        };
        let received = CallOffer {
            media,
            video_codecs: &video_codecs,
        };
        let ev = b.on_invite(agent(1), Ok(()), &call_id, received, T0);
        assert_eq!(ev[0].snapshot().video_codecs, offer);

        let (_, accept, _) = b.accept(&call_id, &chosen, T0).expect("accept");
        let json = serde_json::to_value(&accept).expect("json");
        assert_eq!(json["video_codecs"], serde_json::json!(["vp8"]));
        a.on_remote_frame(agent(2), &over_wire(&accept), T0);
        for reg in [&a, &b] {
            let json = serde_json::to_value(reg.get(&call_id)).expect("json");
            assert_eq!(json["video_codecs"], serde_json::json!(offer));
            assert_eq!(json["accepted_video_codecs"], serde_json::json!(["vp8"]));
        }
    }

    #[test]
    fn out_of_bounds_peer_codecs_are_dropped_and_the_call_still_rings() {
        let too_many = vec!["vp8".to_owned(); MAX_VIDEO_CODECS + 1];
        assert!(valid_video_codecs(&too_many[1..]));
        assert!(valid_video_codecs(
            &["avc1.42E01F", "x-codec_2"].map(str::to_owned)
        ));
        for (n, bad) in [
            too_many,
            vec![String::new()],
            vec!["v".repeat(MAX_VIDEO_CODEC_LEN + 1)],
            vec!["vp8\n".to_owned()],
            vec!["<b>vp8</b>".to_owned()],
            vec!["vp8\"".to_owned()],
            vec!["vp8'".to_owned()],
            vec!["vp8&amp".to_owned()],
        ]
        .into_iter()
        .enumerate()
        {
            assert!(!valid_video_codecs(&bad), "{bad:?}");
            let mut reg = CallRegistry::new();
            let offer = CallOffer {
                media: AV,
                video_codecs: &bad,
            };
            let ev = reg.on_invite(agent(1), Ok(()), &id(n as u8), offer, T0);
            assert!(has_incoming(&ev));
            assert!(ev[0].snapshot().video_codecs.is_empty());
        }
    }

    // WHY: a trusted caller must stop ringing when the callee could not
    // verify it, and an app must be able to tell that from a normal hangup.
    // Only a ringing outgoing call can end this way.
    #[test]
    fn not_verified_hangup_ends_only_our_ringing_invite_with_its_own_reason() {
        let peer = agent(0x51);
        let notice = |call_id: &str| CallFrame::Hangup {
            call_id: call_id.to_owned(),
            media: AV,
            reason: Some(NOT_VERIFIED_REASON.to_owned()),
        };

        let mut caller = CallRegistry::new();
        let (invite, _) = caller.start_outgoing(peer, AV, T0).expect("start");
        let frame = CallFrame::decode(&notice(invite.call_id()).encode().expect("encode"))
            .expect("notice decodes");
        assert!(
            caller
                .on_remote_frame(agent(0x52), &frame, T0 + 1)
                .events
                .is_empty(),
            "a third party cannot end the call"
        );
        let out = caller.on_remote_frame(peer, &frame, T0 + 1);
        assert_eq!(
            out.events[0].snapshot().reason,
            Some(EndReason::NotVerified)
        );
        assert_eq!(
            serde_json::to_value(EndReason::NotVerified).expect("json"),
            "not_verified"
        );

        let mut callee = CallRegistry::new();
        callee.on_invite(peer, Ok(()), &id(0x53), AV, T0);
        let out = callee.on_remote_frame(peer, &notice(&id(0x53)), T0 + 1);
        assert_eq!(
            out.events[0].snapshot().reason,
            Some(EndReason::RemoteHangup)
        );
    }

    /// #2913: the callee restarted, so its discovery cache and bindings are
    /// empty and only the persisted ADR 0089 record places the caller on its
    /// machine. The tests drive the real gates over a record read back from
    /// disk; no network.
    mod restart_cold {
        use super::*;
        use crate::connect::ConnectPolicy;
        use crate::identity::{AgentCertificate, AgentKeypair, MachineKeypair, UserKeypair};
        use crate::owner_trust::OwnerTrust;
        use crate::peer_evidence::{
            record_for_test, record_with_certificate_for_test, EvidenceConfig, EvidenceRuntime,
            IngestSource, PeerEvidenceStore, RuntimePolicy,
        };
        use crate::revocation::{RevocationRecord, RevocationSet, RevokedSubject};
        use std::sync::Arc;
        use tokio::sync::RwLock;

        struct Peer {
            agent: AgentKeypair,
            machine: MachineId,
        }

        struct Restarted {
            _dir: tempfile::TempDir,
            contacts: Arc<RwLock<ContactStore>>,
            cache: Arc<RwLock<HashMap<AgentId, crate::DiscoveredAgent>>>,
            revocations: Arc<RwLock<RevocationSet>>,
            bindings: crate::dm_inbox::AuthenticatedMachineBindings,
            trust: OwnerTrust,
            evidence: Arc<EvidenceRuntime>,
        }

        /// `agents` agents that share one machine.
        fn peers(agents: usize) -> (MachineKeypair, Vec<Peer>) {
            let machine = MachineKeypair::generate().expect("machine");
            let peers = (0..agents)
                .map(|_| Peer {
                    agent: AgentKeypair::generate().expect("agent"),
                    machine: machine.machine_id(),
                })
                .collect();
            (machine, peers)
        }

        impl Restarted {
            /// A callee that stored a record for each of `known` before the
            /// restart, and shares a group with all of them.
            async fn new(machine: &MachineKeypair, known: &[Peer]) -> Self {
                let dir = tempfile::tempdir().expect("tmpdir");
                let bindings = crate::dm_inbox::AuthenticatedMachineBindings::default();
                let trust = OwnerTrust::new(None, Arc::clone(&bindings));
                let revocations = Arc::new(RwLock::new(RevocationSet::new()));
                let policy = Arc::new(RuntimePolicy::new(
                    AgentKeypair::generate().expect("local").agent_id(),
                    trust.clone(),
                    Arc::clone(&revocations),
                ));
                policy.set_groups(Arc::new(|_| Some(true)));
                let now = crate::dm_capability::now_unix_ms();
                {
                    let store = PeerEvidenceStore::open(
                        dir.path(),
                        EvidenceConfig::default(),
                        policy.clone(),
                        now,
                    )
                    .expect("store");
                    for peer in known {
                        store
                            .ingest(
                                record_for_test(&peer.agent, machine, now, now),
                                IngestSource::Hello,
                                now,
                            )
                            .expect("ingest");
                    }
                    store.flush(now, true).expect("flush");
                }
                let evidence = Arc::new(EvidenceRuntime::default());
                trust.install_evidence(&evidence);
                evidence.start(
                    dir.path().to_owned(),
                    EvidenceConfig::default(),
                    policy,
                    Arc::default(),
                );
                assert!(evidence.wait(0).await, "evidence store must load");
                let contacts = ContactStore::new(dir.path().join("contacts.json"));
                Self {
                    _dir: dir,
                    contacts: Arc::new(RwLock::new(contacts)),
                    cache: Arc::default(),
                    revocations,
                    bindings,
                    trust,
                    evidence,
                }
            }

            async fn set_trust(&self, peer: &Peer, level: TrustLevel) {
                self.contacts
                    .write()
                    .await
                    .set_trust(&peer.agent.agent_id(), level);
            }

            /// Give `peer`'s stored record a certificate that was valid when
            /// the record was stored and has expired since.
            fn expire_record_certificate(&self, machine: &MachineKeypair, peer: &Peer) {
                let now_ms = crate::dm_capability::now_unix_ms();
                let expired = now_ms / 1000 - crate::identity::EXPIRY_CLOCK_SKEW_SECS - 10;
                let owner = UserKeypair::generate().expect("owner");
                let cert = AgentCertificate::issue_with_expiry(&owner, &peer.agent, Some(expired))
                    .expect("certificate");
                self.evidence
                    .store()
                    .expect("store")
                    .ingest(
                        record_with_certificate_for_test(
                            &peer.agent,
                            machine,
                            Some(&cert),
                            now_ms,
                            now_ms,
                        ),
                        IngestSource::Hello,
                        now_ms - 20_000,
                    )
                    .expect("ingest");
            }

            async fn revoke(&self, peer: &Peer) {
                let record = RevocationRecord::sign(
                    RevokedSubject::Agent(peer.agent.agent_id()),
                    peer.agent.public_key(),
                    peer.agent.secret_key(),
                    crate::dm_capability::now_unix_ms() / 1000,
                    None,
                )
                .expect("sign revocation");
                self.revocations
                    .write()
                    .await
                    .verify_and_insert(record, None)
                    .expect("revoke");
            }

            async fn ring_from(
                &self,
                peer: &Peer,
                machine: &MachineId,
                dm_verified: bool,
            ) -> Result<(), CallRefusal> {
                crate::Agent::call_gate_inbound_with(
                    &self.cache,
                    &self.contacts,
                    &self.revocations,
                    &Arc::default(),
                    &Arc::new(std::sync::RwLock::new(Arc::new(ConnectPolicy::default()))),
                    &self.trust,
                    &peer.agent.agent_id(),
                    machine,
                    dm_verified,
                )
                .await
            }

            async fn ring(&self, peer: &Peer) -> Result<(), CallRefusal> {
                self.ring_from(peer, &peer.machine, true).await
            }

            async fn answer(&self, peer: &Peer) -> Result<(), CallRefusal> {
                crate::Agent::call_gate_outbound_with(
                    &self.cache,
                    &self.contacts,
                    &self.revocations,
                    &Arc::default(),
                    &Arc::new(std::sync::RwLock::new(Arc::new(ConnectPolicy::default()))),
                    &self.trust,
                    &peer.agent.agent_id(),
                    &peer.machine,
                    self.trust.evidence_pairing(&peer.agent.agent_id()).await,
                )
                .await
            }

            async fn may_notify(&self, peer: &Peer) -> bool {
                crate::Agent::may_notify_unverified_caller(
                    &self.contacts,
                    &self.revocations,
                    &peer.agent.agent_id(),
                    &peer.machine,
                )
                .await
            }
        }

        // WHY: the #2913 regression. Fails with `NotVerified` if either gate
        // needs a warm discovery cache.
        #[tokio::test]
        async fn trusted_caller_rings_and_can_be_answered() {
            let (machine, peers) = peers(1);
            let callee = Restarted::new(&machine, &peers).await;
            callee.set_trust(&peers[0], TrustLevel::Trusted).await;

            let verdict = callee.ring(&peers[0]).await;
            assert_eq!(verdict, Ok(()));
            let mut reg = CallRegistry::new();
            let events = reg.on_invite(peers[0].agent.agent_id(), verdict, &id(0x60), AV, T0);
            assert!(has_incoming(&events), "the call must ring");
            assert_eq!(callee.answer(&peers[0]).await, Ok(()));
            assert!(
                callee.cache.read().await.is_empty(),
                "evidence must never be copied into the discovery cache"
            );
        }

        // WHY: the record proves only the machine. It must not stand in for
        // trust, for a verified DM, or for another machine.
        #[tokio::test]
        async fn evidence_alone_does_not_admit() {
            let (machine, peers) = peers(1);
            let callee = Restarted::new(&machine, &peers).await;
            for level in [None, Some(TrustLevel::Known), Some(TrustLevel::Blocked)] {
                if let Some(level) = level {
                    callee.set_trust(&peers[0], level).await;
                }
                assert_eq!(
                    callee.ring(&peers[0]).await,
                    Err(CallRefusal::Untrusted),
                    "{level:?}"
                );
                assert_eq!(
                    callee.answer(&peers[0]).await,
                    Err(CallRefusal::Untrusted),
                    "{level:?}"
                );
            }
            callee.set_trust(&peers[0], TrustLevel::Trusted).await;
            assert_eq!(
                callee.ring_from(&peers[0], &peers[0].machine, false).await,
                Err(CallRefusal::NotVerified),
                "an unverified DM never rings"
            );
            assert_eq!(
                callee
                    .ring_from(&peers[0], &MachineId([0x77; 32]), true)
                    .await,
                Err(CallRefusal::NotVerified),
                "the record names another machine"
            );
        }

        // WHY: a trusted contact with no record stays unverified. It must be
        // told, and nobody else may be.
        #[tokio::test]
        async fn trusted_caller_without_evidence_is_refused_and_only_it_is_told() {
            let (machine, peers) = peers(1);
            let callee = Restarted::new(&machine, &[]).await;
            assert!(!callee.may_notify(&peers[0]).await, "stranger");
            callee.set_trust(&peers[0], TrustLevel::Known).await;
            assert!(!callee.may_notify(&peers[0]).await, "known");
            callee.set_trust(&peers[0], TrustLevel::Blocked).await;
            assert!(!callee.may_notify(&peers[0]).await, "blocked");
            callee.set_trust(&peers[0], TrustLevel::Trusted).await;
            assert_eq!(callee.ring(&peers[0]).await, Err(CallRefusal::NotVerified));
            assert_eq!(
                callee.answer(&peers[0]).await,
                Err(CallRefusal::NotVerified)
            );
            assert!(callee.may_notify(&peers[0]).await, "trusted");
        }

        #[tokio::test]
        async fn revoked_caller_is_refused_and_not_told() {
            let (machine, peers) = peers(1);
            let callee = Restarted::new(&machine, &peers).await;
            callee.set_trust(&peers[0], TrustLevel::Trusted).await;
            assert_eq!(callee.ring(&peers[0]).await, Ok(()), "control");
            callee.revoke(&peers[0]).await;
            assert_eq!(callee.ring(&peers[0]).await, Err(CallRefusal::NotVerified));
            assert_eq!(
                callee.answer(&peers[0]).await,
                Err(CallRefusal::NotVerified)
            );
            assert!(!callee.may_notify(&peers[0]).await);
        }

        // WHY: a live source beats the stored record, for the machine and
        // for the certificate expiry.
        #[tokio::test]
        async fn live_binding_overrides_the_record() {
            let (machine, peers) = peers(1);
            let now = crate::dm_capability::now_unix_ms() / 1000;
            let expired = now - crate::identity::EXPIRY_CLOCK_SKEW_SECS - 10;
            for (bound, expiry) in [
                (peers[0].machine, Some(expired)),
                (MachineId([0x77; 32]), None),
            ] {
                let callee = Restarted::new(&machine, &peers).await;
                callee.set_trust(&peers[0], TrustLevel::Trusted).await;
                crate::dm_inbox::record_authenticated_machine_binding_with_expiry(
                    &callee.bindings,
                    peers[0].agent.agent_id(),
                    bound,
                    now,
                    expiry,
                )
                .await;
                assert_eq!(callee.ring(&peers[0]).await, Err(CallRefusal::NotVerified));
                assert_eq!(
                    callee.answer(&peers[0]).await,
                    Err(CallRefusal::NotVerified)
                );
            }
        }

        // WHY: #192. A blocked agent on the caller's machine denies the
        // machine with a warm cache, so it must also deny it when only
        // evidence knows it.
        #[tokio::test]
        async fn blocked_co_resident_known_from_evidence_denies_the_machine() {
            let (machine, peers) = peers(2);
            let callee = Restarted::new(&machine, &peers).await;
            callee.set_trust(&peers[0], TrustLevel::Trusted).await;
            callee.set_trust(&peers[1], TrustLevel::Trusted).await;
            assert_eq!(callee.ring(&peers[0]).await, Ok(()), "control");
            callee.set_trust(&peers[1], TrustLevel::Blocked).await;
            assert_eq!(callee.ring(&peers[0]).await, Err(CallRefusal::Untrusted));
        }

        // WHY: #192. A revoked or expired record is not usable, but its agent
        // is still on the machine and must deny it, as with a warm cache.
        #[tokio::test]
        async fn revoked_or_expired_co_resident_denies_the_machine() {
            let (machine, peers) = peers(2);
            for revoke in [true, false] {
                let callee = Restarted::new(&machine, &peers).await;
                callee.set_trust(&peers[0], TrustLevel::Trusted).await;
                callee.set_trust(&peers[1], TrustLevel::Trusted).await;
                assert_eq!(callee.ring(&peers[0]).await, Ok(()), "control");
                let refusal = if revoke {
                    callee.revoke(&peers[1]).await;
                    CallRefusal::Revoked
                } else {
                    callee.expire_record_certificate(&machine, &peers[1]);
                    CallRefusal::NotVerified
                };
                assert_eq!(callee.ring(&peers[0]).await, Err(refusal));
            }
        }

        // WHY: the certificate inside the record can expire while the record
        // itself is still fresh.
        #[tokio::test]
        async fn expired_certificate_in_the_record_refuses() {
            let (machine, peers) = peers(1);
            let callee = Restarted::new(&machine, &peers).await;
            callee.set_trust(&peers[0], TrustLevel::Trusted).await;
            assert_eq!(callee.ring(&peers[0]).await, Ok(()), "control");
            callee.expire_record_certificate(&machine, &peers[0]);
            assert_eq!(callee.ring(&peers[0]).await, Err(CallRefusal::NotVerified));
            assert_eq!(
                callee.answer(&peers[0]).await,
                Err(CallRefusal::NotVerified)
            );
        }

        #[tokio::test]
        async fn incomplete_revocation_set_refuses() {
            let (machine, peers) = peers(1);
            let callee = Restarted::new(&machine, &peers).await;
            callee.set_trust(&peers[0], TrustLevel::Trusted).await;
            assert_eq!(callee.ring(&peers[0]).await, Ok(()), "control");
            *callee.revocations.write().await =
                RevocationSet::quarantined_carrier(crate::revocation::REVOCATION_CARRIER_V3);
            assert_eq!(callee.ring(&peers[0]).await, Err(CallRefusal::NotVerified));
            assert_eq!(
                callee.answer(&peers[0]).await,
                Err(CallRefusal::NotVerified)
            );
        }
    }

    /// #980 (ADR-0073 × ADR-0070): the inbound call gate admits a caller
    /// that fails ONLY on trust when it holds a live `Call` ShareGrant for
    /// this daemon's agent — and nothing else. Every test drives the real
    /// gate (`Agent::call_gate_inbound_with`, the body of
    /// `call_gate_inbound`) over the real grant store, authenticated
    /// bindings, revocation set and connect ACL; no network.
    mod call_grant {
        use super::*;
        use crate::connect::{ConnectAcl, ConnectAllowEntry, ConnectPolicy};
        use crate::identity::{AgentCertificate, AgentKeypair, UserKeypair};
        use crate::owner_trust::OwnerTrust;
        use crate::revocation::RevocationSet;
        use crate::share_grant::{Grantee, ShareCap, ShareGrant, ShareGrantStore};
        use std::sync::Arc;
        use tokio::sync::RwLock;

        fn real_now() -> u64 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        }

        /// Owner A's daemon hosting callee agent A1. User B's agent B1 on
        /// machine MB is a stranger (no contact entry) with an authenticated
        /// binding and an owner-B certificate in the discovery cache.
        struct World {
            dir: tempfile::TempDir,
            owner_a: UserKeypair,
            a1: AgentId,
            user_b: UserKeypair,
            b1: AgentId,
            mb: MachineId,
            contacts: Arc<RwLock<ContactStore>>,
            cache: Arc<RwLock<HashMap<AgentId, crate::DiscoveredAgent>>>,
            revocations: Arc<RwLock<RevocationSet>>,
            bindings: crate::dm_inbox::AuthenticatedMachineBindings,
            move_state: Arc<RwLock<crate::key_move::MoveState>>,
        }

        impl World {
            async fn new() -> Self {
                let dir = tempfile::tempdir().expect("tmpdir");
                let owner_a = UserKeypair::generate().expect("owner a");
                let user_b = UserKeypair::generate().expect("user b");
                let a1 = AgentKeypair::generate().expect("a1").agent_id();
                let b1_kp = AgentKeypair::generate().expect("b1");
                let b1 = b1_kp.agent_id();
                let mb = MachineId([0xB0; 32]);
                let bindings = crate::dm_inbox::AuthenticatedMachineBindings::default();
                crate::dm_inbox::record_authenticated_machine_binding(
                    &bindings,
                    b1,
                    mb,
                    real_now(),
                )
                .await;
                let cert = AgentCertificate::issue(&user_b, &b1_kp).expect("cert");
                let entry = crate::DiscoveredAgent {
                    self_name: None,
                    agent_id: b1,
                    machine_id: mb,
                    user_id: cert.user_id().ok(),
                    addresses: Vec::new(),
                    announced_at: 0,
                    last_seen: 0,
                    machine_public_key: Vec::new(),
                    nat_type: None,
                    can_receive_direct: None,
                    is_relay: None,
                    is_coordinator: None,
                    reachable_via: Vec::new(),
                    relay_candidates: Vec::new(),
                    cert_not_after: cert.not_after(),
                    agent_certificate: Some(cert),
                    agent_public_key: b1_kp.public_key().as_bytes().to_vec(),
                    cert_digest: None,
                };
                let mut cache = HashMap::new();
                cache.insert(b1, entry);
                let contacts = ContactStore::new(dir.path().join("contacts.json"));
                Self {
                    dir,
                    owner_a,
                    a1,
                    user_b,
                    b1,
                    mb,
                    contacts: Arc::new(RwLock::new(contacts)),
                    cache: Arc::new(RwLock::new(cache)),
                    revocations: Arc::new(RwLock::new(RevocationSet::new())),
                    bindings,
                    move_state: Arc::new(RwLock::new(crate::key_move::MoveState::default())),
                }
            }

            /// A grant from owner A to user B over A1.
            fn grant(&self, caps: Vec<ShareCap>, not_before: u64, expiry: u64) -> ShareGrant {
                ShareGrant::sign(
                    &self.owner_a,
                    [0x44; 32],
                    Grantee::User(self.user_b.user_id()),
                    vec![self.a1],
                    caps,
                    not_before,
                    expiry,
                )
                .expect("sign grant")
            }

            /// Owner-trust source of A1's daemon holding `grants` (each
            /// accepted inside its own window).
            async fn daemon(&self, grants: &[ShareGrant]) -> OwnerTrust {
                let store = ShareGrantStore::in_memory(self.a1, Some(self.owner_a.user_id()));
                for grant in grants {
                    store
                        .accept(grant.clone(), grant.not_before)
                        .await
                        .expect("accept grant");
                }
                let trust =
                    OwnerTrust::new(Some(self.owner_a.user_id()), Arc::clone(&self.bindings));
                trust.install_share_grant_store(Arc::new(store));
                trust
            }

            /// Record B1 in the contact store at `level`.
            async fn set_trust(&self, level: TrustLevel) {
                let mut contacts = self.contacts.write().await;
                contacts.add(Contact {
                    agent_id: self.b1,
                    trust_level: level,
                    label: None,
                    added_at: 0,
                    last_seen: None,
                    identity_type: IdentityType::Anonymous,
                    machines: Vec::new(),
                    dm_capabilities: None,
                });
            }

            /// Move the cached certificate expiry into the past. The
            /// certificate object itself stays valid, so a User grant can
            /// still match.
            async fn expire_cached_cert(&self) {
                let mut cache = self.cache.write().await;
                let entry = cache.get_mut(&self.b1).expect("cached callee");
                let now = real_now();
                entry.cert_not_after =
                    Some(now.saturating_sub(crate::identity::EXPIRY_CLOCK_SKEW_SECS + 1));
            }

            /// Pin B1 to a machine other than MB. Trust evaluation then
            /// returns a machine-pin mismatch.
            async fn pin_to_other_machine(&self) {
                let mut contacts = self.contacts.write().await;
                contacts.add(Contact {
                    agent_id: self.b1,
                    trust_level: TrustLevel::Trusted,
                    label: None,
                    added_at: 0,
                    last_seen: None,
                    identity_type: IdentityType::Pinned,
                    machines: vec![crate::contacts::MachineRecord {
                        machine_id: MachineId([0x11; 32]),
                        label: None,
                        first_seen: 0,
                        last_seen: 0,
                        pinned: true,
                    }],
                    dm_capabilities: None,
                });
            }

            /// Cache an owner-signed placement that pins B1 to a machine
            /// other than MB. The Call grant stays live; the ADR-0043
            /// pairing check denies the pair.
            async fn pin_placement_elsewhere(&self) {
                let cert = self
                    .cache
                    .read()
                    .await
                    .get(&self.b1)
                    .and_then(|entry| entry.agent_certificate.clone())
                    .expect("callee certificate");
                let record = crate::key_move::PlacementRecord::sign(
                    self.b1,
                    self.user_b.public_key().as_bytes(),
                    crate::key_move::Placement::Pinned(MachineId([0xEE; 32])),
                    1,
                    real_now(),
                    self.user_b.secret_key(),
                )
                .expect("sign placement");
                let authority =
                    crate::key_move::PlacementAuthority::cert_issuer(&cert).expect("authority");
                self.move_state
                    .write()
                    .await
                    .cache_placement(record, authority)
                    .expect("cache placement");
            }

            /// The inbound call verdict for B1 ringing A1 from MB.
            async fn ring(
                &self,
                trust: &OwnerTrust,
                policy: ConnectPolicy,
            ) -> Result<(), CallRefusal> {
                let policy = Arc::new(std::sync::RwLock::new(Arc::new(policy)));
                crate::Agent::call_gate_inbound_with(
                    &self.cache,
                    &self.contacts,
                    &self.revocations,
                    &self.move_state,
                    &policy,
                    trust,
                    &self.b1,
                    &self.mb,
                    true,
                )
                .await
            }

            /// The outbound call verdict for A1 calling B1 on MB.
            async fn dial(
                &self,
                trust: &OwnerTrust,
                policy: ConnectPolicy,
            ) -> Result<(), CallRefusal> {
                let policy = Arc::new(std::sync::RwLock::new(Arc::new(policy)));
                crate::Agent::call_gate_outbound_with(
                    &self.cache,
                    &self.contacts,
                    &self.revocations,
                    &self.move_state,
                    &policy,
                    trust,
                    &self.b1,
                    &self.mb,
                    None,
                )
                .await
            }

            /// Owner A revokes `grant` over the real `x0x.revocation.v3`
            /// ingest path.
            async fn revoke(&self, grant: &ShareGrant) {
                let record = crate::revocation::RevocationRecord::sign(
                    crate::revocation::RevokedSubject::ShareGrant(
                        crate::revocation::ShareGrantRevocation {
                            grant_id: grant.grant_id,
                            owner: grant.owner,
                            grant_expiry: grant.expiry,
                        },
                    ),
                    self.owner_a.public_key(),
                    self.owner_a.secret_key(),
                    real_now(),
                    None,
                )
                .expect("sign revocation");
                let payload = bincode::serialize(&vec![record]).expect("encode");
                assert!(
                    crate::ingest_share_grant_revocations(
                        &crate::owner_trust::OwnerTrust::default(),
                        &self.revocations,
                        Some(self.dir.path().to_path_buf()),
                        &payload,
                    )
                    .await,
                    "the owner's v3 revocation must be accepted"
                );
            }
        }

        fn acl(
            entries: Vec<ConnectAllowEntry>,
            grant_allow: Vec<crate::connect::ConnectOwnerEntry>,
        ) -> ConnectPolicy {
            ConnectPolicy::Enabled(ConnectAcl {
                loaded_from: std::path::PathBuf::from("/test/connect-acl.toml"),
                loaded_at_unix_ms: 0,
                allow: entries,
                owner_allow: Vec::new(),
                grant_allow,
            })
        }

        /// A `principal = "grant"` entry for loopback SSH. The call gate
        /// treats any such entry as the grant selector; it does not check
        /// the port. Port 22 is the Connect cap the regression carries.
        fn grant_ssh() -> crate::connect::ConnectOwnerEntry {
            crate::connect::ConnectOwnerEntry {
                description: None,
                targets: vec![crate::connect::acl::OwnerTarget::Exact(
                    "127.0.0.1:22".parse().expect("addr"),
                )],
            }
        }

        fn call_and_connect() -> Vec<ShareCap> {
            vec![ShareCap::Call, ShareCap::Connect { ports: vec![22] }]
        }

        async fn both(
            w: &World,
            trust: &OwnerTrust,
            policy: ConnectPolicy,
            expected: Result<(), CallRefusal>,
            what: &str,
        ) {
            assert_eq!(
                w.ring(trust, policy.clone()).await,
                expected,
                "inbound {what}"
            );
            assert_eq!(w.dial(trust, policy).await, expected, "outbound {what}");
        }

        fn listed(agent: AgentId, machine: MachineId) -> ConnectAllowEntry {
            ConnectAllowEntry {
                description: None,
                agent_id: agent,
                machine_id: machine,
                targets: vec!["127.0.0.1:22".parse().expect("addr")],
            }
        }

        // WHY (a): a stranger holding a live Call grant for the callee rings
        // without a contact entry. The control shows the same caller with
        // no grant is refused on trust, so the admit comes from the grant.
        // Fails if `call_gate_inbound` stops passing the caller to the
        // Call-grant promotion (it would be refused `Untrusted`).
        #[tokio::test]
        async fn call_grantee_is_admitted() {
            let w = World::new().await;
            let now = real_now();
            let none = w.daemon(&[]).await;
            assert_eq!(
                w.ring(&none, ConnectPolicy::default()).await,
                Err(CallRefusal::Untrusted),
                "control: an ungranted stranger fails on trust"
            );
            let trust = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 60, now + 3_600)])
                .await;
            assert_eq!(w.ring(&trust, ConnectPolicy::default()).await, Ok(()));
        }

        // WHY (b): the same grantee is refused once owner A revokes the grant
        // on x0x.revocation.v3, at the next evaluation and without restart.
        #[tokio::test]
        async fn call_grantee_is_refused_after_revocation() {
            let w = World::new().await;
            let now = real_now();
            let grant = w.grant(vec![ShareCap::Call], now - 60, now + 3_600);
            let trust = w.daemon(std::slice::from_ref(&grant)).await;
            assert_eq!(
                w.ring(&trust, ConnectPolicy::default()).await,
                Ok(()),
                "control: live grant admits"
            );
            w.revoke(&grant).await;
            assert_eq!(
                w.ring(&trust, ConnectPolicy::default()).await,
                Err(CallRefusal::Untrusted)
            );
        }

        // WHY (c): a Call grant that was live when accepted but whose expiry
        // has passed confers nothing — the grantee is refused on trust.
        #[tokio::test]
        async fn call_grantee_is_refused_after_expiry() {
            let w = World::new().await;
            let now = real_now();
            let live = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 60, now + 3_600)])
                .await;
            assert_eq!(
                w.ring(&live, ConnectPolicy::default()).await,
                Ok(()),
                "control: the same grantee with a live grant is admitted"
            );
            let expired = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 7_200, now - 60)])
                .await;
            assert_eq!(
                w.ring(&expired, ConnectPolicy::default()).await,
                Err(CallRefusal::Untrusted)
            );
        }

        // WHY (d): only the Call cap rings. A live Dm-only grant (proved
        // live by its `dm` access) is refused, so the promotion is keyed on
        // `Call`, not on "holds any grant".
        #[tokio::test]
        async fn dm_only_grant_is_refused() {
            let w = World::new().await;
            let now = real_now();
            let trust = w
                .daemon(&[w.grant(vec![ShareCap::Dm], now - 60, now + 3_600)])
                .await;
            let access = trust
                .grant_access(&w.contacts, &w.cache, &w.revocations, &w.b1, &w.mb)
                .await;
            assert!(access.dm && !access.call, "control: the Dm grant is live");
            assert_eq!(
                w.ring(&trust, ConnectPolicy::default()).await,
                Err(CallRefusal::Untrusted)
            );
        }

        // WHY (e): a Call grant is not an ACL bypass. With the connect ACL
        // Enabled and B1 unlisted, the grantee is refused `NotInConnectAcl`;
        // pair-listing B1 (control) admits it, and the listing alone without
        // the grant still fails on trust.
        #[tokio::test]
        async fn call_grant_does_not_override_acl_denial() {
            let w = World::new().await;
            let now = real_now();
            let trust = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 60, now + 3_600)])
                .await;
            let other = AgentKeypair::generate().expect("other").agent_id();
            assert_eq!(
                w.ring(&trust, acl(vec![listed(other, w.mb)], Vec::new()))
                    .await,
                Err(CallRefusal::NotInConnectAcl)
            );
            assert_eq!(
                w.ring(&trust, acl(vec![listed(w.b1, w.mb)], Vec::new()))
                    .await,
                Ok(()),
                "control: a listed grantee is admitted"
            );
            let none = w.daemon(&[]).await;
            assert_eq!(
                w.ring(&none, acl(vec![listed(w.b1, w.mb)], Vec::new()))
                    .await,
                Err(CallRefusal::Untrusted),
                "control: listing alone does not replace trust or the grant"
            );
        }

        // WHY: #1120 — a stranger holding a live Call grant is admitted on
        // the outbound gate, the same promotion the inbound gate already
        // applies. The control shows the same callee with no grant is
        // refused on trust, so the admit comes from the grant. Fails while
        // `call_gate_outbound_with` ignores `grant_access.call`.
        #[tokio::test]
        async fn outbound_call_grantee_is_admitted() {
            let w = World::new().await;
            let now = real_now();
            let none = w.daemon(&[]).await;
            assert_eq!(
                w.dial(&none, ConnectPolicy::default()).await,
                Err(CallRefusal::Untrusted),
                "control: an ungranted stranger is refused on trust"
            );
            let trust = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 60, now + 3_600)])
                .await;
            assert_eq!(w.dial(&trust, ConnectPolicy::default()).await, Ok(()));
        }

        // WHY: a Trusted contact is admitted with no grant. This locks the
        // pre-#1120 path so the Call promotion cannot become the only way
        // out.
        #[tokio::test]
        async fn outbound_trusted_contact_is_admitted_without_a_grant() {
            let w = World::new().await;
            w.set_trust(TrustLevel::Trusted).await;
            let none = w.daemon(&[]).await;
            assert_eq!(w.dial(&none, ConnectPolicy::default()).await, Ok(()));
        }

        // WHY: revoking the Call grant on x0x.revocation.v3 removes the
        // outbound admit at the next evaluation, with no restart.
        #[tokio::test]
        async fn outbound_call_grantee_is_refused_after_revocation() {
            let w = World::new().await;
            let now = real_now();
            let grant = w.grant(vec![ShareCap::Call], now - 60, now + 3_600);
            let trust = w.daemon(std::slice::from_ref(&grant)).await;
            assert_eq!(
                w.dial(&trust, ConnectPolicy::default()).await,
                Ok(()),
                "control: a live grant admits the outbound call"
            );
            w.revoke(&grant).await;
            assert_eq!(
                w.dial(&trust, ConnectPolicy::default()).await,
                Err(CallRefusal::Untrusted)
            );
        }

        // WHY: a Call grant whose expiry has passed confers nothing on the
        // outbound gate.
        #[tokio::test]
        async fn outbound_call_grantee_is_refused_after_expiry() {
            let w = World::new().await;
            let now = real_now();
            let live = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 60, now + 3_600)])
                .await;
            assert_eq!(
                w.dial(&live, ConnectPolicy::default()).await,
                Ok(()),
                "control: the same grantee with a live grant is admitted"
            );
            let expired = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 7_200, now - 60)])
                .await;
            assert_eq!(
                w.dial(&expired, ConnectPolicy::default()).await,
                Err(CallRefusal::Untrusted)
            );
        }

        // WHY: only the Call cap admits an outbound call. A live Dm grant
        // is refused, so the promotion is keyed on `Call`.
        #[tokio::test]
        async fn outbound_dm_only_grant_is_refused() {
            let w = World::new().await;
            let now = real_now();
            let trust = w
                .daemon(&[w.grant(vec![ShareCap::Dm], now - 60, now + 3_600)])
                .await;
            let access = trust
                .grant_access(&w.contacts, &w.cache, &w.revocations, &w.b1, &w.mb)
                .await;
            assert!(access.dm && !access.call, "control: the Dm grant is live");
            assert_eq!(
                w.dial(&trust, ConnectPolicy::default()).await,
                Err(CallRefusal::Untrusted)
            );
        }

        // WHY: a Call grant is not an outbound ACL bypass. With the connect
        // ACL Enabled and B1 unlisted, the result is `NotInConnectAcl`.
        // Pair-listing B1 admits it.
        #[tokio::test]
        async fn outbound_call_grant_does_not_override_acl_denial() {
            let w = World::new().await;
            let now = real_now();
            let trust = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 60, now + 3_600)])
                .await;
            let other = AgentKeypair::generate().expect("other").agent_id();
            assert_eq!(
                w.dial(&trust, acl(vec![listed(other, w.mb)], Vec::new()))
                    .await,
                Err(CallRefusal::NotInConnectAcl)
            );
            assert_eq!(
                w.dial(&trust, acl(vec![listed(w.b1, w.mb)], Vec::new()))
                    .await,
                Ok(()),
                "control: a listed grantee is admitted"
            );
        }

        // WHY: Blocked wins over a live Call grant. The grant must not
        // promote an explicit local denial.
        #[tokio::test]
        async fn outbound_call_grant_does_not_override_block() {
            let w = World::new().await;
            let now = real_now();
            w.set_trust(TrustLevel::Blocked).await;
            let trust = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 60, now + 3_600)])
                .await;
            assert_eq!(
                w.dial(&trust, ConnectPolicy::default()).await,
                Err(CallRefusal::Untrusted),
                "a Blocked callee stays refused"
            );
        }

        // WHY: a live Call grant does not override certificate expiry.
        // The cached `cert_not_after` is what `stream_gate` sees, and that
        // check runs before trust. The grant stays live (the certificate
        // object is still valid), so dropping the expiry input would admit
        // the callee.
        #[tokio::test]
        async fn outbound_call_grant_does_not_override_cert_expiry() {
            let w = World::new().await;
            let now = real_now();
            let trust = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 60, now + 3_600)])
                .await;
            assert_eq!(
                w.dial(&trust, ConnectPolicy::default()).await,
                Ok(()),
                "control: a live grant admits before the certificate expires"
            );
            w.expire_cached_cert().await;
            let access = trust
                .grant_access(&w.contacts, &w.cache, &w.revocations, &w.b1, &w.mb)
                .await;
            assert!(access.call, "control: the Call grant is still live");
            assert_eq!(
                w.dial(&trust, ConnectPolicy::default()).await,
                Err(CallRefusal::NotVerified)
            );
        }

        // WHY: a machine-pin mismatch stays refused. `with_owner_trust`
        // does not promote `RejectMachineMismatch`, so a live Call grant
        // cannot place the call. Fails (`Ok`) if that denial is promoted.
        #[tokio::test]
        async fn outbound_call_grant_does_not_override_machine_pin_mismatch() {
            let w = World::new().await;
            let now = real_now();
            let trust = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 60, now + 3_600)])
                .await;
            assert_eq!(
                w.dial(&trust, ConnectPolicy::default()).await,
                Ok(()),
                "control: the same grant admits before the pin"
            );
            w.pin_to_other_machine().await;
            assert_eq!(
                w.dial(&trust, ConnectPolicy::default()).await,
                Err(CallRefusal::Untrusted),
                "a pin mismatch stays refused"
            );
        }

        // WHY: a live Call grant does not override an ADR-0043 placement
        // denial. The grant still confers `call` after the placement is
        // cached, and the gate must return `NotVerified`. Dropping the
        // pairing check would admit the callee.
        #[tokio::test]
        async fn outbound_call_grant_does_not_override_pairing_denial() {
            let w = World::new().await;
            let now = real_now();
            let trust = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 60, now + 3_600)])
                .await;
            assert_eq!(
                w.dial(&trust, ConnectPolicy::default()).await,
                Ok(()),
                "control: a live grant admits before the placement denial"
            );
            w.pin_placement_elsewhere().await;
            let access = trust
                .grant_access(&w.contacts, &w.cache, &w.revocations, &w.b1, &w.mb)
                .await;
            assert!(access.call, "control: the Call grant is still live");
            assert_eq!(
                w.dial(&trust, ConnectPolicy::default()).await,
                Err(CallRefusal::NotVerified)
            );
        }

        // WHY: a Call grant plus Connect { ports: [22] } is listed by a
        // `principal = "grant"` ACL entry on both gates, with no exact
        // pair. Outbound used to drop that Connect permission and return
        // `NotInConnectAcl` while inbound admitted. Fails on the outbound
        // assert while `call_gate_outbound_with` calls `stream_acl_gate`.
        #[tokio::test]
        async fn call_and_connect_grant_satisfies_grant_acl() {
            let w = World::new().await;
            let now = real_now();
            let trust = w
                .daemon(&[w.grant(call_and_connect(), now - 60, now + 3_600)])
                .await;
            let access = trust
                .grant_access(&w.contacts, &w.cache, &w.revocations, &w.b1, &w.mb)
                .await;
            assert!(
                access.call && access.allows_connect_port(22),
                "control: the grant confers Call and Connect port 22"
            );
            let policy = acl(Vec::new(), vec![grant_ssh()]);
            both(
                &w,
                &trust,
                policy,
                Ok(()),
                "grant principal lists the grantee",
            )
            .await;
        }

        // WHY: Call alone is not a Connect grant. A `principal = "grant"`
        // entry and no pair listing still refuse both gates.
        #[tokio::test]
        async fn call_only_grant_does_not_use_grant_acl() {
            let w = World::new().await;
            let now = real_now();
            let trust = w
                .daemon(&[w.grant(vec![ShareCap::Call], now - 60, now + 3_600)])
                .await;
            let policy = acl(Vec::new(), vec![grant_ssh()]);
            both(
                &w,
                &trust,
                policy,
                Err(CallRefusal::NotInConnectAcl),
                "Call does not satisfy principal = grant",
            )
            .await;
        }

        // WHY: a Connect grant lists nothing when the ACL has no
        // `principal = "grant"` entry. Both gates stay `NotInConnectAcl`.
        #[tokio::test]
        async fn connect_grant_without_grant_acl_entry_is_refused() {
            let w = World::new().await;
            let now = real_now();
            let trust = w
                .daemon(&[w.grant(call_and_connect(), now - 60, now + 3_600)])
                .await;
            let policy = acl(Vec::new(), Vec::new());
            both(
                &w,
                &trust,
                policy,
                Err(CallRefusal::NotInConnectAcl),
                "an empty grant_allow lists nobody",
            )
            .await;
        }

        // WHY: an expired Call+Connect grant confers neither cap, so a
        // grant ACL entry does not admit either gate.
        #[tokio::test]
        async fn expired_call_and_connect_grant_does_not_use_grant_acl() {
            let w = World::new().await;
            let now = real_now();
            let trust = w
                .daemon(&[w.grant(call_and_connect(), now - 7_200, now - 60)])
                .await;
            let policy = acl(Vec::new(), vec![grant_ssh()]);
            both(
                &w,
                &trust,
                policy,
                Err(CallRefusal::Untrusted),
                "an expired grant is not a grant principal",
            )
            .await;
        }

        // WHY: revoking the Call+Connect grant on x0x.revocation.v3 removes
        // the grant-ACL admit on the next evaluation, both directions.
        #[tokio::test]
        async fn revoked_call_and_connect_grant_does_not_use_grant_acl() {
            let w = World::new().await;
            let now = real_now();
            let grant = w.grant(call_and_connect(), now - 60, now + 3_600);
            let trust = w.daemon(std::slice::from_ref(&grant)).await;
            let policy = acl(Vec::new(), vec![grant_ssh()]);
            both(
                &w,
                &trust,
                policy.clone(),
                Ok(()),
                "control: the live grant satisfies the grant ACL",
            )
            .await;
            w.revoke(&grant).await;
            both(
                &w,
                &trust,
                policy,
                Err(CallRefusal::Untrusted),
                "a revoked grant is not a grant principal",
            )
            .await;
        }
    }

    #[test]
    fn media_is_admitted_only_to_an_accepted_call() {
        let peer = agent(0xD1);
        let mut reg = CallRegistry::new();
        assert_eq!(reg.media_session(&id(1)).unwrap_err(), CallError::NotFound);
        reg.on_invite(peer, Ok(()), &id(1), AV, T0);
        assert_eq!(
            reg.media_session(&id(1)).unwrap_err(),
            CallError::InvalidState(CallState::Ringing)
        );
        assert!(reg.media_flowing(&id(1), T0).is_none());

        reg.accept(&id(1), &[], T0 + 1).expect("accept");
        let (session_peer, ended) = reg.media_session(&id(1)).expect("accepted call");
        assert_eq!(session_peer, peer);
        assert!(!ended.is_cancelled());

        let event = reg.media_flowing(&id(1), T0 + 2).expect("becomes active");
        assert_eq!(event.snapshot().state, CallState::Active);
        assert!(reg.media_flowing(&id(1), T0 + 3).is_none());
        assert!(reg.media_session(&id(1)).is_ok(), "active call re-attaches");

        reg.hangup(&id(1), T0 + 4).expect("hangup");
        assert!(ended.is_cancelled());
        assert!(reg.media_flowing(&id(1), T0 + 5).is_none());
        assert_eq!(
            reg.media_session(&id(1)).unwrap_err(),
            CallError::InvalidState(CallState::Ended)
        );
    }

    #[test]
    fn remote_hangup_and_failure_end_the_media_session() {
        let peer = agent(0xD2);
        let mut reg = CallRegistry::new();
        for (n, remote) in [(1, true), (2, false)] {
            reg.on_invite(peer, Ok(()), &id(n), AV, T0);
            reg.accept(&id(n), &[], T0).expect("accept");
            let (_, ended) = reg.media_session(&id(n)).expect("accepted call");
            if remote {
                let hangup = CallFrame::Hangup {
                    call_id: id(n),
                    media: AV,
                    reason: None,
                };
                reg.on_remote_frame(agent(0xEE), &hangup, T0);
                assert!(!ended.is_cancelled(), "a third party cannot end media");
                reg.on_remote_frame(peer, &hangup, T0);
            } else {
                reg.fail(&id(n), T0);
            }
            assert!(ended.is_cancelled());
        }
    }
}
