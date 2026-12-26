//! Typed `ConnectRequest` ("knock") protocol and pending queue.
//!
//! Keeps unsolicited contact-card exchange requests strictly isolated from
//! the DM inbox, `history.db`, and AI harness wake streams. Senders see no
//! rejection/block/queue-full oracle; recipient approval returns the local
//! card only on explicit accept.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x0x_identity::card_wire::{decode_card_link_payload, DecodedCardPayload};

use crate::groups::card::AgentCard;
use crate::identity::{AgentId, AgentKeypair, UserId};

mod accept;
mod service;
mod store;

pub use accept::{ConnectAccept, CONNECT_ACCEPT_VERSION, MAX_CONNECT_ACCEPT_BYTES};
pub use service::{ConnectAcceptOutcome, ConnectError, ConnectRequests, KnockOutcome};
use store::{Change, ConnectRequestStore};
pub use store::{StoreError, CONNECT_REQUESTS_DB_FILE};

/// DM payload prefix of a [`ConnectRequest`]. The recipient never answers a DM
/// with this prefix, whatever it does with it.
pub const CONNECT_REQUEST_DM_PREFIX: &[u8] = b"x0x-connect-request-v1\0";
/// DM payload prefix of a [`ConnectAccept`].
pub const CONNECT_ACCEPT_DM_PREFIX: &[u8] = b"x0x-connect-accept-v1\0";

/// Whether a DM payload claims to be a knock or the accept of one.
#[must_use]
pub fn is_connect_dm_payload(payload: &[u8]) -> bool {
    payload.starts_with(CONNECT_REQUEST_DM_PREFIX) || payload.starts_with(CONNECT_ACCEPT_DM_PREFIX)
}

/// Wire version for [`ConnectRequest`].
pub const CONNECT_REQUEST_VERSION: u8 = 1;
/// Hard pre-parse cap on serialized [`ConnectRequest`] bytes.
/// Sized to fit base64 ML-DSA-65 key (2,604 B) + sig (4,412 B) + signed compact v3
/// `AgentCard` link. The JSON link form of a DM-ready card does not fit.
pub const MAX_CONNECT_REQUEST_BYTES: usize = 24 * 1024;
/// Maximum plain-text characters allowed in an intro note.
pub const MAX_CONNECT_NOTE_CHARS: usize = 280;
/// Maximum accepted forward clock skew on `created_at` (5 minutes).
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
/// Default request lifetime (7 days, matching `dm_requests`).
pub const CONNECT_REQUEST_TTL_SECS: u64 = 7 * 24 * 3600;
/// Silent repeat-suppression window after a recipient rejects a sender (30 days).
pub const REJECT_SUPPRESSION_SECS: u64 = 30 * 24 * 3600;
/// Capacity of the pending queue for owner-verified senders.
pub const MAX_PENDING_VERIFIED: usize = 80;
/// Capacity of the separate pending queue for senders with no owner certificate.
pub const MAX_PENDING_UNVERIFIED: usize = 20;
/// Maximum pending knocks across both queues.
pub const MAX_PENDING_TOTAL: usize = MAX_PENDING_VERIFIED + MAX_PENDING_UNVERIFIED;
/// How long a reply to an accepted knock stays owed. An outbound knock stays
/// answerable for this long after it expires, so a reply to a knock accepted at
/// the last moment still finds it.
pub const OWED_REPLY_TTL_SECS: u64 = CONNECT_REQUEST_TTL_SECS;
/// Maximum remembered outbound knocks, used ones included.
pub const MAX_OUTBOUND_KNOCKS: usize = 1_024;
/// Maximum owed replies; at the cap the one that expires soonest is dropped.
pub const MAX_OWED_REPLIES: usize = 1_024;
/// Longest time between two attempts to send an owed reply.
pub const MAX_REPLY_RETRY_SECS: u64 = 6 * 3600;
/// Maximum accepted knocks per sender per 24 hours.
pub const MAX_PER_SENDER_PER_DAY: usize = 3;
/// Global limit on knocks reaching signature verification per 60-second window
/// (prevents ML-DSA-65 CPU DoS).
pub const MAX_GLOBAL_PER_MINUTE: usize = 120;
/// Bounded cap on tracked sender rate-limit entries (matches `dm_requests`).
///
/// A new sender arriving at the cap evicts the one with the fewest knocks in the
/// last day, breaking ties by least recent knock. Resetting a used-up daily limit
/// therefore takes a full daily allowance from every other tracked identity, not
/// one knock each. Refusing new senders instead would let such a flood lock out
/// every genuine new contact.
pub const MAX_TRACKED_SENDERS: usize = 4_096;
/// Bounded cap on remembered `(sender, request_id)` pairs of admitted knocks.
///
/// At the cap a new pair evicts the one that expires soonest, which has the
/// shortest time left in which it could be replayed.
pub const MAX_SEEN_REQUESTS: usize = 4_096;

const SIGNATURE_DOMAIN: &[u8] = b"x0x-connect-request-v1";
const DAY_SECS: u64 = 24 * 3600;
const MINUTE_SECS: u64 = 60;

mod serde_b64 {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let raw = String::deserialize(d)?;
        STANDARD
            .decode(raw.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

/// Verification tier for a queued [`ConnectRequest`]. Each tier has its own queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SenderTier {
    /// Sender presented a valid owner certificate.
    VerifiedOwner,
    /// Sender presented no owner certificate (smaller reserved quota).
    Unverified,
}

/// Errors returned while decoding or verifying a [`ConnectRequest`] or a
/// [`ConnectAccept`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConnectRequestError {
    #[error("the frame is too large")]
    Oversized,
    #[error("the frame cannot be decoded")]
    Malformed,
    #[error("unsupported frame version {0}")]
    UnsupportedVersion(u8),
    #[error("the frame has expired")]
    Expired,
    #[error("the frame's times are not valid")]
    InvalidTimestamps,
    #[error("the frame is for another agent or knock")]
    WrongRecipient,
    #[error("the frame is for another owner")]
    WrongOwner,
    #[error("the note is too long")]
    NoteTooLong,
    #[error("the note has control characters")]
    UnsafeNoteChars,
    #[error("the public key is not valid")]
    InvalidPublicKey,
    #[error("the public key belongs to another agent")]
    SenderMismatch,
    #[error("the signature is not valid")]
    InvalidSignature,
    #[error("the card is not a compact v3 link signed by the sender")]
    InvalidCard,
}

/// A signed, recipient-bound contact-card exchange request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectRequest {
    pub version: u8,
    pub request_id: [u8; 32],
    pub from_agent_id: [u8; 32],
    pub to_agent_id: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_user_id: Option<[u8; 32]>,
    /// Sender's signed card as a compact v3 link ([`AgentCard::to_link_v3`]).
    pub card_link: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(with = "serde_b64")]
    pub public_key: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub signature: Vec<u8>,
}

fn is_unsafe_note_char(c: char) -> bool {
    c.is_control()
        || ('\u{200b}'..='\u{200f}').contains(&c)
        || ('\u{2028}'..='\u{202e}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
        || c == '\u{061c}'
        || c == '\u{feff}'
}

/// Replaces line breaks/tabs with spaces, drops control/BiDi/BOM characters, and trims.
#[must_use]
pub fn sanitize_note(raw: &str) -> String {
    raw.chars()
        .filter_map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                Some(' ')
            } else if is_unsafe_note_char(c) {
                None
            } else {
                Some(c)
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn decode_v3_card_link(link: &str) -> Result<AgentCard, ConnectRequestError> {
    match decode_card_link_payload(link) {
        Ok(DecodedCardPayload::V3(wire)) => {
            AgentCard::try_from(*wire).map_err(|_| ConnectRequestError::InvalidCard)
        }
        Ok(DecodedCardPayload::Json(_)) | Err(_) => Err(ConnectRequestError::InvalidCard),
    }
}

/// Decodes a compact v3 card link and checks that `agent_id` signed the card.
fn verified_card(link: &str, agent_id: &[u8; 32]) -> Result<AgentCard, ConnectRequestError> {
    let card = decode_v3_card_link(link)?;
    if card.signature.is_none() || card.agent_id != hex::encode(agent_id) {
        return Err(ConnectRequestError::InvalidCard);
    }
    card.verify_signature()
        .map_err(|_| ConnectRequestError::InvalidCard)?;
    Ok(card)
}

/// Checks that `public_key` belongs to `signer` and signed `digest`.
fn verify_agent_signature(
    public_key: &[u8],
    signature: &[u8],
    digest: &[u8; 32],
    signer: &[u8; 32],
) -> Result<(), ConnectRequestError> {
    let pk = MlDsaPublicKey::from_bytes(public_key)
        .map_err(|_| ConnectRequestError::InvalidPublicKey)?;
    if AgentId::from_public_key(&pk).0 != *signer {
        return Err(ConnectRequestError::SenderMismatch);
    }
    let sig =
        MlDsaSignature::from_bytes(signature).map_err(|_| ConnectRequestError::InvalidSignature)?;
    verify_with_ml_dsa(&pk, digest, &sig).map_err(|_| ConnectRequestError::InvalidSignature)
}

/// Serializes a frame as a DM payload: `prefix` followed by JSON.
fn to_dm_payload<T: Serialize>(prefix: &[u8], frame: &T) -> Result<Vec<u8>, ConnectRequestError> {
    let mut payload = prefix.to_vec();
    serde_json::to_writer(&mut payload, frame).map_err(|_| ConnectRequestError::Malformed)?;
    Ok(payload)
}

impl ConnectRequest {
    /// Creates and signs a new [`ConnectRequest`] bound to `to_agent_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectRequestError::InvalidCard`] if `card_link` is not a compact
    /// v3 link of a card signed by `keypair`,
    /// [`ConnectRequestError::NoteTooLong`] if the sanitized note exceeds
    /// [`MAX_CONNECT_NOTE_CHARS`], [`ConnectRequestError::Oversized`] if the
    /// serialized request exceeds [`MAX_CONNECT_REQUEST_BYTES`], and
    /// [`ConnectRequestError::InvalidSignature`] if signing fails.
    pub fn sign_new(
        keypair: &AgentKeypair,
        request_id: [u8; 32],
        to_agent_id: AgentId,
        to_user_id: Option<UserId>,
        card_link: String,
        note: Option<&str>,
        now_secs: u64,
    ) -> Result<Self, ConnectRequestError> {
        let cleaned_note = note.map(sanitize_note).filter(|s| !s.is_empty());
        if cleaned_note
            .as_ref()
            .is_some_and(|n| n.chars().count() > MAX_CONNECT_NOTE_CHARS)
        {
            return Err(ConnectRequestError::NoteTooLong);
        }
        let from_agent_id = keypair.agent_id().0;
        verified_card(&card_link, &from_agent_id)?;

        let pk = keypair.public_key();
        let pk_bytes = pk.as_bytes().to_vec();

        let mut req = Self {
            version: CONNECT_REQUEST_VERSION,
            request_id,
            from_agent_id,
            to_agent_id: to_agent_id.0,
            to_user_id: to_user_id.map(|u| u.0),
            card_link,
            note: cleaned_note,
            created_at: now_secs,
            expires_at: now_secs.saturating_add(CONNECT_REQUEST_TTL_SECS),
            public_key: pk_bytes,
            signature: Vec::new(),
        };

        let digest = req.signable_digest();
        let sig = sign_with_ml_dsa(keypair.secret_key(), &digest)
            .map_err(|_| ConnectRequestError::InvalidSignature)?;
        req.signature = sig.as_bytes().to_vec();

        let wire = serde_json::to_vec(&req).map_err(|_| ConnectRequestError::Malformed)?;
        if wire.len() > MAX_CONNECT_REQUEST_BYTES {
            return Err(ConnectRequestError::Oversized);
        }
        Ok(req)
    }

    /// Rejects oversized wire bytes before parsing JSON.
    pub fn decode_checked(bytes: &[u8]) -> Result<Self, ConnectRequestError> {
        if bytes.len() > MAX_CONNECT_REQUEST_BYTES {
            return Err(ConnectRequestError::Oversized);
        }
        serde_json::from_slice(bytes).map_err(|_| ConnectRequestError::Malformed)
    }

    /// Domain-separated SHA-256 digest covering every field except `signature`.
    #[must_use]
    pub fn signable_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(SIGNATURE_DOMAIN);
        h.update([self.version]);
        h.update(self.request_id);
        h.update(self.from_agent_id);
        h.update(self.to_agent_id);
        match self.to_user_id {
            Some(uid) => {
                h.update([1u8]);
                h.update(uid);
            }
            None => h.update([0u8]),
        }
        h.update((self.card_link.len() as u64).to_be_bytes());
        h.update(self.card_link.as_bytes());
        match &self.note {
            Some(n) => {
                h.update([1u8]);
                h.update((n.len() as u64).to_be_bytes());
                h.update(n.as_bytes());
            }
            None => h.update([0u8]),
        }
        h.update(self.created_at.to_be_bytes());
        h.update(self.expires_at.to_be_bytes());
        h.update((self.public_key.len() as u64).to_be_bytes());
        h.update(&self.public_key);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    /// Verifies version, TTL/clock bounds, recipient and optional owner binding,
    /// note safety/length, sender key match, ML-DSA-65 signature, and signed
    /// `AgentCard` carried as a compact v3 link.
    pub fn verify(
        &self,
        expected_recipient: AgentId,
        expected_owner: Option<UserId>,
        now_secs: u64,
    ) -> Result<AgentCard, ConnectRequestError> {
        if self.version != CONNECT_REQUEST_VERSION {
            return Err(ConnectRequestError::UnsupportedVersion(self.version));
        }
        if self.to_agent_id != expected_recipient.0 {
            return Err(ConnectRequestError::WrongRecipient);
        }
        if let Some(target_owner) = self.to_user_id {
            match expected_owner {
                Some(owner) if owner.0 == target_owner => {}
                _ => return Err(ConnectRequestError::WrongOwner),
            }
        }
        if self.created_at > now_secs.saturating_add(MAX_CLOCK_SKEW_SECS)
            || self.expires_at < self.created_at
            || self.expires_at.saturating_sub(self.created_at) > CONNECT_REQUEST_TTL_SECS
        {
            return Err(ConnectRequestError::InvalidTimestamps);
        }
        if self.expires_at <= now_secs {
            return Err(ConnectRequestError::Expired);
        }
        if let Some(note) = &self.note {
            if note.chars().count() > MAX_CONNECT_NOTE_CHARS {
                return Err(ConnectRequestError::NoteTooLong);
            }
            if note.chars().any(is_unsafe_note_char) {
                return Err(ConnectRequestError::UnsafeNoteChars);
            }
        }

        verify_agent_signature(
            &self.public_key,
            &self.signature,
            &self.signable_digest(),
            &self.from_agent_id,
        )?;
        verified_card(&self.card_link, &self.from_agent_id)
    }

    /// The DM payload that carries this knock.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectRequestError::Malformed`] if it cannot be serialized.
    pub fn to_dm_payload(&self) -> Result<Vec<u8>, ConnectRequestError> {
        to_dm_payload(CONNECT_REQUEST_DM_PREFIX, self)
    }

    /// Decodes a knock from a DM payload. Nothing in it is verified yet.
    ///
    /// # Errors
    ///
    /// As [`Self::decode_checked`], and [`ConnectRequestError::Malformed`]
    /// without [`CONNECT_REQUEST_DM_PREFIX`].
    pub fn from_dm_payload(payload: &[u8]) -> Result<Self, ConnectRequestError> {
        let body = payload
            .strip_prefix(CONNECT_REQUEST_DM_PREFIX)
            .ok_or(ConnectRequestError::Malformed)?;
        Self::decode_checked(body)
    }
}

/// Pending entry stored in [`ConnectRequestQueue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingConnectRequest {
    pub request: ConnectRequest,
    pub card: AgentCard,
    /// Owner proven by the sender's certificate, if it presented one.
    pub verified_owner: Option<UserId>,
}

impl PendingConnectRequest {
    #[must_use]
    pub fn tier(&self) -> SenderTier {
        tier_of(self.verified_owner)
    }
}

fn tier_of(verified_owner: Option<UserId>) -> SenderTier {
    match verified_owner {
        Some(_) => SenderTier::VerifiedOwner,
        None => SenderTier::Unverified,
    }
}

/// A knock this node sent. It authorises one accept from `to_agent_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundKnock {
    pub to_agent_id: AgentId,
    pub request_id: [u8; 32],
    pub to_user_id: Option<UserId>,
    /// [`ConnectRequest::signable_digest`] of the knock that was sent.
    pub knock_digest: [u8; 32],
    pub created_at: u64,
    /// An accept is honoured until this time.
    pub reply_until: u64,
    /// When an accept used this knock up. Never cleared.
    pub consumed_at: Option<u64>,
}

/// An accept this node still has to send to the sender of an approved knock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwedReply {
    pub to_agent_id: AgentId,
    pub request_id: [u8; 32],
    /// [`ConnectRequest::signable_digest`] of the knock that was approved.
    pub knock_digest: [u8; 32],
    pub accepted_at: u64,
    pub expires_at: u64,
    pub attempts: u32,
    pub last_attempt_at: Option<u64>,
}

impl OwedReply {
    /// When the next attempt is due: at once, then after 1, 2, 4, ... minutes,
    /// at most [`MAX_REPLY_RETRY_SECS`] apart.
    #[must_use]
    pub fn due_at(&self) -> u64 {
        let Some(last) = self.last_attempt_at else {
            return self.accepted_at;
        };
        let doublings = self.attempts.saturating_sub(1).min(16);
        let wait = (MINUTE_SECS << doublings).min(MAX_REPLY_RETRY_SECS);
        last.saturating_add(wait)
    }
}

/// Why [`ConnectRequestQueue::accept`] did nothing.
#[derive(Debug, thiserror::Error)]
pub enum AcceptError {
    #[error("no pending knock from this sender")]
    NotPending,
    /// The sender's pending knock is not the one the user approved.
    #[error("the pending knock from this sender has a different request_id")]
    RequestIdMismatch { pending_request_id: [u8; 32] },
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Why an outbound knock was not recorded or not consumed.
#[derive(Debug, thiserror::Error)]
pub enum OutboundError {
    #[error("no outbound knock matches this agent and request_id")]
    NoMatch,
    #[error("this outbound knock was already used")]
    AlreadyConsumed,
    #[error("this outbound knock is already recorded")]
    Duplicate,
    #[error("too many unanswered outbound knocks")]
    Full,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Internal admission outcome. Never forwarded to the remote sender (no oracle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueOutcome {
    Queued,
    ReplacedExisting,
    DroppedBlocked,
    DroppedSuppressed,
    DroppedUnverifiedDisabled,
    /// A knock with this sender and `request_id` was already admitted.
    DroppedReplay,
    /// `created_at` is not strictly newer than the sender's pending knock.
    DroppedStale,
    DroppedRateLimited,
    DroppedGlobalRateLimited,
    DroppedQueueFull,
    RejectedInvalid(ConnectRequestError),
}

/// `(agent, request_id)`: the peer's agent id and the knock's request id.
type KnockKey = ([u8; 32], [u8; 32]);

/// Who a rejection silences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Subject {
    Agent([u8; 32]),
    Owner([u8; 32]),
}

/// Everything that survives a restart. Changed only through [`State::apply`].
#[derive(Debug, Default, PartialEq, Eq)]
struct State {
    pending: BTreeMap<[u8; 32], PendingConnectRequest>,
    suppressed_until: BTreeMap<Subject, u64>,
    sender_hits: BTreeMap<[u8; 32], Vec<u64>>,
    /// Each admitted knock, mapped to its `expires_at`.
    seen: BTreeMap<KnockKey, u64>,
    outbound: BTreeMap<KnockKey, OutboundKnock>,
    owed_replies: BTreeMap<KnockKey, OwedReply>,
}

impl State {
    fn apply(&mut self, change: Change) {
        match change {
            Change::PutPending(p) => {
                self.pending.insert(p.request.from_agent_id, *p);
            }
            Change::DeletePending(sender) => {
                self.pending.remove(&sender);
            }
            Change::PutSeen { key, expires_at } => {
                self.seen.insert(key, expires_at);
            }
            Change::DeleteSeen(key) => {
                self.seen.remove(&key);
            }
            Change::PutHit { sender, at } => {
                self.sender_hits.entry(sender).or_default().push(at);
            }
            Change::DeleteHits(sender) => {
                self.sender_hits.remove(&sender);
            }
            Change::Suppress { subject, until } => {
                self.suppressed_until.insert(subject, until);
            }
            Change::PutOutbound(knock) => {
                self.outbound
                    .insert((knock.to_agent_id.0, knock.request_id), knock);
            }
            Change::DeleteOutbound(key) => {
                self.outbound.remove(&key);
            }
            Change::ConsumeOutbound { target, at } => {
                for knock in self.outbound.values_mut() {
                    if knock.to_agent_id.0 == target {
                        knock.consumed_at.get_or_insert(at);
                    }
                }
            }
            Change::PutOwedReply(reply) => {
                self.owed_replies
                    .insert((reply.to_agent_id.0, reply.request_id), reply);
            }
            Change::DeleteOwedReply(key) => {
                self.owed_replies.remove(&key);
            }
            Change::PurgeAgent(agent) => {
                self.pending.remove(&agent);
                self.outbound.retain(|(to, _), _| *to != agent);
                self.owed_replies.retain(|(to, _), _| *to != agent);
            }
        }
    }

    fn prune(&mut self, now_secs: u64) {
        self.pending.retain(|_, p| p.request.expires_at > now_secs);
        self.seen.retain(|_, &mut expires_at| expires_at > now_secs);
        self.suppressed_until
            .retain(|_, &mut until| until > now_secs);
        self.outbound.retain(|_, k| k.reply_until > now_secs);
        self.owed_replies.retain(|_, r| r.expires_at > now_secs);
        self.sender_hits.retain(|_, hits| {
            hits.retain(|&t| now_secs.saturating_sub(t) < DAY_SECS);
            !hits.is_empty()
        });
    }
}

/// Isolated pending queue enforcing pre-verify global rate limiting, bounded
/// post-verify per-sender daily quotas, separate verified and unverified queues,
/// 1-pending-per-sender replacement by strictly newer knocks, replay drops until
/// expiry, and 30-day silent reject suppression of the agent and its verified
/// owner. It also holds this node's outbound knocks and owed replies.
///
/// It keeps no block list. The caller passes a check backed by the contact store
/// and the revocation set, and calls [`Self::purge_agent`] on block or revoke.
///
/// With a store, each change commits to SQLite before it applies in memory, so on
/// an error neither has the change. Calls that change state then block on disk I/O.
#[derive(Debug, Default)]
pub struct ConnectRequestQueue {
    state: State,
    /// Not persisted: it also counts knocks that fail verification, which must
    /// not cause disk writes, and its window is only a minute.
    global_hits: Vec<u64>,
    allow_unverified: bool,
    store: Option<ConnectRequestStore>,
}

impl ConnectRequestQueue {
    /// Creates a queue that is lost on restart; `allow_unverified` controls
    /// whether knocks without a verified owner certificate are accepted into
    /// the smaller unverified queue.
    #[must_use]
    pub fn new(allow_unverified: bool) -> Self {
        Self {
            allow_unverified,
            ..Self::default()
        }
    }

    /// Opens the queue persisted at `path`, creating the file (`0600` on Unix)
    /// if needed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the database cannot be opened or read, or was
    /// written by a newer schema.
    pub fn open(path: &Path, allow_unverified: bool, now_secs: u64) -> Result<Self, StoreError> {
        let mut store = ConnectRequestStore::open(path)?;
        store.commit(&[], now_secs)?;
        let mut state = State::default();
        for change in store.load()? {
            state.apply(change);
        }
        Ok(Self {
            state,
            global_hits: Vec::new(),
            allow_unverified,
            store: Some(store),
        })
    }

    fn commit(&mut self, changes: Vec<Change>, now_secs: u64) -> Result<(), StoreError> {
        if let Some(store) = &mut self.store {
            store.commit(&changes, now_secs)?;
        }
        for change in changes {
            self.state.apply(change);
        }
        Ok(())
    }

    /// Processes a raw serialized knock in strict cheap-first order:
    /// size → parse → block → suppress → unverified toggle → replay → stale →
    /// global rate limit → verify → quota → queue.
    ///
    /// `verified_owner` must come from a valid certificate for the knock's
    /// `from_agent_id`. `is_blocked` is asked about `from_agent_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if an admitted knock could not be persisted. It is
    /// then not queued, and the sender must not be told.
    pub fn ingest(
        &mut self,
        bytes: &[u8],
        recipient: AgentId,
        expected_owner: Option<UserId>,
        verified_owner: Option<UserId>,
        is_blocked: impl FnOnce(&AgentId) -> bool,
        now_secs: u64,
    ) -> Result<QueueOutcome, StoreError> {
        let req = match ConnectRequest::decode_checked(bytes) {
            Ok(r) => r,
            Err(e) => return Ok(QueueOutcome::RejectedInvalid(e)),
        };
        self.ingest_decoded(
            req,
            recipient,
            expected_owner,
            verified_owner,
            is_blocked,
            now_secs,
        )
    }

    /// Processes a decoded knock. Charges per-sender rate limits only *after*
    /// signature verification and admission checks so forged or dropped knocks
    /// cannot burn quotas, grow `sender_hits` or cause a disk write.
    ///
    /// # Errors
    ///
    /// As [`Self::ingest`].
    pub fn ingest_decoded(
        &mut self,
        req: ConnectRequest,
        recipient: AgentId,
        expected_owner: Option<UserId>,
        verified_owner: Option<UserId>,
        is_blocked: impl FnOnce(&AgentId) -> bool,
        now_secs: u64,
    ) -> Result<QueueOutcome, StoreError> {
        self.prune_memory(now_secs);

        let sender = req.from_agent_id;
        if is_blocked(&AgentId(sender)) {
            return Ok(QueueOutcome::DroppedBlocked);
        }
        if self.is_suppressed(Subject::Agent(sender))
            || verified_owner.is_some_and(|owner| self.is_suppressed(Subject::Owner(owner.0)))
        {
            return Ok(QueueOutcome::DroppedSuppressed);
        }
        let tier = tier_of(verified_owner);
        if tier == SenderTier::Unverified && !self.allow_unverified {
            return Ok(QueueOutcome::DroppedUnverifiedDisabled);
        }

        // These two drops trust unverified fields safely: they record nothing, and
        // a genuine knock with the same fields would be dropped as well. `seen`
        // holds only ids whose signature verified, so a forged id cannot get in.
        if self.state.seen.contains_key(&(sender, req.request_id)) {
            return Ok(QueueOutcome::DroppedReplay);
        }
        let existing = self.state.pending.get(&sender);
        if existing.is_some_and(|p| req.created_at <= p.request.created_at) {
            return Ok(QueueOutcome::DroppedStale);
        }
        let replaced_tier = existing.map(PendingConnectRequest::tier);

        // Charged after the drops above: they cost no verification CPU, so they
        // must not use up the budget genuine knocks need.
        if self.global_hits.len() >= MAX_GLOBAL_PER_MINUTE {
            return Ok(QueueOutcome::DroppedGlobalRateLimited);
        }
        self.global_hits.push(now_secs);

        let card = match req.verify(recipient, expected_owner, now_secs) {
            Ok(c) => c,
            Err(e) => return Ok(QueueOutcome::RejectedInvalid(e)),
        };

        if self
            .state
            .sender_hits
            .get(&sender)
            .is_some_and(|hits| hits.len() >= MAX_PER_SENDER_PER_DAY)
        {
            return Ok(QueueOutcome::DroppedRateLimited);
        }
        // A replacement that changes tier takes a slot in the other queue.
        if replaced_tier != Some(tier) && self.is_queue_full(tier) {
            return Ok(QueueOutcome::DroppedQueueFull);
        }

        let mut changes = self.sender_hit_changes(sender, now_secs);
        changes.extend(self.seen_changes((sender, req.request_id), req.expires_at));
        changes.push(Change::PutPending(Box::new(PendingConnectRequest {
            request: req,
            card,
            verified_owner,
        })));
        self.commit(changes, now_secs)?;
        Ok(if replaced_tier.is_some() {
            QueueOutcome::ReplacedExisting
        } else {
            QueueOutcome::Queued
        })
    }

    fn is_suppressed(&self, subject: Subject) -> bool {
        self.state.suppressed_until.contains_key(&subject)
    }

    fn is_queue_full(&self, tier: SenderTier) -> bool {
        let cap = match tier {
            SenderTier::VerifiedOwner => MAX_PENDING_VERIFIED,
            SenderTier::Unverified => MAX_PENDING_UNVERIFIED,
        };
        let queued = self.state.pending.values();
        queued.filter(|p| p.tier() == tier).count() >= cap
    }

    /// Records an accepted knock, evicting a tracked sender when at the cap.
    fn sender_hit_changes(&self, sender: [u8; 32], now_secs: u64) -> Vec<Change> {
        let hits = &self.state.sender_hits;
        let mut changes = Vec::new();
        if !hits.contains_key(&sender) && hits.len() >= MAX_TRACKED_SENDERS {
            let evict = hits
                .iter()
                .min_by_key(|(_, hits)| (hits.len(), hits.last().copied()));
            changes.extend(evict.map(|(k, _)| Change::DeleteHits(*k)));
        }
        changes.push(Change::PutHit {
            sender,
            at: now_secs,
        });
        changes
    }

    /// Remembers an admitted knock until `expires_at`, evicting the
    /// soonest-expiring pair when at the cap.
    fn seen_changes(&self, key: KnockKey, expires_at: u64) -> Vec<Change> {
        let seen = &self.state.seen;
        let mut changes = Vec::new();
        if seen.len() >= MAX_SEEN_REQUESTS {
            let evict = seen.iter().min_by_key(|(_, &expires_at)| expires_at);
            changes.extend(evict.map(|(k, _)| Change::DeleteSeen(*k)));
        }
        changes.push(Change::PutSeen { key, expires_at });
        changes
    }

    fn prune_memory(&mut self, now_secs: u64) {
        self.state.prune(now_secs);
        self.global_hits
            .retain(|&t| now_secs.saturating_sub(t) < MINUTE_SECS);
    }

    /// Removes everything that expired by `now_secs`, from memory and from disk.
    /// The daemon must call this periodically: expired rows otherwise stay on
    /// disk until the next change or restart.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the rows could not be deleted from disk.
    pub fn prune_expired(&mut self, now_secs: u64) -> Result<(), StoreError> {
        self.prune_memory(now_secs);
        self.commit(Vec::new(), now_secs)
    }

    /// Returns the pending knock `request_id` from `sender`, without accepting it.
    ///
    /// # Errors
    ///
    /// Returns [`AcceptError::NotPending`] if nothing is pending from `sender`, or
    /// [`AcceptError::RequestIdMismatch`] if a different knock is.
    pub fn pending(
        &self,
        sender: &AgentId,
        request_id: &[u8; 32],
        now_secs: u64,
    ) -> Result<&PendingConnectRequest, AcceptError> {
        let pending = self
            .state
            .pending
            .get(&sender.0)
            .filter(|p| p.request.expires_at > now_secs)
            .ok_or(AcceptError::NotPending)?;
        if pending.request.request_id != *request_id {
            return Err(AcceptError::RequestIdMismatch {
                pending_request_id: pending.request.request_id,
            });
        }
        Ok(pending)
    }

    /// Accepts the knock `request_id` from `sender`: removes it from the queue and
    /// records the reply owed to the sender, in one transaction. The knock stays
    /// remembered until it expires, so a replay cannot re-queue it.
    ///
    /// Import the card and allow DMs *before* calling this. Otherwise the reply can
    /// reach the peer while its first DM would still be refused.
    ///
    /// # Errors
    ///
    /// As [`Self::pending`], or [`AcceptError::Store`] if the accept could not be
    /// persisted. The knock then stays pending.
    pub fn accept(
        &mut self,
        sender: &AgentId,
        request_id: &[u8; 32],
        now_secs: u64,
    ) -> Result<PendingConnectRequest, AcceptError> {
        self.prune_memory(now_secs);
        let accepted = self.pending(sender, request_id, now_secs)?.clone();
        let owed = &self.state.owed_replies;
        let mut changes = vec![Change::DeletePending(sender.0)];
        if owed.len() >= MAX_OWED_REPLIES {
            let evict = owed.iter().min_by_key(|(_, r)| r.expires_at);
            changes.extend(evict.map(|(k, _)| Change::DeleteOwedReply(*k)));
        }
        changes.push(Change::PutOwedReply(OwedReply {
            to_agent_id: *sender,
            request_id: *request_id,
            knock_digest: accepted.request.signable_digest(),
            accepted_at: now_secs,
            expires_at: now_secs.saturating_add(OWED_REPLY_TTL_SECS),
            attempts: 0,
            last_attempt_at: None,
        }));
        self.commit(changes, now_secs)?;
        Ok(accepted)
    }

    /// Silently drops the pending knock from `sender` and suppresses repeats for
    /// 30 days, from that agent and from any agent of its verified owner. A knock
    /// already queued from another agent of that owner stays.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the rejection could not be persisted.
    pub fn reject(&mut self, sender: &AgentId, now_secs: u64) -> Result<(), StoreError> {
        self.prune_memory(now_secs);
        let until = now_secs.saturating_add(REJECT_SUPPRESSION_SECS);
        let owner = self
            .state
            .pending
            .get(&sender.0)
            .and_then(|p| p.verified_owner);
        let mut changes = vec![
            Change::DeletePending(sender.0),
            Change::Suppress {
                subject: Subject::Agent(sender.0),
                until,
            },
        ];
        changes.extend(owner.map(|owner| Change::Suppress {
            subject: Subject::Owner(owner.0),
            until,
        }));
        self.commit(changes, now_secs)
    }

    /// Forgets the pending knock from `agent`, every outbound knock to it and every
    /// reply owed to it, so an old accept cannot restore access.
    ///
    /// Call this *after* the block or contact revocation is recorded, so a knock
    /// arriving in between is refused. Seen ids, quotas and suppressions stay.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the purge could not be persisted.
    pub fn purge_agent(&mut self, agent: &AgentId, now_secs: u64) -> Result<(), StoreError> {
        self.prune_memory(now_secs);
        self.commit(vec![Change::PurgeAgent(agent.0)], now_secs)
    }

    /// Lists the pending knocks of both queues that have not expired.
    #[must_use]
    pub fn list(&self, now_secs: u64) -> Vec<&PendingConnectRequest> {
        let pending = self.state.pending.values();
        pending
            .filter(|p| p.request.expires_at > now_secs)
            .collect()
    }

    /// Records a knock this node is about to send. Call it before sending, so that
    /// even an immediate accept finds it.
    ///
    /// # Errors
    ///
    /// Returns [`OutboundError::Duplicate`] if the knock is already recorded, also
    /// when it was used up, [`OutboundError::Full`] at [`MAX_OUTBOUND_KNOCKS`]
    /// unanswered knocks, or [`OutboundError::Store`].
    pub fn record_outbound(
        &mut self,
        request: &ConnectRequest,
        now_secs: u64,
    ) -> Result<(), OutboundError> {
        self.prune_memory(now_secs);
        let outbound = &self.state.outbound;
        if outbound.contains_key(&(request.to_agent_id, request.request_id)) {
            return Err(OutboundError::Duplicate);
        }
        let mut changes = Vec::new();
        if outbound.len() >= MAX_OUTBOUND_KNOCKS {
            let evict = outbound
                .iter()
                .filter(|(_, k)| k.consumed_at.is_some())
                .min_by_key(|(_, k)| k.reply_until)
                .ok_or(OutboundError::Full)?;
            changes.push(Change::DeleteOutbound(*evict.0));
        }
        changes.push(Change::PutOutbound(OutboundKnock {
            to_agent_id: AgentId(request.to_agent_id),
            request_id: request.request_id,
            to_user_id: request.to_user_id.map(UserId),
            knock_digest: request.signable_digest(),
            created_at: request.created_at,
            reply_until: request.expires_at.saturating_add(OWED_REPLY_TTL_SECS),
            consumed_at: None,
        }));
        Ok(self.commit(changes, now_secs)?)
    }

    /// Lists the recorded outbound knocks, used ones included.
    #[must_use]
    pub fn outbound(&self, now_secs: u64) -> Vec<&OutboundKnock> {
        let outbound = self.state.outbound.values();
        outbound.filter(|k| k.reply_until > now_secs).collect()
    }

    /// Forgets an outbound knock that was recorded but certainly never sent.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the change could not be persisted.
    pub fn forget_outbound(
        &mut self,
        to: &AgentId,
        request_id: &[u8; 32],
        now_secs: u64,
    ) -> Result<(), StoreError> {
        self.prune_memory(now_secs);
        self.commit(vec![Change::DeleteOutbound((to.0, *request_id))], now_secs)
    }

    /// The recorded outbound knock `request_id` to `to`, also when it is used up.
    #[must_use]
    pub fn outbound_knock(
        &self,
        to: &AgentId,
        request_id: &[u8; 32],
        now_secs: u64,
    ) -> Option<&OutboundKnock> {
        let knock = self.state.outbound.get(&(to.0, *request_id));
        knock.filter(|k| k.reply_until > now_secs)
    }

    /// Agents with a pending knock, an outbound knock or an owed reply: the ones
    /// [`Self::purge_agent`] would change something for.
    #[must_use]
    pub fn peers(&self) -> HashSet<AgentId> {
        let pending = self.state.pending.keys();
        let outbound = self.state.outbound.keys().map(|(to, _)| to);
        let owed = self.state.owed_replies.keys().map(|(to, _)| to);
        let peers = pending.chain(outbound).chain(owed);
        peers.copied().map(AgentId).collect()
    }

    /// Uses up the outbound knock that an accept from `accepter` answers. Every
    /// other live knock to `accepter` is used up with it, so the peer cannot keep
    /// one back to restore access later.
    ///
    /// Verify the accept's signature, and that `accepter` signed it, first.
    ///
    /// # Errors
    ///
    /// Returns [`OutboundError::NoMatch`] if this node sent no such knock (or it
    /// expired or was purged), [`OutboundError::AlreadyConsumed`] if it was used
    /// before, or [`OutboundError::Store`]; the knock is then still live.
    pub fn consume_outbound(
        &mut self,
        accepter: &AgentId,
        request_id: &[u8; 32],
        now_secs: u64,
    ) -> Result<OutboundKnock, OutboundError> {
        self.prune_memory(now_secs);
        let mut knock = self
            .outbound_knock(accepter, request_id, now_secs)
            .ok_or(OutboundError::NoMatch)?
            .clone();
        if knock.consumed_at.is_some() {
            return Err(OutboundError::AlreadyConsumed);
        }
        let consume = Change::ConsumeOutbound {
            target: accepter.0,
            at: now_secs,
        };
        self.commit(vec![consume], now_secs)?;
        knock.consumed_at = Some(now_secs);
        Ok(knock)
    }

    /// Lists the replies still owed.
    #[must_use]
    pub fn owed_replies(&self, now_secs: u64) -> Vec<&OwedReply> {
        let owed = self.state.owed_replies.values();
        owed.filter(|r| r.expires_at > now_secs).collect()
    }

    /// Counts one attempt to send an owed reply. Returns whether it is still owed;
    /// if not, it must not be sent.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the attempt could not be persisted.
    pub fn record_reply_attempt(
        &mut self,
        to: &AgentId,
        request_id: &[u8; 32],
        now_secs: u64,
    ) -> Result<bool, StoreError> {
        self.prune_memory(now_secs);
        let Some(reply) = self.state.owed_replies.get(&(to.0, *request_id)) else {
            return Ok(false);
        };
        let reply = OwedReply {
            attempts: reply.attempts.saturating_add(1),
            last_attempt_at: Some(now_secs),
            ..reply.clone()
        };
        self.commit(vec![Change::PutOwedReply(reply)], now_secs)?;
        Ok(true)
    }

    /// Forgets an owed reply once it needs no more attempts.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the change could not be persisted.
    pub fn settle_reply(
        &mut self,
        to: &AgentId,
        request_id: &[u8; 32],
        now_secs: u64,
    ) -> Result<(), StoreError> {
        self.prune_memory(now_secs);
        self.commit(vec![Change::DeleteOwedReply((to.0, *request_id))], now_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dm::DmCapabilities;
    use crate::groups::card::CardGroup;

    pub(super) const OWNER: Option<UserId> = Some(UserId([0xee; 32]));

    impl ConnectRequestQueue {
        pub(super) fn knock(
            &mut self,
            req: ConnectRequest,
            recipient: AgentId,
            verified_owner: Option<UserId>,
            now: u64,
        ) -> QueueOutcome {
            self.ingest_decoded(req, recipient, None, verified_owner, |_| false, now)
                .expect("ingest")
        }
    }

    fn hit(q: &mut ConnectRequestQueue, sender: [u8; 32], now: u64) {
        let changes = q.sender_hit_changes(sender, now);
        q.commit(changes, now).expect("commit");
    }

    fn remember(q: &mut ConnectRequestQueue, key: KnockKey, expires_at: u64) {
        let changes = q.seen_changes(key, expires_at);
        q.commit(changes, 0).expect("commit");
    }

    pub(super) fn make_card_link(kp: &AgentKeypair, now: u64, signed: bool) -> String {
        let mut card = AgentCard::new("Alice".to_string(), &kp.agent_id(), &hex::encode([7u8; 32]));
        card.created_at = now;
        if signed {
            card.sign(kp).expect("sign card");
        }
        card.to_link_v3().expect("v3 link")
    }

    fn dm_ready_card(kp: &AgentKeypair, now: u64) -> AgentCard {
        let mut card = AgentCard::new(
            "Alice's laptop".to_string(),
            &kp.agent_id(),
            &hex::encode([0xa7u8; 32]),
        );
        card.created_at = now;
        card.user_id = Some(hex::encode([0xc9u8; 32]));
        card.owner_name = Some("Alice Example".to_string());
        card.addresses = vec![
            "203.0.113.10:5483".to_string(),
            "192.168.100.200:5483".to_string(),
            "[2001:db8:1234:5678:9abc:def0:1234:5678]:5483".to_string(),
        ];
        let kem_public_key = (0..1184usize).map(|i| (i % 256) as u8).collect();
        card.dm_capabilities = Some(DmCapabilities::v1_gossip_ready(kem_public_key));
        card.sign(kp).expect("sign card");
        card
    }

    fn resign(req: &mut ConnectRequest, kp: &AgentKeypair) {
        req.signature = sign_with_ml_dsa(kp.secret_key(), &req.signable_digest())
            .expect("sign")
            .as_bytes()
            .to_vec();
    }

    pub(super) fn make_req(
        sender: &AgentKeypair,
        recipient: AgentId,
        to_user: Option<UserId>,
        note: Option<&str>,
        req_id: u8,
        now: u64,
    ) -> ConnectRequest {
        let link = make_card_link(sender, now, true);
        ConnectRequest::sign_new(sender, [req_id; 32], recipient, to_user, link, note, now)
            .expect("sign request")
    }

    #[test]
    fn wire_json_roundtrip_fits_cap_and_verifies() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let owner = UserId([9u8; 32]);
        let now = 1_700_000_000;
        let sent_card = dm_ready_card(&sender, now);
        let note = "\u{1f980}".repeat(MAX_CONNECT_NOTE_CHARS);
        let req = ConnectRequest::sign_new(
            &sender,
            [0xff; 32],
            recipient.agent_id(),
            Some(owner),
            sent_card.to_link_v3().expect("v3 link"),
            Some(&note),
            now,
        )
        .expect("sign request");
        let wire = serde_json::to_vec(&req).expect("encode json");
        assert!(
            wire.len() <= MAX_CONNECT_REQUEST_BYTES,
            "wire bytes {} exceeded cap {}",
            wire.len(),
            MAX_CONNECT_REQUEST_BYTES
        );
        let decoded = ConnectRequest::decode_checked(&wire).expect("decode within cap");
        let card = decoded
            .verify(recipient.agent_id(), Some(owner), now + 10)
            .expect("valid");
        assert_eq!(card.agent_id, hex::encode(sender.agent_id().0));
        assert_eq!(card.user_id, sent_card.user_id);
        assert_eq!(card.owner_name, sent_card.owner_name);
        assert_eq!(card.addresses, sent_card.addresses);
        let kem = |c: &AgentCard| c.dm_capabilities.as_ref().map(|d| d.kem_public_key.clone());
        assert_eq!(kem(&card).map(|k| k.len()), Some(1184));
        assert_eq!(kem(&card), kem(&sent_card));
        assert_eq!(decoded.note.as_deref(), Some(note.as_str()));
    }

    #[test]
    fn json_card_link_is_rejected_by_sign_new_and_verify() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let card = dm_ready_card(&sender, now);
        let sign = |link: String| {
            ConnectRequest::sign_new(
                &sender,
                [1; 32],
                recipient.agent_id(),
                None,
                link,
                None,
                now,
            )
        };

        for link in [
            card.to_link(),
            format!(" \n{}\n", card.to_link()),
            "not a card link".to_string(),
        ] {
            assert_eq!(sign(link.clone()), Err(ConnectRequestError::InvalidCard));

            let mut req = make_req(&sender, recipient.agent_id(), None, None, 2, now);
            req.card_link = link;
            resign(&mut req, &sender);
            assert_eq!(
                req.verify(recipient.agent_id(), None, now + 1),
                Err(ConnectRequestError::InvalidCard)
            );
        }

        let padded = format!(" \n{}\n", card.to_link_v3().expect("v3 link"));
        let req = sign(padded).expect("surrounding whitespace is ignored");
        assert!(req.verify(recipient.agent_id(), None, now + 1).is_ok());
    }

    #[test]
    fn sign_new_reports_oversized_request() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut card = dm_ready_card(&sender, now);
        card.groups.push(CardGroup {
            name: "Large group".to_string(),
            invite_link: format!("x0x://invite/{}", "A".repeat(MAX_CONNECT_REQUEST_BYTES)),
        });
        card.sign(&sender).expect("sign card");
        assert_eq!(
            ConnectRequest::sign_new(
                &sender,
                [1; 32],
                recipient.agent_id(),
                None,
                card.to_link_v3().expect("v3 link"),
                None,
                now,
            ),
            Err(ConnectRequestError::Oversized)
        );
    }

    #[test]
    fn rejects_unsigned_card_and_wrong_owner() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;

        let unsigned_link = make_card_link(&sender, now, false);
        let signed = ConnectRequest::sign_new(
            &sender,
            [1; 32],
            recipient.agent_id(),
            None,
            unsigned_link.clone(),
            Some("hi"),
            now,
        );
        assert_eq!(signed, Err(ConnectRequestError::InvalidCard));
        let mut bad_card_req = make_req(&sender, recipient.agent_id(), None, None, 1, now);
        bad_card_req.card_link = unsigned_link;
        resign(&mut bad_card_req, &sender);
        assert_eq!(
            bad_card_req.verify(recipient.agent_id(), None, now + 1),
            Err(ConnectRequestError::InvalidCard)
        );

        let owner_a = UserId([1u8; 32]);
        let owner_b = UserId([2u8; 32]);
        let req = make_req(&sender, recipient.agent_id(), Some(owner_a), None, 2, now);
        assert_eq!(
            req.verify(recipient.agent_id(), Some(owner_b), now + 1),
            Err(ConnectRequestError::WrongOwner)
        );
        assert_eq!(
            req.verify(recipient.agent_id(), None, now + 1),
            Err(ConnectRequestError::WrongOwner)
        );
    }

    #[test]
    fn rejects_unsafe_note_chars_and_unbounded_expiry() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;

        let mut raw = make_req(&sender, recipient.agent_id(), None, None, 3, now);
        raw.note = Some("hi\u{202e}spoof".to_string());
        raw.signature = sign_with_ml_dsa(sender.secret_key(), &raw.signable_digest())
            .expect("sign")
            .as_bytes()
            .to_vec();
        assert_eq!(
            raw.verify(recipient.agent_id(), None, now + 1),
            Err(ConnectRequestError::UnsafeNoteChars)
        );

        let mut forever = make_req(&sender, recipient.agent_id(), None, None, 4, now);
        forever.expires_at = u64::MAX;
        forever.signature = sign_with_ml_dsa(sender.secret_key(), &forever.signable_digest())
            .expect("sign")
            .as_bytes()
            .to_vec();
        assert_eq!(
            forever.verify(recipient.agent_id(), None, now + 1),
            Err(ConnectRequestError::InvalidTimestamps)
        );
    }

    #[test]
    fn sanitizes_control_bidi_and_bom_chars() {
        assert_eq!(
            sanitize_note("hi\u{202e}\n\tthere\u{200b}\u{feff}!"),
            "hi  there!"
        );
    }

    #[test]
    fn invalid_signature_does_not_burn_sender_quota_and_unverified_toggle_works() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(false);

        let u = make_req(&sender, recipient.agent_id(), None, Some("hi"), 1, now);
        assert_eq!(
            q.knock(u, recipient.agent_id(), None, now),
            QueueOutcome::DroppedUnverifiedDisabled
        );

        for i in 0..5u8 {
            let mut bad = make_req(&sender, recipient.agent_id(), None, Some("spoof"), i, now);
            bad.note = Some("forged".to_string());
            assert!(matches!(
                q.knock(bad, recipient.agent_id(), OWNER, now),
                QueueOutcome::RejectedInvalid(ConnectRequestError::InvalidSignature)
            ));
        }
        assert!(q.state.sender_hits.is_empty());

        let good = make_req(&sender, recipient.agent_id(), None, Some("real"), 9, now);
        assert_eq!(
            q.knock(good, recipient.agent_id(), OWNER, now),
            QueueOutcome::Queued
        );
    }

    #[test]
    fn replaces_existing_and_enforces_daily_limit_and_suppression() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);

        let r1 = make_req(&sender, recipient.agent_id(), None, Some("one"), 1, now);
        let r2 = make_req(&sender, recipient.agent_id(), None, Some("two"), 2, now + 1);
        let r3 = make_req(
            &sender,
            recipient.agent_id(),
            None,
            Some("three"),
            3,
            now + 2,
        );
        let r4 = make_req(
            &sender,
            recipient.agent_id(),
            None,
            Some("four"),
            4,
            now + 3,
        );

        assert_eq!(
            q.knock(r1, recipient.agent_id(), OWNER, now),
            QueueOutcome::Queued
        );
        assert_eq!(
            q.knock(r2, recipient.agent_id(), OWNER, now + 1),
            QueueOutcome::ReplacedExisting
        );
        assert_eq!(q.list(now + 1).len(), 1);
        assert_eq!(
            q.knock(r3, recipient.agent_id(), OWNER, now + 2),
            QueueOutcome::ReplacedExisting
        );
        assert_eq!(
            q.knock(r4, recipient.agent_id(), OWNER, now + 3),
            QueueOutcome::DroppedRateLimited
        );

        q.reject(&sender.agent_id(), now + 10).expect("reject");
        assert!(q.list(now + 10).is_empty());
        let later = make_req(
            &sender,
            recipient.agent_id(),
            None,
            Some("again"),
            5,
            now + DAY_SECS + 20,
        );
        assert_eq!(
            q.knock(later, recipient.agent_id(), OWNER, now + DAY_SECS + 20),
            QueueOutcome::DroppedSuppressed
        );
    }

    fn synthetic_id(n: usize) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        id
    }

    #[test]
    fn sender_tracking_is_bounded_and_pruned_after_a_day() {
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        for i in 0..MAX_TRACKED_SENDERS + 50 {
            hit(&mut q, synthetic_id(i), now);
            assert!(q.state.sender_hits.len() <= MAX_TRACKED_SENDERS);
        }
        assert_eq!(q.state.sender_hits.len(), MAX_TRACKED_SENDERS);

        let forger = AgentKeypair::generate().expect("forger");
        let mut forged = make_req(&forger, recipient.agent_id(), None, Some("real"), 1, now);
        forged.note = Some("forged".to_string());
        let before = q.state.sender_hits.clone();
        assert_eq!(
            q.knock(forged, recipient.agent_id(), OWNER, now + 1),
            QueueOutcome::RejectedInvalid(ConnectRequestError::InvalidSignature)
        );
        assert_eq!(q.state.sender_hits, before);

        let sender = AgentKeypair::generate().expect("sender");
        let req = make_req(&sender, recipient.agent_id(), None, None, 2, now + 1);
        assert_eq!(
            q.knock(req, recipient.agent_id(), OWNER, now + 1),
            QueueOutcome::Queued
        );
        assert_eq!(q.state.sender_hits.len(), MAX_TRACKED_SENDERS);
        assert!(q.state.sender_hits.contains_key(&sender.agent_id().0));

        q.prune_expired(now + DAY_SECS).expect("prune");
        assert_eq!(q.state.sender_hits.len(), 1);
        q.prune_expired(now + 1 + DAY_SECS).expect("prune");
        assert!(q.state.sender_hits.is_empty());
    }

    #[test]
    fn sender_eviction_breaks_ties_by_least_recent_knock() {
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        // Ids descend as time advances, so map order cannot stand in for recency.
        for i in 0..MAX_TRACKED_SENDERS {
            hit(
                &mut q,
                synthetic_id(MAX_TRACKED_SENDERS - i),
                now + i as u64,
            );
        }
        hit(&mut q, [0xff; 32], now + MAX_TRACKED_SENDERS as u64);
        assert_eq!(q.state.sender_hits.len(), MAX_TRACKED_SENDERS);
        assert!(!q
            .state
            .sender_hits
            .contains_key(&synthetic_id(MAX_TRACKED_SENDERS)));
        assert!(q.state.sender_hits.contains_key(&synthetic_id(1)));
    }

    #[test]
    fn single_knock_flood_does_not_reset_a_used_up_daily_limit() {
        let limited = AgentKeypair::generate().expect("limited");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let knock = |q: &mut ConnectRequestQueue, req_id: u8, at: u64| {
            let req = make_req(&limited, recipient.agent_id(), None, None, req_id, at);
            q.knock(req, recipient.agent_id(), OWNER, at)
        };
        assert_eq!(knock(&mut q, 0, now), QueueOutcome::Queued);
        for i in 1..MAX_PER_SENDER_PER_DAY {
            assert_eq!(
                knock(&mut q, i as u8, now + i as u64),
                QueueOutcome::ReplacedExisting
            );
        }
        let later = now + MAX_PER_SENDER_PER_DAY as u64;
        for i in 0..MAX_TRACKED_SENDERS * 2 {
            hit(&mut q, synthetic_id(i), later);
        }
        assert_eq!(q.state.sender_hits.len(), MAX_TRACKED_SENDERS);
        assert_eq!(
            knock(&mut q, 9, later + 1),
            QueueOutcome::DroppedRateLimited
        );
    }

    #[test]
    fn global_limit_bounds_verification_but_ignores_cheap_drops() {
        let recipient = AgentKeypair::generate().expect("recipient");
        let blocked = AgentKeypair::generate().expect("blocked");
        let suppressed = AgentKeypair::generate().expect("suppressed");
        let unverified = AgentKeypair::generate().expect("unverified");
        let genuine = AgentKeypair::generate().expect("genuine");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(false);
        let blocked_id = blocked.agent_id();
        q.reject(&suppressed.agent_id(), now).expect("reject");

        for (kp, tier, expected) in [
            (&blocked, OWNER, QueueOutcome::DroppedBlocked),
            (&suppressed, OWNER, QueueOutcome::DroppedSuppressed),
            (&unverified, None, QueueOutcome::DroppedUnverifiedDisabled),
        ] {
            let req = make_req(kp, recipient.agent_id(), None, None, 1, now);
            for _ in 0..=MAX_GLOBAL_PER_MINUTE {
                assert_eq!(
                    q.ingest_decoded(
                        req.clone(),
                        recipient.agent_id(),
                        None,
                        tier,
                        |id| *id == blocked_id,
                        now
                    )
                    .expect("ingest"),
                    expected
                );
            }
        }
        assert!(q.global_hits.is_empty());

        let good = make_req(&genuine, recipient.agent_id(), None, Some("real"), 2, now);
        let newer = make_req(
            &genuine,
            recipient.agent_id(),
            None,
            Some("newer"),
            3,
            now + 1,
        );
        let mut forged = newer.clone();
        forged.note = Some("forged".to_string());
        let mut send =
            |req: &ConnectRequest, at: u64| q.knock(req.clone(), recipient.agent_id(), OWNER, at);
        assert_eq!(send(&good, now), QueueOutcome::Queued);
        for _ in 1..MAX_GLOBAL_PER_MINUTE {
            assert_eq!(
                send(&forged, now),
                QueueOutcome::RejectedInvalid(ConnectRequestError::InvalidSignature)
            );
        }
        assert_eq!(send(&newer, now), QueueOutcome::DroppedGlobalRateLimited);
        assert_eq!(
            send(&newer, now + MINUTE_SECS),
            QueueOutcome::ReplacedExisting
        );
    }

    #[test]
    fn duplicate_replay_charges_neither_sender_limit_nor_global_budget() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let mut send = |req: &ConnectRequest, at: u64| {
            let outcome = q.knock(req.clone(), recipient.agent_id(), OWNER, at);
            let charged = q
                .state
                .sender_hits
                .get(&sender.agent_id().0)
                .map_or(0, Vec::len);
            // (outcome, sender hits, global hits, seen ids)
            (outcome, charged, q.global_hits.len(), q.state.seen.len())
        };

        // A forged copy arriving first must not make the genuine knock look seen.
        let first = make_req(&sender, recipient.agent_id(), None, Some("one"), 1, now);
        let mut forged = first.clone();
        forged.note = Some("forged".to_string());
        assert_eq!(
            send(&forged, now),
            (
                QueueOutcome::RejectedInvalid(ConnectRequestError::InvalidSignature),
                0,
                1,
                0
            )
        );
        assert_eq!(send(&first, now), (QueueOutcome::Queued, 1, 2, 1));
        for _ in 0..=MAX_GLOBAL_PER_MINUTE {
            assert_eq!(send(&first, now), (QueueOutcome::DroppedReplay, 1, 2, 1));
        }

        let second = make_req(&sender, recipient.agent_id(), None, None, 2, now + 1);
        assert_eq!(
            send(&second, now + 1),
            (QueueOutcome::ReplacedExisting, 2, 3, 2)
        );
        assert_eq!(
            send(&first, now + 1),
            (QueueOutcome::DroppedReplay, 2, 3, 2)
        );
    }

    #[test]
    fn older_or_equal_created_at_does_not_replace_pending_knock() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let mut send = |req_id: u8, created_at: u64| {
            let req = make_req(
                &sender,
                recipient.agent_id(),
                None,
                None,
                req_id,
                created_at,
            );
            let outcome = q.knock(req, recipient.agent_id(), OWNER, now);
            let charged = q
                .state
                .sender_hits
                .get(&sender.agent_id().0)
                .map_or(0, Vec::len);
            let pending: Vec<u8> = q
                .list(now)
                .iter()
                .map(|p| p.request.request_id[0])
                .collect();
            (outcome, charged, pending)
        };

        assert_eq!(send(1, now), (QueueOutcome::Queued, 1, vec![1]));
        assert_eq!(send(2, now - 1), (QueueOutcome::DroppedStale, 1, vec![1]));
        assert_eq!(send(3, now), (QueueOutcome::DroppedStale, 1, vec![1]));
        assert_eq!(
            send(4, now + 1),
            (QueueOutcome::ReplacedExisting, 2, vec![4])
        );
    }

    #[test]
    fn accepted_knock_replay_is_not_requeued() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let req = make_req(&sender, recipient.agent_id(), None, None, 1, now);
        let expires_at = req.expires_at;
        let send = |q: &mut ConnectRequestQueue, at: u64| {
            q.knock(req.clone(), recipient.agent_id(), OWNER, at)
        };

        assert_eq!(send(&mut q, now), QueueOutcome::Queued);
        q.accept(&sender.agent_id(), &[1; 32], now).expect("accept");
        for at in [now + 1, now + DAY_SECS, expires_at - 1] {
            assert_eq!(send(&mut q, at), QueueOutcome::DroppedReplay);
            assert!(q.list(at).is_empty());
        }
        assert_eq!(
            send(&mut q, expires_at),
            QueueOutcome::RejectedInvalid(ConnectRequestError::Expired)
        );
        assert!(q.state.seen.is_empty());

        let fresh = make_req(&sender, recipient.agent_id(), None, None, 2, expires_at);
        assert_eq!(
            q.knock(fresh, recipient.agent_id(), OWNER, expires_at),
            QueueOutcome::Queued
        );
    }

    #[test]
    fn seen_ids_are_bounded_evict_soonest_expiring_and_are_pruned() {
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let key = |n: usize| ([1u8; 32], synthetic_id(n));
        // Ids descend as expiry advances, so map order cannot stand in for expiry.
        for i in 0..MAX_SEEN_REQUESTS {
            remember(&mut q, key(MAX_SEEN_REQUESTS - i), now + 1 + i as u64);
        }
        assert_eq!(q.state.seen.len(), MAX_SEEN_REQUESTS);

        let last_expiry = now + 1 + MAX_SEEN_REQUESTS as u64;
        remember(&mut q, key(MAX_SEEN_REQUESTS + 1), last_expiry);
        assert_eq!(q.state.seen.len(), MAX_SEEN_REQUESTS);
        assert!(!q.state.seen.contains_key(&key(MAX_SEEN_REQUESTS)));
        assert!(q.state.seen.contains_key(&key(MAX_SEEN_REQUESTS - 1)));
        assert!(q.state.seen.contains_key(&key(MAX_SEEN_REQUESTS + 1)));

        q.prune_expired(last_expiry - 1).expect("prune");
        assert_eq!(q.state.seen.len(), 1);
        q.prune_expired(last_expiry).expect("prune");
        assert!(q.state.seen.is_empty());
    }

    #[test]
    fn accept_requires_the_request_id_the_user_approved() {
        let sender = AgentKeypair::generate().expect("sender");
        let to = AgentId([2; 32]);
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let id = sender.agent_id();
        let shown = make_req(&sender, to, None, Some("shown"), 1, now);
        let newer = make_req(&sender, to, None, Some("newer"), 2, now + 1);
        let digest = newer.signable_digest();
        assert_eq!(q.knock(shown, to, OWNER, now), QueueOutcome::Queued);
        assert_eq!(
            q.knock(newer, to, OWNER, now + 1),
            QueueOutcome::ReplacedExisting
        );

        assert!(matches!(
            q.accept(&id, &[1; 32], now + 2),
            Err(AcceptError::RequestIdMismatch { pending_request_id }) if pending_request_id == [2; 32]
        ));
        assert_eq!(q.list(now + 2).len(), 1);
        assert!(q.owed_replies(now + 2).is_empty());

        let accepted = q.accept(&id, &[2; 32], now + 2).expect("accept");
        assert_eq!(accepted.request.note.as_deref(), Some("newer"));
        assert!(q.list(now + 2).is_empty());
        let owed = q.owed_replies(now + 2);
        assert_eq!(owed.len(), 1);
        assert_eq!((owed[0].to_agent_id, owed[0].request_id), (id, [2; 32]));
        assert_eq!(owed[0].knock_digest, digest);
        assert!(matches!(
            q.accept(&id, &[2; 32], now + 3),
            Err(AcceptError::NotPending)
        ));
    }

    #[test]
    fn expired_knock_cannot_be_accepted() {
        let sender = AgentKeypair::generate().expect("sender");
        let to = AgentId([2; 32]);
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let req = make_req(&sender, to, None, None, 1, now);
        let expires_at = req.expires_at;
        assert_eq!(q.knock(req, to, None, now), QueueOutcome::Queued);
        assert!(q.list(expires_at).is_empty());
        assert!(matches!(
            q.accept(&sender.agent_id(), &[1; 32], expires_at),
            Err(AcceptError::NotPending)
        ));
    }

    /// Fills one queue with copies of a real entry under synthetic sender ids.
    fn fill(q: &mut ConnectRequestQueue, owner: Option<UserId>, count: usize, now: u64) {
        let kp = AgentKeypair::generate().expect("filler");
        let request = make_req(&kp, AgentId([2; 32]), None, None, 0, now);
        let card = decode_v3_card_link(&request.card_link).expect("card");
        for i in 0..count {
            let mut request = request.clone();
            request.from_agent_id = synthetic_id(i);
            request.from_agent_id[31] = u8::from(owner.is_some());
            let entry = PendingConnectRequest {
                request,
                card: card.clone(),
                verified_owner: owner,
            };
            q.commit(vec![Change::PutPending(Box::new(entry))], now)
                .expect("fill");
        }
    }

    fn queued(q: &ConnectRequestQueue, tier: SenderTier, now: u64) -> usize {
        q.list(now).iter().filter(|p| p.tier() == tier).count()
    }

    #[test]
    fn verified_and_unverified_queues_never_take_each_others_slots() {
        let to = AgentId([2; 32]);
        let now = 1_700_000_000;
        for (full, full_cap, other) in [
            (None, MAX_PENDING_UNVERIFIED, OWNER),
            (OWNER, MAX_PENDING_VERIFIED, None),
        ] {
            let mut q = ConnectRequestQueue::new(true);
            fill(&mut q, full, full_cap - 1, now);
            for (id, expected) in [
                (1, QueueOutcome::Queued),
                (2, QueueOutcome::DroppedQueueFull),
            ] {
                let kp = AgentKeypair::generate().expect("sender");
                let req = make_req(&kp, to, None, None, id, now);
                assert_eq!(q.knock(req, to, full, now), expected);
            }
            let kp = AgentKeypair::generate().expect("other");
            let req = make_req(&kp, to, None, None, 3, now);
            assert_eq!(q.knock(req, to, other, now), QueueOutcome::Queued);
            assert_eq!(queued(&q, tier_of(full), now), full_cap);
            assert_eq!(queued(&q, tier_of(other), now), 1);
        }
    }

    #[test]
    fn verified_knock_does_not_evict_when_both_queues_are_full() {
        let to = AgentId([2; 32]);
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        fill(&mut q, None, MAX_PENDING_UNVERIFIED, now);
        fill(&mut q, OWNER, MAX_PENDING_VERIFIED, now);
        let kp = AgentKeypair::generate().expect("sender");
        let req = make_req(&kp, to, None, None, 1, now);
        assert_eq!(q.knock(req, to, OWNER, now), QueueOutcome::DroppedQueueFull);
        assert_eq!(q.list(now).len(), MAX_PENDING_TOTAL);
    }

    #[test]
    fn replacement_cannot_move_a_knock_into_a_full_queue() {
        let kp = AgentKeypair::generate().expect("sender");
        let to = AgentId([2; 32]);
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        fill(&mut q, None, MAX_PENDING_UNVERIFIED, now);
        let first = make_req(&kp, to, None, None, 1, now);
        assert_eq!(q.knock(first, to, OWNER, now), QueueOutcome::Queued);

        let unverified = make_req(&kp, to, None, None, 2, now + 1);
        assert_eq!(
            q.knock(unverified, to, None, now + 1),
            QueueOutcome::DroppedQueueFull
        );
        assert!(q.pending(&kp.agent_id(), &[1; 32], now + 1).is_ok());
        assert_eq!(
            queued(&q, SenderTier::Unverified, now + 1),
            MAX_PENDING_UNVERIFIED
        );
    }

    #[test]
    fn reject_suppresses_the_agent_and_its_verified_owner() {
        let rejected = AgentKeypair::generate().expect("rejected");
        let sibling = AgentKeypair::generate().expect("sibling");
        let to = AgentId([2; 32]);
        let other_owner = Some(UserId([0xdd; 32]));
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let first = make_req(&rejected, to, None, None, 1, now);
        assert_eq!(q.knock(first, to, OWNER, now), QueueOutcome::Queued);
        q.reject(&rejected.agent_id(), now).expect("reject");

        let last = now + REJECT_SUPPRESSION_SECS - 1;
        for at in [now + 1, last] {
            for (kp, owner) in [(&rejected, OWNER), (&rejected, None), (&sibling, OWNER)] {
                let req = make_req(kp, to, None, None, 2, at);
                assert_eq!(q.knock(req, to, owner, at), QueueOutcome::DroppedSuppressed);
            }
        }
        let req = make_req(&sibling, to, None, None, 3, now + 1);
        assert_eq!(q.knock(req, to, other_owner, now + 1), QueueOutcome::Queued);
        let req = make_req(&rejected, to, None, None, 4, last + 1);
        assert_eq!(q.knock(req, to, OWNER, last + 1), QueueOutcome::Queued);
    }

    #[test]
    fn rejecting_an_unverified_sender_suppresses_only_that_agent() {
        let rejected = AgentKeypair::generate().expect("rejected");
        let other = AgentKeypair::generate().expect("other");
        let to = AgentId([2; 32]);
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let req = make_req(&rejected, to, None, None, 1, now);
        assert_eq!(q.knock(req, to, None, now), QueueOutcome::Queued);
        q.reject(&rejected.agent_id(), now).expect("reject");
        let req = make_req(&other, to, None, None, 1, now);
        assert_eq!(q.knock(req, to, None, now), QueueOutcome::Queued);
    }

    #[test]
    fn outbound_knock_authorises_exactly_one_accept() {
        let me = AgentKeypair::generate().expect("me");
        let peer = AgentId([7; 32]);
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let first = make_req(&me, peer, None, None, 1, now);
        let second = make_req(&me, peer, None, None, 2, now);
        let elsewhere = make_req(&me, AgentId([8; 32]), None, None, 3, now);
        for req in [&first, &second, &elsewhere] {
            q.record_outbound(req, now).expect("record");
        }

        for (from, id) in [(AgentId([8; 32]), 1), (peer, 3), (peer, 9)] {
            assert!(matches!(
                q.consume_outbound(&from, &[id; 32], now),
                Err(OutboundError::NoMatch)
            ));
        }
        let used = q.consume_outbound(&peer, &[1; 32], now + 1).expect("use");
        assert_eq!(used.knock_digest, first.signable_digest());
        assert_eq!(used.consumed_at, Some(now + 1));
        // The unanswered sibling knock to the same peer is used up as well.
        for id in [1, 2] {
            assert!(matches!(
                q.consume_outbound(&peer, &[id; 32], now + 2),
                Err(OutboundError::AlreadyConsumed)
            ));
        }
        assert!(matches!(
            q.record_outbound(&first, now + 2),
            Err(OutboundError::Duplicate)
        ));
        q.consume_outbound(&AgentId([8; 32]), &[3; 32], now + 2)
            .expect("a knock to another peer is unaffected");
    }

    #[test]
    fn outbound_knock_outlives_the_latest_possible_owed_reply() {
        let me = AgentKeypair::generate().expect("me");
        let peer = AgentId([7; 32]);
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let req = make_req(&me, peer, None, None, 1, now);
        let last_reply = req.expires_at - 1 + OWED_REPLY_TTL_SECS;
        q.record_outbound(&req, now).expect("record");
        assert_eq!(q.outbound(last_reply).len(), 1);
        assert!(matches!(
            q.consume_outbound(&peer, &[1; 32], last_reply + 1),
            Err(OutboundError::NoMatch)
        ));
    }

    #[test]
    fn outbound_cap_evicts_only_used_knocks() {
        let me = AgentKeypair::generate().expect("me");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let mut req = make_req(&me, AgentId([7; 32]), None, None, 1, now);
        for i in 0..MAX_OUTBOUND_KNOCKS {
            req.to_agent_id = synthetic_id(i);
            q.record_outbound(&req, now).expect("record");
        }
        req.to_agent_id = synthetic_id(MAX_OUTBOUND_KNOCKS);
        assert!(matches!(
            q.record_outbound(&req, now),
            Err(OutboundError::Full)
        ));
        let used = AgentId(synthetic_id(5));
        q.consume_outbound(&used, &[1; 32], now).expect("use");
        q.record_outbound(&req, now).expect("used slot is reused");
        assert_eq!(q.outbound(now).len(), MAX_OUTBOUND_KNOCKS);
        assert!(q.outbound(now).iter().all(|k| k.to_agent_id != used));
    }

    #[test]
    fn owed_replies_are_bounded_and_drop_the_soonest_expiring() {
        let kp = AgentKeypair::generate().expect("sender");
        let to = AgentId([2; 32]);
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        for i in 0..MAX_OWED_REPLIES {
            let reply = OwedReply {
                to_agent_id: AgentId(synthetic_id(i)),
                request_id: [0; 32],
                knock_digest: [0; 32],
                accepted_at: now,
                // Expiry falls as ids rise, so map order cannot stand in for it.
                expires_at: now + 10_000 - i as u64,
                attempts: 0,
                last_attempt_at: None,
            };
            q.commit(vec![Change::PutOwedReply(reply)], now)
                .expect("fill");
        }
        let req = make_req(&kp, to, None, None, 1, now);
        assert_eq!(q.knock(req, to, None, now), QueueOutcome::Queued);
        q.accept(&kp.agent_id(), &[1; 32], now).expect("accept");
        let owed = q.owed_replies(now);
        assert_eq!(owed.len(), MAX_OWED_REPLIES);
        assert!(owed.iter().any(|r| r.to_agent_id == kp.agent_id()));
        let dropped = AgentId(synthetic_id(MAX_OWED_REPLIES - 1));
        assert!(owed.iter().all(|r| r.to_agent_id != dropped));
    }
}
