//! Typed `ConnectRequest` ("knock") protocol and pending queue.
//!
//! Keeps unsolicited contact-card exchange requests strictly isolated from
//! the DM inbox, `history.db`, and AI harness wake streams. Senders see no
//! rejection/block/queue-full oracle; recipient approval returns the local
//! card only on explicit accept.

use std::collections::{BTreeMap, HashSet};

use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x0x_identity::card_wire::{decode_card_link_payload, DecodedCardPayload};

use crate::groups::card::AgentCard;
use crate::identity::{AgentId, AgentKeypair, UserId};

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
/// Maximum queued requests per recipient in total.
pub const MAX_PENDING_TOTAL: usize = 100;
/// Reserved ceiling for owner-verified senders (intentionally lets verified knocks
/// evict unverified entries when `verified + unverified == MAX_PENDING_TOTAL`).
pub const MAX_PENDING_VERIFIED: usize = 90;
/// Reserved ceiling for unverified (no owner cert) senders.
pub const MAX_PENDING_UNVERIFIED: usize = 20;
/// Maximum accepted knocks per verified sender per 24 hours.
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

/// Verification tier for a queued [`ConnectRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SenderTier {
    /// Sender presented a valid owner certificate.
    VerifiedOwner,
    /// Sender presented no owner certificate (smaller reserved quota).
    Unverified,
}

/// Errors returned while decoding or verifying a [`ConnectRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectRequestError {
    Oversized,
    Malformed,
    UnsupportedVersion(u8),
    Expired,
    InvalidTimestamps,
    WrongRecipient,
    WrongOwner,
    NoteTooLong,
    UnsafeNoteChars,
    InvalidPublicKey,
    SenderMismatch,
    InvalidSignature,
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

impl ConnectRequest {
    /// Creates and signs a new [`ConnectRequest`] bound to `to_agent_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectRequestError::InvalidCard`] if `card_link` is not a compact
    /// v3 link, [`ConnectRequestError::NoteTooLong`] if the sanitized note exceeds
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
        decode_v3_card_link(&card_link)?;

        let pk = keypair.public_key();
        let pk_bytes = pk.as_bytes().to_vec();
        let from_agent_id = keypair.agent_id().0;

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

        let pk = MlDsaPublicKey::from_bytes(&self.public_key)
            .map_err(|_| ConnectRequestError::InvalidPublicKey)?;
        let derived = AgentId::from_public_key(&pk);
        if derived.0 != self.from_agent_id {
            return Err(ConnectRequestError::SenderMismatch);
        }

        let sig = MlDsaSignature::from_bytes(&self.signature)
            .map_err(|_| ConnectRequestError::InvalidSignature)?;
        let digest = self.signable_digest();
        verify_with_ml_dsa(&pk, &digest, &sig)
            .map_err(|_| ConnectRequestError::InvalidSignature)?;

        let card = decode_v3_card_link(&self.card_link)?;
        if card.signature.is_none() {
            return Err(ConnectRequestError::InvalidCard);
        }
        card.verify_signature()
            .map_err(|_| ConnectRequestError::InvalidCard)?;
        if card.agent_id != hex::encode(self.from_agent_id) {
            return Err(ConnectRequestError::InvalidCard);
        }
        Ok(card)
    }
}

/// Pending entry stored in [`ConnectRequestQueue`].
#[derive(Debug, Clone)]
pub struct PendingConnectRequest {
    pub request: ConnectRequest,
    pub card: AgentCard,
    pub tier: SenderTier,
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

/// Isolated pending queue enforcing pre-verify global rate limiting, bounded
/// post-verify per-sender daily quotas, split verified/unverified caps with
/// oldest-expiring unverified eviction, 1-pending-per-sender replacement by
/// strictly newer knocks, replay drops until expiry, 30-day silent reject
/// suppression, and permanent blocking.
#[derive(Debug, Default)]
pub struct ConnectRequestQueue {
    pending: BTreeMap<[u8; 32], PendingConnectRequest>,
    blocked: HashSet<[u8; 32]>,
    suppressed_until: BTreeMap<[u8; 32], u64>,
    sender_hits: BTreeMap<[u8; 32], Vec<u64>>,
    global_hits: Vec<u64>,
    /// `(sender, request_id)` of each admitted knock, mapped to its `expires_at`.
    seen: BTreeMap<([u8; 32], [u8; 32]), u64>,
    allow_unverified: bool,
}

impl ConnectRequestQueue {
    /// Creates a new queue; `allow_unverified` controls whether knocks without
    /// a verified owner certificate are accepted into the smaller reserved pool.
    #[must_use]
    pub fn new(allow_unverified: bool) -> Self {
        Self {
            allow_unverified,
            ..Self::default()
        }
    }

    /// Processes a raw serialized knock in strict cheap-first order:
    /// size → parse → block → suppress → unverified toggle → replay → stale →
    /// global rate limit → verify → quota → queue.
    pub fn ingest(
        &mut self,
        bytes: &[u8],
        recipient: AgentId,
        expected_owner: Option<UserId>,
        tier: SenderTier,
        now_secs: u64,
    ) -> QueueOutcome {
        let req = match ConnectRequest::decode_checked(bytes) {
            Ok(r) => r,
            Err(e) => return QueueOutcome::RejectedInvalid(e),
        };
        self.ingest_decoded(req, recipient, expected_owner, tier, now_secs)
    }

    /// Processes a decoded knock. Charges per-sender rate limits only *after*
    /// signature verification and admission checks so forged or dropped knocks
    /// cannot burn quotas or grow `sender_hits`.
    pub fn ingest_decoded(
        &mut self,
        req: ConnectRequest,
        recipient: AgentId,
        expected_owner: Option<UserId>,
        tier: SenderTier,
        now_secs: u64,
    ) -> QueueOutcome {
        self.prune_expired(now_secs);

        if self.blocked.contains(&req.from_agent_id) {
            return QueueOutcome::DroppedBlocked;
        }
        if let Some(&until) = self.suppressed_until.get(&req.from_agent_id) {
            if until > now_secs {
                return QueueOutcome::DroppedSuppressed;
            }
        }
        if tier == SenderTier::Unverified && !self.allow_unverified {
            return QueueOutcome::DroppedUnverifiedDisabled;
        }

        let sender = req.from_agent_id;
        let seen_key = (sender, req.request_id);
        // These two drops trust unverified fields safely: they record nothing, and
        // a genuine knock with the same fields would be dropped as well. `seen`
        // holds only ids whose signature verified, so a forged id cannot get in.
        if self.seen.contains_key(&seen_key) {
            return QueueOutcome::DroppedReplay;
        }
        if let Some(pending) = self.pending.get(&sender) {
            if req.created_at <= pending.request.created_at {
                return QueueOutcome::DroppedStale;
            }
        }

        // Charged after the drops above: they cost no verification CPU, so they
        // must not use up the budget genuine knocks need.
        if self.global_hits.len() >= MAX_GLOBAL_PER_MINUTE {
            return QueueOutcome::DroppedGlobalRateLimited;
        }
        self.global_hits.push(now_secs);

        let card = match req.verify(recipient, expected_owner, now_secs) {
            Ok(c) => c,
            Err(e) => return QueueOutcome::RejectedInvalid(e),
        };

        if let Some(hits) = self.sender_hits.get(&sender) {
            let active = hits
                .iter()
                .filter(|&&t| now_secs.saturating_sub(t) < DAY_SECS)
                .count();
            if active >= MAX_PER_SENDER_PER_DAY {
                return QueueOutcome::DroppedRateLimited;
            }
        }

        let is_replace = self.pending.contains_key(&sender);
        let mut evict_key: Option<[u8; 32]> = None;
        if !is_replace {
            let (verified_count, unverified_count) = self.tier_counts();
            let total = verified_count + unverified_count;
            match tier {
                SenderTier::Unverified => {
                    if unverified_count >= MAX_PENDING_UNVERIFIED || total >= MAX_PENDING_TOTAL {
                        return QueueOutcome::DroppedQueueFull;
                    }
                }
                SenderTier::VerifiedOwner => {
                    if verified_count >= MAX_PENDING_VERIFIED {
                        return QueueOutcome::DroppedQueueFull;
                    }
                    if total >= MAX_PENDING_TOTAL {
                        evict_key = self
                            .pending
                            .iter()
                            .filter(|(_, v)| v.tier == SenderTier::Unverified)
                            .min_by_key(|(_, v)| v.request.expires_at)
                            .map(|(k, _)| *k);
                        if evict_key.is_none() {
                            return QueueOutcome::DroppedQueueFull;
                        }
                    }
                }
            }
        }

        // Charge bounded per-sender daily quota only after admission succeeds.
        self.record_sender_hit(sender, now_secs);
        self.record_seen(seen_key, req.expires_at);

        if let Some(k) = evict_key {
            self.pending.remove(&k);
        }
        self.pending.insert(
            sender,
            PendingConnectRequest {
                request: req,
                card,
                tier,
            },
        );
        if is_replace {
            QueueOutcome::ReplacedExisting
        } else {
            QueueOutcome::Queued
        }
    }

    /// Records an accepted knock, evicting a tracked sender when at the cap.
    /// Expects [`Self::prune_expired`] to have run for `now_secs`.
    fn record_sender_hit(&mut self, sender: [u8; 32], now_secs: u64) {
        if !self.sender_hits.contains_key(&sender) && self.sender_hits.len() >= MAX_TRACKED_SENDERS
        {
            let evict = self
                .sender_hits
                .iter()
                .min_by_key(|(_, hits)| (hits.len(), hits.last().copied()))
                .map(|(k, _)| *k);
            if let Some(k) = evict {
                self.sender_hits.remove(&k);
            }
        }
        self.sender_hits.entry(sender).or_default().push(now_secs);
    }

    /// Remembers an admitted knock until `expires_at`, evicting the
    /// soonest-expiring pair when at the cap.
    fn record_seen(&mut self, key: ([u8; 32], [u8; 32]), expires_at: u64) {
        if self.seen.len() >= MAX_SEEN_REQUESTS {
            let evict = self
                .seen
                .iter()
                .min_by_key(|(_, &expires_at)| expires_at)
                .map(|(k, _)| *k);
            if let Some(k) = evict {
                self.seen.remove(&k);
            }
        }
        self.seen.insert(key, expires_at);
    }

    /// Removes expired pending entries and seen ids, stale suppressions, and
    /// empty/expired rate-limit rows.
    pub fn prune_expired(&mut self, now_secs: u64) {
        self.pending.retain(|_, p| p.request.expires_at > now_secs);
        self.seen.retain(|_, &mut expires_at| expires_at > now_secs);
        self.suppressed_until
            .retain(|_, &mut until| until > now_secs);
        self.global_hits
            .retain(|&t| now_secs.saturating_sub(t) < MINUTE_SECS);
        self.sender_hits.retain(|_, hits| {
            hits.retain(|&t| now_secs.saturating_sub(t) < DAY_SECS);
            !hits.is_empty()
        });
    }

    /// Explicitly accepts a pending request, removing it and returning its card.
    /// The knock stays remembered until it expires, so a replay cannot re-queue it.
    pub fn accept(&mut self, sender_agent_id: &[u8; 32]) -> Option<PendingConnectRequest> {
        self.pending.remove(sender_agent_id)
    }

    /// Silently drops a pending request and suppresses repeats for 30 days.
    pub fn reject(&mut self, sender_agent_id: &[u8; 32], now_secs: u64) {
        self.pending.remove(sender_agent_id);
        self.suppressed_until.insert(
            *sender_agent_id,
            now_secs.saturating_add(REJECT_SUPPRESSION_SECS),
        );
    }

    /// Permanently blocks `sender_agent_id` and removes any pending request.
    pub fn block(&mut self, sender_agent_id: &[u8; 32]) {
        self.pending.remove(sender_agent_id);
        self.suppressed_until.remove(sender_agent_id);
        self.blocked.insert(*sender_agent_id);
    }

    /// Lists all pending requests currently queued.
    #[must_use]
    pub fn list(&self) -> Vec<&PendingConnectRequest> {
        self.pending.values().collect()
    }

    fn tier_counts(&self) -> (usize, usize) {
        let mut verified = 0usize;
        let mut unverified = 0usize;
        for item in self.pending.values() {
            match item.tier {
                SenderTier::VerifiedOwner => verified += 1,
                SenderTier::Unverified => unverified += 1,
            }
        }
        (verified, unverified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dm::DmCapabilities;
    use crate::groups::card::CardGroup;

    fn make_card_link(kp: &AgentKeypair, now: u64, signed: bool) -> String {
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

    fn make_req(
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
        let bad_card_req = ConnectRequest::sign_new(
            &sender,
            [1; 32],
            recipient.agent_id(),
            None,
            unsigned_link,
            Some("hi"),
            now,
        )
        .expect("sign");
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
            q.ingest_decoded(u, recipient.agent_id(), None, SenderTier::Unverified, now),
            QueueOutcome::DroppedUnverifiedDisabled
        );

        for i in 0..5u8 {
            let mut bad = make_req(&sender, recipient.agent_id(), None, Some("spoof"), i, now);
            bad.note = Some("forged".to_string());
            assert!(matches!(
                q.ingest_decoded(
                    bad,
                    recipient.agent_id(),
                    None,
                    SenderTier::VerifiedOwner,
                    now
                ),
                QueueOutcome::RejectedInvalid(ConnectRequestError::InvalidSignature)
            ));
        }
        assert!(q.sender_hits.is_empty());

        let good = make_req(&sender, recipient.agent_id(), None, Some("real"), 9, now);
        assert_eq!(
            q.ingest_decoded(
                good,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                now
            ),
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
            q.ingest_decoded(
                r1,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                now
            ),
            QueueOutcome::Queued
        );
        assert_eq!(
            q.ingest_decoded(
                r2,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                now + 1
            ),
            QueueOutcome::ReplacedExisting
        );
        assert_eq!(q.list().len(), 1);
        assert_eq!(
            q.ingest_decoded(
                r3,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                now + 2
            ),
            QueueOutcome::ReplacedExisting
        );
        assert_eq!(
            q.ingest_decoded(
                r4,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                now + 3
            ),
            QueueOutcome::DroppedRateLimited
        );

        q.reject(&sender.agent_id().0, now + 10);
        assert!(q.list().is_empty());
        let later = make_req(
            &sender,
            recipient.agent_id(),
            None,
            Some("again"),
            5,
            now + DAY_SECS + 20,
        );
        assert_eq!(
            q.ingest_decoded(
                later,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                now + DAY_SECS + 20
            ),
            QueueOutcome::DroppedSuppressed
        );
    }

    #[test]
    fn verified_knock_evicts_soonest_expiring_unverified_when_total_full() {
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);

        // Fill 20 unverified slots (first one expires earliest).
        let first_unverified = AgentKeypair::generate().expect("u0");
        let r0 = make_req(&first_unverified, recipient.agent_id(), None, None, 0, now);
        assert_eq!(
            q.ingest_decoded(r0, recipient.agent_id(), None, SenderTier::Unverified, now),
            QueueOutcome::Queued
        );
        for i in 1..MAX_PENDING_UNVERIFIED {
            let s = AgentKeypair::generate().expect("u");
            let r = make_req(
                &s,
                recipient.agent_id(),
                None,
                None,
                i as u8,
                now + i as u64,
            );
            assert_eq!(
                q.ingest_decoded(
                    r,
                    recipient.agent_id(),
                    None,
                    SenderTier::Unverified,
                    now + i as u64
                ),
                QueueOutcome::Queued
            );
        }

        // Fill remaining 80 slots with verified knocks (queue now at MAX_PENDING_TOTAL = 100).
        let fill_t = now + 100;
        for i in 0..(MAX_PENDING_TOTAL - MAX_PENDING_UNVERIFIED) {
            let s = AgentKeypair::generate().expect("v");
            let r = make_req(&s, recipient.agent_id(), None, None, i as u8, fill_t);
            assert_eq!(
                q.ingest_decoded(
                    r,
                    recipient.agent_id(),
                    None,
                    SenderTier::VerifiedOwner,
                    fill_t
                ),
                QueueOutcome::Queued
            );
        }
        assert_eq!(q.list().len(), MAX_PENDING_TOTAL);

        // Next verified knock evicts the soonest-expiring unverified entry (`first_unverified`).
        let newcomer = AgentKeypair::generate().expect("newcomer");
        let r_new = make_req(
            &newcomer,
            recipient.agent_id(),
            None,
            Some("hi"),
            200,
            fill_t + 1,
        );
        assert_eq!(
            q.ingest_decoded(
                r_new,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                fill_t + 1
            ),
            QueueOutcome::Queued
        );
        assert_eq!(q.list().len(), MAX_PENDING_TOTAL);
        assert!(q.accept(&first_unverified.agent_id().0).is_none());
        assert!(q.accept(&newcomer.agent_id().0).is_some());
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
            q.record_sender_hit(synthetic_id(i), now);
            assert!(q.sender_hits.len() <= MAX_TRACKED_SENDERS);
        }
        assert_eq!(q.sender_hits.len(), MAX_TRACKED_SENDERS);

        let forger = AgentKeypair::generate().expect("forger");
        let mut forged = make_req(&forger, recipient.agent_id(), None, Some("real"), 1, now);
        forged.note = Some("forged".to_string());
        let before = q.sender_hits.clone();
        assert_eq!(
            q.ingest_decoded(
                forged,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                now + 1
            ),
            QueueOutcome::RejectedInvalid(ConnectRequestError::InvalidSignature)
        );
        assert_eq!(q.sender_hits, before);

        let sender = AgentKeypair::generate().expect("sender");
        let req = make_req(&sender, recipient.agent_id(), None, None, 2, now + 1);
        assert_eq!(
            q.ingest_decoded(
                req,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                now + 1
            ),
            QueueOutcome::Queued
        );
        assert_eq!(q.sender_hits.len(), MAX_TRACKED_SENDERS);
        assert!(q.sender_hits.contains_key(&sender.agent_id().0));

        q.prune_expired(now + DAY_SECS);
        assert_eq!(q.sender_hits.len(), 1);
        q.prune_expired(now + 1 + DAY_SECS);
        assert!(q.sender_hits.is_empty());
    }

    #[test]
    fn sender_eviction_breaks_ties_by_least_recent_knock() {
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        // Ids descend as time advances, so map order cannot stand in for recency.
        for i in 0..MAX_TRACKED_SENDERS {
            q.record_sender_hit(synthetic_id(MAX_TRACKED_SENDERS - i), now + i as u64);
        }
        q.record_sender_hit([0xff; 32], now + MAX_TRACKED_SENDERS as u64);
        assert_eq!(q.sender_hits.len(), MAX_TRACKED_SENDERS);
        assert!(!q
            .sender_hits
            .contains_key(&synthetic_id(MAX_TRACKED_SENDERS)));
        assert!(q.sender_hits.contains_key(&synthetic_id(1)));
    }

    #[test]
    fn single_knock_flood_does_not_reset_a_used_up_daily_limit() {
        let limited = AgentKeypair::generate().expect("limited");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);
        let knock = |q: &mut ConnectRequestQueue, req_id: u8, at: u64| {
            let req = make_req(&limited, recipient.agent_id(), None, None, req_id, at);
            q.ingest_decoded(
                req,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                at,
            )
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
            q.record_sender_hit(synthetic_id(i), later);
        }
        assert_eq!(q.sender_hits.len(), MAX_TRACKED_SENDERS);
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
        q.block(&blocked.agent_id().0);
        q.reject(&suppressed.agent_id().0, now);

        for (kp, tier, expected) in [
            (
                &blocked,
                SenderTier::VerifiedOwner,
                QueueOutcome::DroppedBlocked,
            ),
            (
                &suppressed,
                SenderTier::VerifiedOwner,
                QueueOutcome::DroppedSuppressed,
            ),
            (
                &unverified,
                SenderTier::Unverified,
                QueueOutcome::DroppedUnverifiedDisabled,
            ),
        ] {
            let req = make_req(kp, recipient.agent_id(), None, None, 1, now);
            for _ in 0..=MAX_GLOBAL_PER_MINUTE {
                assert_eq!(
                    q.ingest_decoded(req.clone(), recipient.agent_id(), None, tier, now),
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
        let mut send = |req: &ConnectRequest, at: u64| {
            q.ingest_decoded(
                req.clone(),
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                at,
            )
        };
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
            let outcome = q.ingest_decoded(
                req.clone(),
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                at,
            );
            let charged = q.sender_hits.get(&sender.agent_id().0).map_or(0, Vec::len);
            // (outcome, sender hits, global hits, seen ids)
            (outcome, charged, q.global_hits.len(), q.seen.len())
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
            let outcome = q.ingest_decoded(
                req,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                now,
            );
            let charged = q.sender_hits.get(&sender.agent_id().0).map_or(0, Vec::len);
            let pending: Vec<u8> = q.list().iter().map(|p| p.request.request_id[0]).collect();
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
            q.ingest_decoded(
                req.clone(),
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                at,
            )
        };

        assert_eq!(send(&mut q, now), QueueOutcome::Queued);
        assert!(q.accept(&sender.agent_id().0).is_some());
        for at in [now + 1, now + DAY_SECS, expires_at - 1] {
            assert_eq!(send(&mut q, at), QueueOutcome::DroppedReplay);
            assert!(q.list().is_empty());
        }
        assert_eq!(
            send(&mut q, expires_at),
            QueueOutcome::RejectedInvalid(ConnectRequestError::Expired)
        );
        assert!(q.seen.is_empty());

        let fresh = make_req(&sender, recipient.agent_id(), None, None, 2, expires_at);
        assert_eq!(
            q.ingest_decoded(
                fresh,
                recipient.agent_id(),
                None,
                SenderTier::VerifiedOwner,
                expires_at
            ),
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
            q.record_seen(key(MAX_SEEN_REQUESTS - i), now + 1 + i as u64);
        }
        assert_eq!(q.seen.len(), MAX_SEEN_REQUESTS);

        let last_expiry = now + 1 + MAX_SEEN_REQUESTS as u64;
        q.record_seen(key(MAX_SEEN_REQUESTS + 1), last_expiry);
        assert_eq!(q.seen.len(), MAX_SEEN_REQUESTS);
        assert!(!q.seen.contains_key(&key(MAX_SEEN_REQUESTS)));
        assert!(q.seen.contains_key(&key(MAX_SEEN_REQUESTS - 1)));
        assert!(q.seen.contains_key(&key(MAX_SEEN_REQUESTS + 1)));

        q.prune_expired(last_expiry - 1);
        assert_eq!(q.seen.len(), 1);
        q.prune_expired(last_expiry);
        assert!(q.seen.is_empty());
    }
}
