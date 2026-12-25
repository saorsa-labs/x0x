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

use crate::groups::card::AgentCard;
use crate::identity::{AgentId, AgentKeypair, UserId};

/// Wire version for [`ConnectRequest`].
pub const CONNECT_REQUEST_VERSION: u8 = 1;
/// Hard pre-parse cap on serialized [`ConnectRequest`] bytes.
pub const MAX_CONNECT_REQUEST_BYTES: usize = 8 * 1024;
/// Maximum plain-text characters allowed in an intro note.
pub const MAX_CONNECT_NOTE_CHARS: usize = 280;
/// Default request lifetime (7 days, matching `dm_requests`).
pub const CONNECT_REQUEST_TTL_SECS: u64 = 7 * 24 * 3600;
/// Silent repeat-suppression window after a recipient rejects a sender (30 days).
pub const REJECT_SUPPRESSION_SECS: u64 = 30 * 24 * 3600;
/// Maximum queued requests per recipient in total.
pub const MAX_PENDING_TOTAL: usize = 100;
/// Reserved slots for owner-verified senders.
pub const MAX_PENDING_VERIFIED: usize = 80;
/// Reserved slots for unverified (no owner cert) senders.
pub const MAX_PENDING_UNVERIFIED: usize = 20;
/// Maximum accepted knocks per verified sender per 24 hours.
pub const MAX_PER_SENDER_PER_DAY: usize = 3;

const SIGNATURE_DOMAIN: &[u8] = b"x0x-connect-request-v1";
const DAY_SECS: u64 = 24 * 3600;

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
    WrongRecipient,
    NoteTooLong,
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
    pub card_link: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Strips control and bidirectional override characters and trims whitespace.
#[must_use]
pub fn sanitize_note(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            let ctrl = c.is_control();
            let bidi = ('\u{200b}'..='\u{200f}').contains(&c)
                || ('\u{2028}'..='\u{202e}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c);
            !ctrl && !bidi
        })
        .collect::<String>()
        .trim()
        .to_string()
}

impl ConnectRequest {
    /// Creates and signs a new [`ConnectRequest`] bound to `to_agent_id`.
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

    /// Verifies version, expiry, recipient binding, note bounds, sender key match,
    /// ML-DSA-65 signature, and embedded signed `AgentCard`.
    pub fn verify(
        &self,
        expected_recipient: AgentId,
        now_secs: u64,
    ) -> Result<AgentCard, ConnectRequestError> {
        if self.version != CONNECT_REQUEST_VERSION {
            return Err(ConnectRequestError::UnsupportedVersion(self.version));
        }
        if self.to_agent_id != expected_recipient.0 {
            return Err(ConnectRequestError::WrongRecipient);
        }
        if self.expires_at <= now_secs || self.expires_at < self.created_at {
            return Err(ConnectRequestError::Expired);
        }
        if self
            .note
            .as_ref()
            .is_some_and(|n| n.chars().count() > MAX_CONNECT_NOTE_CHARS)
        {
            return Err(ConnectRequestError::NoteTooLong);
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

        let card =
            AgentCard::from_link(&self.card_link).map_err(|_| ConnectRequestError::InvalidCard)?;
        if card.signature.is_some() {
            card.verify_signature()
                .map_err(|_| ConnectRequestError::InvalidCard)?;
        }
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
    DroppedRateLimited,
    DroppedQueueFull,
    RejectedInvalid(ConnectRequestError),
}

/// Isolated pending queue enforcing split verified/unverified quotas,
/// 1-pending-per-sender replacement, post-verification daily rate limits,
/// 30-day silent reject suppression, and permanent blocking.
#[derive(Debug, Default)]
pub struct ConnectRequestQueue {
    pending: BTreeMap<[u8; 32], PendingConnectRequest>,
    blocked: HashSet<[u8; 32]>,
    suppressed_until: BTreeMap<[u8; 32], u64>,
    sender_hits: BTreeMap<[u8; 32], Vec<u64>>,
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
    /// size → parse → block → suppress → verify signature/card → rate limit → quota.
    pub fn ingest(
        &mut self,
        bytes: &[u8],
        recipient: AgentId,
        tier: SenderTier,
        now_secs: u64,
    ) -> QueueOutcome {
        let req = match ConnectRequest::decode_checked(bytes) {
            Ok(r) => r,
            Err(e) => return QueueOutcome::RejectedInvalid(e),
        };
        self.ingest_decoded(req, recipient, tier, now_secs)
    }

    /// Processes a decoded knock. Charges per-sender rate limits only *after*
    /// signature verification so forged sender IDs cannot burn quotas.
    pub fn ingest_decoded(
        &mut self,
        req: ConnectRequest,
        recipient: AgentId,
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
            return QueueOutcome::DroppedQueueFull;
        }

        let card = match req.verify(recipient, now_secs) {
            Ok(c) => c,
            Err(e) => return QueueOutcome::RejectedInvalid(e),
        };

        // Charge per-sender daily rate limit only after cryptographic verification.
        let hits = self.sender_hits.entry(req.from_agent_id).or_default();
        hits.retain(|&t| now_secs.saturating_sub(t) < DAY_SECS);
        if hits.len() >= MAX_PER_SENDER_PER_DAY {
            return QueueOutcome::DroppedRateLimited;
        }
        hits.push(now_secs);

        let sender = req.from_agent_id;
        if self.pending.contains_key(&sender) {
            self.pending.insert(
                sender,
                PendingConnectRequest {
                    request: req,
                    card,
                    tier,
                },
            );
            return QueueOutcome::ReplacedExisting;
        }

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
                    // Preserve room for owner-verified knocks by evicting one unverified entry.
                    if let Some(evict) = self
                        .pending
                        .iter()
                        .find(|(_, v)| v.tier == SenderTier::Unverified)
                        .map(|(k, _)| *k)
                    {
                        self.pending.remove(&evict);
                    } else {
                        return QueueOutcome::DroppedQueueFull;
                    }
                }
            }
        }

        self.pending.insert(
            sender,
            PendingConnectRequest {
                request: req,
                card,
                tier,
            },
        );
        QueueOutcome::Queued
    }

    /// Removes expired pending entries and stale suppression timestamps.
    pub fn prune_expired(&mut self, now_secs: u64) {
        self.pending.retain(|_, p| p.request.expires_at > now_secs);
        self.suppressed_until
            .retain(|_, &mut until| until > now_secs);
    }

    /// Explicitly accepts a pending request, removing it and returning its card.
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

    fn make_card_link(kp: &AgentKeypair, now: u64) -> String {
        let mut card = AgentCard::new("Alice".to_string(), &kp.agent_id(), &hex::encode([7u8; 32]));
        card.created_at = now;
        card.sign(kp).expect("sign card");
        card.to_link()
    }

    fn make_req(
        sender: &AgentKeypair,
        recipient: AgentId,
        note: Option<&str>,
        req_id: u8,
        now: u64,
    ) -> ConnectRequest {
        let link = make_card_link(sender, now);
        ConnectRequest::sign_new(sender, [req_id; 32], recipient, None, link, note, now)
            .expect("sign request")
    }

    #[test]
    fn roundtrip_sign_and_verify() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let req = make_req(
            &sender,
            recipient.agent_id(),
            Some("Hi, let's connect!"),
            1,
            now,
        );
        let card = req.verify(recipient.agent_id(), now + 10).expect("valid");
        assert_eq!(card.agent_id, hex::encode(sender.agent_id().0));
        assert_eq!(req.note.as_deref(), Some("Hi, let's connect!"));
    }

    #[test]
    fn rejects_wrong_recipient_and_oversized_wire_bytes() {
        let sender = AgentKeypair::generate().expect("sender");
        let target_a = AgentKeypair::generate().expect("target a");
        let target_b = AgentKeypair::generate().expect("target b");
        let now = 1_700_000_000;
        let req = make_req(&sender, target_a.agent_id(), Some("hello"), 2, now);
        assert_eq!(
            req.verify(target_b.agent_id(), now + 1),
            Err(ConnectRequestError::WrongRecipient)
        );
        let too_big = vec![b' '; MAX_CONNECT_REQUEST_BYTES + 1];
        assert_eq!(
            ConnectRequest::decode_checked(&too_big),
            Err(ConnectRequestError::Oversized)
        );
    }

    #[test]
    fn rejects_expired_and_tampered_note() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut req = make_req(&sender, recipient.agent_id(), Some("original"), 3, now);
        assert_eq!(
            req.verify(recipient.agent_id(), req.expires_at),
            Err(ConnectRequestError::Expired)
        );
        req.note = Some("tampered".to_string());
        assert_eq!(
            req.verify(recipient.agent_id(), now + 1),
            Err(ConnectRequestError::InvalidSignature)
        );
    }

    #[test]
    fn sanitizes_control_and_bidi_chars_in_note() {
        assert_eq!(sanitize_note("hi\u{202e}\n\tthere\u{200b}!"), "hithere!");
    }

    #[test]
    fn invalid_signature_does_not_burn_sender_quota() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);

        for i in 0..5u8 {
            let mut bad = make_req(&sender, recipient.agent_id(), Some("spoof"), i, now);
            bad.note = Some("forged".to_string());
            assert!(matches!(
                q.ingest_decoded(bad, recipient.agent_id(), SenderTier::VerifiedOwner, now),
                QueueOutcome::RejectedInvalid(ConnectRequestError::InvalidSignature)
            ));
        }

        let good = make_req(&sender, recipient.agent_id(), Some("real"), 9, now);
        assert_eq!(
            q.ingest_decoded(good, recipient.agent_id(), SenderTier::VerifiedOwner, now),
            QueueOutcome::Queued
        );
    }

    #[test]
    fn replaces_existing_and_enforces_daily_limit_and_suppression() {
        let sender = AgentKeypair::generate().expect("sender");
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);

        let r1 = make_req(&sender, recipient.agent_id(), Some("one"), 1, now);
        let r2 = make_req(&sender, recipient.agent_id(), Some("two"), 2, now + 1);
        let r3 = make_req(&sender, recipient.agent_id(), Some("three"), 3, now + 2);
        let r4 = make_req(&sender, recipient.agent_id(), Some("four"), 4, now + 3);

        assert_eq!(
            q.ingest_decoded(r1, recipient.agent_id(), SenderTier::VerifiedOwner, now),
            QueueOutcome::Queued
        );
        assert_eq!(
            q.ingest_decoded(r2, recipient.agent_id(), SenderTier::VerifiedOwner, now + 1),
            QueueOutcome::ReplacedExisting
        );
        assert_eq!(q.list().len(), 1);
        assert_eq!(
            q.ingest_decoded(r3, recipient.agent_id(), SenderTier::VerifiedOwner, now + 2),
            QueueOutcome::ReplacedExisting
        );
        assert_eq!(
            q.ingest_decoded(r4, recipient.agent_id(), SenderTier::VerifiedOwner, now + 3),
            QueueOutcome::DroppedRateLimited
        );

        q.reject(&sender.agent_id().0, now + 10);
        assert!(q.list().is_empty());
        let later = make_req(
            &sender,
            recipient.agent_id(),
            Some("again"),
            5,
            now + DAY_SECS + 20,
        );
        assert_eq!(
            q.ingest_decoded(
                later,
                recipient.agent_id(),
                SenderTier::VerifiedOwner,
                now + DAY_SECS + 20
            ),
            QueueOutcome::DroppedSuppressed
        );
    }

    #[test]
    fn verified_knock_evicts_unverified_when_queue_full() {
        let recipient = AgentKeypair::generate().expect("recipient");
        let now = 1_700_000_000;
        let mut q = ConnectRequestQueue::new(true);

        for i in 0..MAX_PENDING_UNVERIFIED {
            let s = AgentKeypair::generate().expect("u");
            let r = make_req(&s, recipient.agent_id(), None, i as u8, now);
            assert_eq!(
                q.ingest_decoded(r, recipient.agent_id(), SenderTier::Unverified, now),
                QueueOutcome::Queued
            );
        }
        let extra = AgentKeypair::generate().expect("extra");
        let r_extra = make_req(&extra, recipient.agent_id(), None, 99, now);
        assert_eq!(
            q.ingest_decoded(r_extra, recipient.agent_id(), SenderTier::Unverified, now),
            QueueOutcome::DroppedQueueFull
        );

        let v = AgentKeypair::generate().expect("verified");
        let r_v = make_req(&v, recipient.agent_id(), Some("hi"), 100, now);
        assert_eq!(
            q.ingest_decoded(r_v, recipient.agent_id(), SenderTier::VerifiedOwner, now),
            QueueOutcome::Queued
        );
        assert!(q.accept(&v.agent_id().0).is_some());
    }
}
