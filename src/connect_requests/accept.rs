//! [`ConnectAccept`]: the signed answer to an approved knock.

use ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    serde_b64, to_dm_payload, verified_card, verify_agent_signature, ConnectRequestError,
    OutboundKnock, OwedReply, CONNECT_ACCEPT_DM_PREFIX, MAX_CLOCK_SKEW_SECS, OWED_REPLY_TTL_SECS,
};
use crate::groups::card::AgentCard;
use crate::identity::{AgentId, AgentKeypair};

/// Wire version for [`ConnectAccept`].
pub const CONNECT_ACCEPT_VERSION: u8 = 1;
/// Hard pre-parse cap on serialized [`ConnectAccept`] bytes. The frame is a knock
/// without the note, so the knock cap fits it.
pub const MAX_CONNECT_ACCEPT_BYTES: usize = super::MAX_CONNECT_REQUEST_BYTES;

const SIGNATURE_DOMAIN: &[u8] = b"x0x-connect-accept-v1";

/// A signed statement that `accepter_agent_id` approved one knock, with the
/// accepter's card. It authorises nothing unless the initiator still has that
/// knock outstanding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectAccept {
    pub version: u8,
    /// `request_id` of the approved knock.
    pub request_id: [u8; 32],
    /// [`ConnectRequest::signable_digest`](super::ConnectRequest::signable_digest)
    /// of the approved knock.
    pub knock_digest: [u8; 32],
    pub initiator_agent_id: [u8; 32],
    pub accepter_agent_id: [u8; 32],
    /// Accepter's signed card as a compact v3 link.
    pub card_link: String,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(with = "serde_b64")]
    pub public_key: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub signature: Vec<u8>,
}

impl ConnectAccept {
    /// Creates and signs the accept that `owed` calls for.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectRequestError::InvalidCard`] if `card_link` is not a
    /// compact v3 link of a card signed by `keypair`,
    /// [`ConnectRequestError::Expired`] if the reply is no longer owed,
    /// [`ConnectRequestError::Oversized`] above [`MAX_CONNECT_ACCEPT_BYTES`], and
    /// [`ConnectRequestError::InvalidSignature`] if signing fails.
    pub fn sign_new(
        keypair: &AgentKeypair,
        owed: &OwedReply,
        card_link: String,
        now_secs: u64,
    ) -> Result<Self, ConnectRequestError> {
        let accepter_agent_id = keypair.agent_id().0;
        verified_card(&card_link, &accepter_agent_id)?;
        if owed.expires_at <= now_secs {
            return Err(ConnectRequestError::Expired);
        }
        let mut accept = Self {
            version: CONNECT_ACCEPT_VERSION,
            request_id: owed.request_id,
            knock_digest: owed.knock_digest,
            initiator_agent_id: owed.to_agent_id.0,
            accepter_agent_id,
            card_link,
            created_at: now_secs,
            expires_at: owed
                .expires_at
                .min(now_secs.saturating_add(OWED_REPLY_TTL_SECS)),
            public_key: keypair.public_key().as_bytes().to_vec(),
            signature: Vec::new(),
        };
        accept.signature = sign_with_ml_dsa(keypair.secret_key(), &accept.signable_digest())
            .map_err(|_| ConnectRequestError::InvalidSignature)?
            .as_bytes()
            .to_vec();
        if accept.to_dm_payload()?.len() - CONNECT_ACCEPT_DM_PREFIX.len() > MAX_CONNECT_ACCEPT_BYTES
        {
            return Err(ConnectRequestError::Oversized);
        }
        Ok(accept)
    }

    /// Domain-separated SHA-256 digest covering every field except `signature`.
    #[must_use]
    pub fn signable_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(SIGNATURE_DOMAIN);
        h.update([self.version]);
        h.update(self.request_id);
        h.update(self.knock_digest);
        h.update(self.initiator_agent_id);
        h.update(self.accepter_agent_id);
        h.update((self.card_link.len() as u64).to_be_bytes());
        h.update(self.card_link.as_bytes());
        h.update(self.created_at.to_be_bytes());
        h.update(self.expires_at.to_be_bytes());
        h.update((self.public_key.len() as u64).to_be_bytes());
        h.update(&self.public_key);
        h.finalize().into()
    }

    /// Verifies that this accept answers `knock`, which this node sent as
    /// `initiator`: version, time bounds, both agents, the knock's id and digest,
    /// the ML-DSA-65 signature, and the accepter's signed card.
    ///
    /// # Errors
    ///
    /// Returns the first check that failed. [`ConnectRequestError::WrongRecipient`]
    /// also covers an accept of some other knock.
    pub fn verify(
        &self,
        initiator: AgentId,
        knock: &OutboundKnock,
        now_secs: u64,
    ) -> Result<AgentCard, ConnectRequestError> {
        if self.version != CONNECT_ACCEPT_VERSION {
            return Err(ConnectRequestError::UnsupportedVersion(self.version));
        }
        if self.initiator_agent_id != initiator.0
            || self.request_id != knock.request_id
            || self.knock_digest != knock.knock_digest
        {
            return Err(ConnectRequestError::WrongRecipient);
        }
        if self.accepter_agent_id != knock.to_agent_id.0 {
            return Err(ConnectRequestError::SenderMismatch);
        }
        if self.created_at > now_secs.saturating_add(MAX_CLOCK_SKEW_SECS)
            || self.expires_at < self.created_at
            || self.expires_at - self.created_at > OWED_REPLY_TTL_SECS
        {
            return Err(ConnectRequestError::InvalidTimestamps);
        }
        if self.expires_at <= now_secs {
            return Err(ConnectRequestError::Expired);
        }
        verify_agent_signature(
            &self.public_key,
            &self.signature,
            &self.signable_digest(),
            &self.accepter_agent_id,
        )?;
        verified_card(&self.card_link, &self.accepter_agent_id)
    }

    /// The DM payload that carries this accept.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectRequestError::Malformed`] if it cannot be serialized.
    pub fn to_dm_payload(&self) -> Result<Vec<u8>, ConnectRequestError> {
        to_dm_payload(CONNECT_ACCEPT_DM_PREFIX, self)
    }

    /// Decodes an accept from a DM payload. Nothing in it is verified yet.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectRequestError::Oversized`] before parsing, or
    /// [`ConnectRequestError::Malformed`].
    pub fn from_dm_payload(payload: &[u8]) -> Result<Self, ConnectRequestError> {
        let body = payload
            .strip_prefix(CONNECT_ACCEPT_DM_PREFIX)
            .ok_or(ConnectRequestError::Malformed)?;
        if body.len() > MAX_CONNECT_ACCEPT_BYTES {
            return Err(ConnectRequestError::Oversized);
        }
        serde_json::from_slice(body).map_err(|_| ConnectRequestError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{make_card_link, make_req};
    use super::super::ConnectRequestQueue;
    use super::*;

    const NOW: u64 = 1_700_000_000;

    struct Pair {
        initiator: AgentKeypair,
        accepter: AgentKeypair,
        knock: OutboundKnock,
        owed: OwedReply,
    }

    fn pair() -> Pair {
        let initiator = AgentKeypair::generate().expect("initiator");
        let accepter = AgentKeypair::generate().expect("accepter");
        let request = make_req(&initiator, accepter.agent_id(), None, None, 1, NOW);
        let mut sent = ConnectRequestQueue::new(true);
        sent.record_outbound(&request, NOW).expect("record");
        let knock = sent.outbound(NOW)[0].clone();
        let mut received = ConnectRequestQueue::new(true);
        received.knock(request, accepter.agent_id(), None, NOW);
        received
            .accept(&initiator.agent_id(), &[1; 32], NOW)
            .expect("accept");
        let owed = received.owed_replies(NOW)[0].clone();
        Pair {
            initiator,
            accepter,
            knock,
            owed,
        }
    }

    impl Pair {
        fn accept(&self) -> ConnectAccept {
            let link = make_card_link(&self.accepter, NOW, true);
            ConnectAccept::sign_new(&self.accepter, &self.owed, link, NOW).expect("sign")
        }

        fn verify(
            &self,
            accept: &ConnectAccept,
            now: u64,
        ) -> Result<AgentCard, ConnectRequestError> {
            accept.verify(self.initiator.agent_id(), &self.knock, now)
        }
    }

    fn resign(accept: &mut ConnectAccept, kp: &AgentKeypair) {
        accept.signature = sign_with_ml_dsa(kp.secret_key(), &accept.signable_digest())
            .expect("sign")
            .as_bytes()
            .to_vec();
    }

    #[test]
    fn accept_round_trips_and_verifies() {
        let p = pair();
        let payload = p.accept().to_dm_payload().expect("payload");
        let decoded = ConnectAccept::from_dm_payload(&payload).expect("decode");
        assert_eq!(decoded, p.accept_like(&decoded));
        let card = p.verify(&decoded, NOW).expect("verify");
        assert_eq!(card.agent_id, hex::encode(p.accepter.agent_id().0));
    }

    impl Pair {
        /// ML-DSA signing may be randomised, so compare everything but that.
        fn accept_like(&self, other: &ConnectAccept) -> ConnectAccept {
            ConnectAccept {
                signature: other.signature.clone(),
                card_link: other.card_link.clone(),
                ..self.accept()
            }
        }
    }

    #[test]
    fn signature_covers_every_field() {
        let p = pair();
        let good = p.accept();
        let tampered: [fn(&mut ConnectAccept); 9] = [
            |a| a.version ^= 1,
            |a| a.request_id[0] ^= 1,
            |a| a.knock_digest[0] ^= 1,
            |a| a.initiator_agent_id[0] ^= 1,
            |a| a.accepter_agent_id[0] ^= 1,
            |a| a.card_link.push('A'),
            |a| a.created_at += 1,
            |a| a.expires_at -= 1,
            |a| a.public_key[0] ^= 1,
        ];
        for (index, tamper) in tampered.into_iter().enumerate() {
            let mut bad = good.clone();
            tamper(&mut bad);
            assert_ne!(bad.signable_digest(), good.signable_digest(), "{index}");
            assert!(p.verify(&bad, NOW).is_err(), "{index}");
        }
    }

    #[test]
    fn accept_is_bound_to_both_agents_and_to_the_knock() {
        let p = pair();
        let accept = p.accept();
        let other = AgentKeypair::generate().expect("other");
        assert_eq!(
            accept.verify(other.agent_id(), &p.knock, NOW),
            Err(ConnectRequestError::WrongRecipient)
        );
        for change in [
            (|k: &mut OutboundKnock| k.request_id = [9; 32]) as fn(&mut OutboundKnock),
            |k| k.knock_digest = [9; 32],
        ] {
            let mut knock = p.knock.clone();
            change(&mut knock);
            assert_eq!(
                accept.verify(p.initiator.agent_id(), &knock, NOW),
                Err(ConnectRequestError::WrongRecipient)
            );
        }

        // Someone other than the knock's target signs a correct frame.
        let link = make_card_link(&other, NOW, true);
        let foreign = ConnectAccept::sign_new(&other, &p.owed, link, NOW).expect("sign");
        assert_eq!(
            p.verify(&foreign, NOW),
            Err(ConnectRequestError::SenderMismatch)
        );
        let mut claimed = foreign;
        claimed.accepter_agent_id = p.accepter.agent_id().0;
        resign(&mut claimed, &other);
        assert_eq!(
            p.verify(&claimed, NOW),
            Err(ConnectRequestError::SenderMismatch)
        );
    }

    #[test]
    fn expired_overlong_and_future_accepts_are_refused() {
        let p = pair();
        let accept = p.accept();
        assert!(p.verify(&accept, accept.expires_at - 1).is_ok());
        assert_eq!(
            p.verify(&accept, accept.expires_at),
            Err(ConnectRequestError::Expired)
        );
        let mut overlong = accept.clone();
        overlong.expires_at = overlong.created_at + OWED_REPLY_TTL_SECS + 1;
        resign(&mut overlong, &p.accepter);
        assert_eq!(
            p.verify(&overlong, NOW),
            Err(ConnectRequestError::InvalidTimestamps)
        );
        assert_eq!(
            p.verify(&accept, NOW - MAX_CLOCK_SKEW_SECS - 1),
            Err(ConnectRequestError::InvalidTimestamps)
        );
        let link = make_card_link(&p.accepter, NOW, true);
        assert_eq!(
            ConnectAccept::sign_new(&p.accepter, &p.owed, link, p.owed.expires_at),
            Err(ConnectRequestError::Expired)
        );
    }

    #[test]
    fn card_must_be_signed_by_the_accepter() {
        let p = pair();
        for link in [
            make_card_link(&p.accepter, NOW, false),
            make_card_link(&p.initiator, NOW, true),
            "x0x://agent/bogus".to_string(),
        ] {
            assert_eq!(
                ConnectAccept::sign_new(&p.accepter, &p.owed, link.clone(), NOW),
                Err(ConnectRequestError::InvalidCard)
            );
            let mut accept = p.accept();
            accept.card_link = link;
            resign(&mut accept, &p.accepter);
            assert_eq!(
                p.verify(&accept, NOW),
                Err(ConnectRequestError::InvalidCard)
            );
        }
    }

    #[test]
    fn oversized_and_unprefixed_payloads_are_refused() {
        let mut payload = CONNECT_ACCEPT_DM_PREFIX.to_vec();
        payload.resize(payload.len() + MAX_CONNECT_ACCEPT_BYTES + 1, b' ');
        assert_eq!(
            ConnectAccept::from_dm_payload(&payload),
            Err(ConnectRequestError::Oversized)
        );
        assert_eq!(
            ConnectAccept::from_dm_payload(b"{}"),
            Err(ConnectRequestError::Malformed)
        );
    }
}
