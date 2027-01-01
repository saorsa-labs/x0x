//! Owner-signed agent key succession records (#2478 / #2750).
//!
//! Binds an `old_agent_id` to a `new_agent_public_key` under the owner's
//! ML-DSA-65 key, co-signed by the new agent key.

use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaPublicKey, MlDsaSignature,
};
use serde::{Deserialize, Serialize};

use crate::identity::{AgentId, AgentKeypair, UserId, UserKeypair};
use crate::user_key_link::{USER_PUBLIC_KEY_LEN, USER_SIGNATURE_LEN};

pub const AGENT_KEY_SUCCESSION_DOMAIN: &[u8] = b"x0x-agent-key-succession-v1\0";
pub const MAX_SUCCESSION_REASON_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgentKeyLinkError {
    #[error("invalid ML-DSA-65 public key: {0}")]
    InvalidPublicKey(&'static str),
    #[error("invalid signature: {0}")]
    InvalidSignature(&'static str),
    #[error("old and new agent IDs are identical")]
    SameAgent,
    #[error("reason exceeds {MAX_SUCCESSION_REASON_BYTES} bytes")]
    ReasonTooLong,
    #[error("reason is not valid UTF-8")]
    InvalidUtf8,
    #[error("strict decode failed: {0}")]
    Decode(&'static str),
    #[error("signing failed: {0}")]
    Signing(String),
}

type AgentLinkResult<T> = Result<T, AgentKeyLinkError>;

fn parse_public_key(bytes: &[u8], which: &'static str) -> AgentLinkResult<MlDsaPublicKey> {
    if bytes.len() != USER_PUBLIC_KEY_LEN {
        return Err(AgentKeyLinkError::InvalidPublicKey(which));
    }
    MlDsaPublicKey::from_bytes(bytes).map_err(|_| AgentKeyLinkError::InvalidPublicKey(which))
}

fn parse_signature(bytes: &[u8], which: &'static str) -> AgentLinkResult<MlDsaSignature> {
    if bytes.len() != USER_SIGNATURE_LEN {
        return Err(AgentKeyLinkError::InvalidSignature(which));
    }
    MlDsaSignature::from_bytes(bytes).map_err(|_| AgentKeyLinkError::InvalidSignature(which))
}

fn verify(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
    which: &'static str,
) -> AgentLinkResult<()> {
    let pk = parse_public_key(pk_bytes, which)?;
    let sig = parse_signature(sig_bytes, which)?;
    verify_with_ml_dsa(&pk, msg, &sig).map_err(|_| AgentKeyLinkError::InvalidSignature(which))
}

fn succession_message(
    owner_pk: &[u8],
    old_agent_id: &[u8; 32],
    new_agent_pk: &[u8],
    seq: u64,
    issued_at: u64,
    reason: &str,
) -> Vec<u8> {
    let reason_bytes = reason.as_bytes();
    let mut msg = Vec::with_capacity(
        AGENT_KEY_SUCCESSION_DOMAIN.len()
            + owner_pk.len()
            + 32
            + new_agent_pk.len()
            + 8
            + 8
            + 2
            + reason_bytes.len(),
    );
    msg.extend_from_slice(AGENT_KEY_SUCCESSION_DOMAIN);
    msg.extend_from_slice(owner_pk);
    msg.extend_from_slice(old_agent_id);
    msg.extend_from_slice(new_agent_pk);
    msg.extend_from_slice(&seq.to_le_bytes());
    msg.extend_from_slice(&issued_at.to_le_bytes());
    msg.extend_from_slice(&(reason_bytes.len() as u16).to_le_bytes());
    msg.extend_from_slice(reason_bytes);
    msg
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentKeySuccession {
    pub owner_public_key: Vec<u8>,
    pub old_agent_id: [u8; 32],
    pub new_agent_public_key: Vec<u8>,
    pub seq: u64,
    pub issued_at: u64,
    pub reason: String,
    pub owner_signature: Vec<u8>,
    pub new_agent_signature: Vec<u8>,
}

impl AgentKeySuccession {
    pub fn issue(
        owner: &UserKeypair,
        old_agent_id: AgentId,
        new_agent: &AgentKeypair,
        seq: u64,
        issued_at: u64,
        reason: String,
    ) -> AgentLinkResult<Self> {
        if reason.len() > MAX_SUCCESSION_REASON_BYTES {
            return Err(AgentKeyLinkError::ReasonTooLong);
        }
        let new_agent_id = new_agent.agent_id();
        if old_agent_id == new_agent_id {
            return Err(AgentKeyLinkError::SameAgent);
        }
        let owner_public_key = owner.public_key().as_bytes().to_vec();
        let new_agent_public_key = new_agent.public_key().as_bytes().to_vec();
        let msg = succession_message(
            &owner_public_key,
            old_agent_id.as_bytes(),
            &new_agent_public_key,
            seq,
            issued_at,
            &reason,
        );
        let owner_signature = sign_with_ml_dsa(owner.secret_key(), &msg)
            .map(|s| s.as_bytes().to_vec())
            .map_err(|e| AgentKeyLinkError::Signing(format!("{e:?}")))?;
        let new_agent_signature = sign_with_ml_dsa(new_agent.secret_key(), &msg)
            .map(|s| s.as_bytes().to_vec())
            .map_err(|e| AgentKeyLinkError::Signing(format!("{e:?}")))?;
        Ok(Self {
            owner_public_key,
            old_agent_id: *old_agent_id.as_bytes(),
            new_agent_public_key,
            seq,
            issued_at,
            reason,
            owner_signature,
            new_agent_signature,
        })
    }

    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        succession_message(
            &self.owner_public_key,
            &self.old_agent_id,
            &self.new_agent_public_key,
            self.seq,
            self.issued_at,
            &self.reason,
        )
    }

    pub fn verify(&self) -> AgentLinkResult<()> {
        if self.reason.len() > MAX_SUCCESSION_REASON_BYTES {
            return Err(AgentKeyLinkError::ReasonTooLong);
        }
        parse_public_key(&self.owner_public_key, "owner")?;
        let new_pk = parse_public_key(&self.new_agent_public_key, "new agent")?;
        let new_id = AgentId::from_public_key(&new_pk);
        if self.old_agent_id == *new_id.as_bytes() {
            return Err(AgentKeyLinkError::SameAgent);
        }
        let msg = self.signed_bytes();
        verify(
            &self.owner_public_key,
            &msg,
            &self.owner_signature,
            "succession owner",
        )?;
        verify(
            &self.new_agent_public_key,
            &msg,
            &self.new_agent_signature,
            "succession new agent",
        )
    }

    pub fn owner_user_id(&self) -> AgentLinkResult<UserId> {
        let pk = parse_public_key(&self.owner_public_key, "owner")?;
        Ok(UserId::from_public_key(&pk))
    }

    pub fn new_agent_id(&self) -> AgentLinkResult<AgentId> {
        let pk = parse_public_key(&self.new_agent_public_key, "new agent")?;
        Ok(AgentId::from_public_key(&pk))
    }

    #[must_use]
    pub fn encode_strict(&self) -> Vec<u8> {
        let mut out = self.signed_bytes();
        out.extend_from_slice(&self.owner_signature);
        out.extend_from_slice(&self.new_agent_signature);
        out
    }

    pub fn decode_strict(bytes: &[u8]) -> AgentLinkResult<Self> {
        let header_len = AGENT_KEY_SUCCESSION_DOMAIN.len()
            + USER_PUBLIC_KEY_LEN
            + 32
            + USER_PUBLIC_KEY_LEN
            + 8
            + 8
            + 2;
        if bytes.len() < header_len + 2 * USER_SIGNATURE_LEN {
            return Err(AgentKeyLinkError::Decode("truncated"));
        }
        if !bytes.starts_with(AGENT_KEY_SUCCESSION_DOMAIN) {
            return Err(AgentKeyLinkError::Decode("domain mismatch"));
        }
        let mut off = AGENT_KEY_SUCCESSION_DOMAIN.len();
        let owner_public_key = bytes[off..off + USER_PUBLIC_KEY_LEN].to_vec();
        off += USER_PUBLIC_KEY_LEN;

        let mut old_agent_id = [0u8; 32];
        old_agent_id.copy_from_slice(&bytes[off..off + 32]);
        off += 32;

        let new_agent_public_key = bytes[off..off + USER_PUBLIC_KEY_LEN].to_vec();
        off += USER_PUBLIC_KEY_LEN;

        let seq = u64::from_le_bytes(
            bytes[off..off + 8]
                .try_into()
                .map_err(|_| AgentKeyLinkError::Decode("seq"))?,
        );
        off += 8;

        let issued_at = u64::from_le_bytes(
            bytes[off..off + 8]
                .try_into()
                .map_err(|_| AgentKeyLinkError::Decode("issued_at"))?,
        );
        off += 8;

        let reason_len = u16::from_le_bytes(
            bytes[off..off + 2]
                .try_into()
                .map_err(|_| AgentKeyLinkError::Decode("reason_len"))?,
        ) as usize;
        off += 2;
        if reason_len > MAX_SUCCESSION_REASON_BYTES {
            return Err(AgentKeyLinkError::ReasonTooLong);
        }
        let expected_len = off + reason_len + 2 * USER_SIGNATURE_LEN;
        if bytes.len() != expected_len {
            return Err(AgentKeyLinkError::Decode("length mismatch"));
        }
        let reason = std::str::from_utf8(&bytes[off..off + reason_len])
            .map_err(|_| AgentKeyLinkError::InvalidUtf8)?
            .to_string();
        off += reason_len;

        let owner_signature = bytes[off..off + USER_SIGNATURE_LEN].to_vec();
        off += USER_SIGNATURE_LEN;
        let new_agent_signature = bytes[off..off + USER_SIGNATURE_LEN].to_vec();

        let rec = Self {
            owner_public_key,
            old_agent_id,
            new_agent_public_key,
            seq,
            issued_at,
            reason,
            owner_signature,
            new_agent_signature,
        };
        rec.verify()?;
        Ok(rec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> UserKeypair {
        UserKeypair::generate().expect("owner keygen")
    }

    fn agent() -> AgentKeypair {
        AgentKeypair::generate().expect("agent keygen")
    }

    #[test]
    fn round_trip_and_strict_decode() {
        let o = owner();
        let old = agent();
        let new = agent();
        let rec = AgentKeySuccession::issue(&o, old.agent_id(), &new, 1, 1000, "rotated".into())
            .expect("issue");
        rec.verify().expect("verify");
        assert_eq!(rec.owner_user_id().unwrap(), o.user_id());
        assert_eq!(rec.new_agent_id().unwrap(), new.agent_id());

        let bytes = rec.encode_strict();
        let decoded = AgentKeySuccession::decode_strict(&bytes).expect("decode_strict");
        assert_eq!(decoded, rec);

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            AgentKeySuccession::decode_strict(&trailing),
            Err(AgentKeyLinkError::Decode("length mismatch"))
        ));

        let truncated = &bytes[..bytes.len() - 1];
        assert!(matches!(
            AgentKeySuccession::decode_strict(truncated),
            Err(AgentKeyLinkError::Decode("length mismatch"))
        ));
    }

    #[test]
    fn bad_signature_same_agent_and_reason_cap_rejected() {
        let o = owner();
        let old = agent();
        let new = agent();
        let rec =
            AgentKeySuccession::issue(&o, old.agent_id(), &new, 1, 1000, "ok".into()).unwrap();

        let mut bad_owner = rec.clone();
        bad_owner.owner_signature[0] ^= 0xFF;
        assert!(matches!(
            bad_owner.verify(),
            Err(AgentKeyLinkError::InvalidSignature("succession owner"))
        ));

        let mut bad_agent = rec.clone();
        bad_agent.new_agent_signature[0] ^= 0xFF;
        assert!(matches!(
            bad_agent.verify(),
            Err(AgentKeyLinkError::InvalidSignature("succession new agent"))
        ));

        assert!(matches!(
            AgentKeySuccession::issue(&o, old.agent_id(), &old, 1, 1000, String::new()),
            Err(AgentKeyLinkError::SameAgent)
        ));

        assert!(matches!(
            AgentKeySuccession::issue(
                &o,
                old.agent_id(),
                &new,
                1,
                1000,
                "x".repeat(MAX_SUCCESSION_REASON_BYTES + 1)
            ),
            Err(AgentKeyLinkError::ReasonTooLong)
        ));
    }
}
