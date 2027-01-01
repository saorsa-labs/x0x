//! Commit digest and the member-signed rejoin statement.

use crate::groups::state_commit::{push_len_prefixed, GroupStateCommit};
use crate::groups::COMMIT_LOG_CAP;
use crate::identity::AgentKeypair;
use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const COMMIT_ID_DOMAIN: &[u8] = b"x0x.group.commit-id.v1";
const MEMBER_REJOIN_DOMAIN: &[u8] = b"x0x.group.member-rejoin.v1";

/// Most leaves one statement can list.
pub(crate) const MAX_STATEMENT_LEAVES: usize = 8;

/// Largest accepted JSON encoding of a statement.
pub(crate) const MAX_STATEMENT_BYTES: usize = 16 * 1024;

/// True for exactly 64 lowercase hex characters, the only accepted form of an
/// agent ID or a digest. Other forms are refused and never normalised.
#[must_use]
pub(crate) fn is_canonical_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Decode base64 that re-encodes to the same string.
fn decode_canonical_b64(value: &str) -> Option<Vec<u8>> {
    let bytes = BASE64.decode(value).ok()?;
    (BASE64.encode(&bytes) == value).then_some(bytes)
}

/// Agent ID derived from a canonical base64 ML-DSA-65 public key.
fn agent_id_from_public_key_b64(value: &str) -> Option<(String, MlDsaPublicKey)> {
    let key = MlDsaPublicKey::from_bytes(&decode_canonical_b64(value)?).ok()?;
    let id = hex::encode(ant_quic::derive_peer_id_from_public_key(&key).0);
    Some((id, key))
}

/// Digest that names one exact commit.
///
/// `state_hash` cannot do this: it omits `committed_at`, so two leaves from
/// the same parent share it. The signature is not covered.
#[must_use]
pub(crate) fn commit_digest(commit: &GroupStateCommit) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(COMMIT_ID_DOMAIN);
    hasher.update(&commit.signable_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

/// Sequence number for a new join attempt. It saturates at `u64::MAX`.
#[must_use]
pub(crate) fn next_seq(previous: u64, now_ms: u64) -> u64 {
    previous.saturating_add(1).max(now_ms)
}

/// One leave that a statement cancels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LeaveRef {
    pub(crate) leave_digest: String,
    pub(crate) leave_revision: u64,
}

/// Why a statement is not valid here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum StatementError {
    #[error("statement is larger than the size limit")]
    TooLarge,
    #[error("statement names another group or member")]
    WrongSubject,
    #[error("agent ID or digest is not canonical lowercase hex")]
    NonCanonicalHex,
    #[error("statement must list 1 to 8 leaves")]
    LeaveCount,
    #[error("statement repeats a leave digest")]
    DuplicateLeave,
    #[error("leave revisions decrease")]
    RevisionOrder,
    #[error("leave revision is too far above the local head")]
    RevisionTooHigh,
    #[error("public key is invalid or does not derive the member")]
    BadKey,
    #[error("signature is invalid")]
    BadSignature,
}

/// A member's signed statement that it rejoined after the listed leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RejoinStatementV1 {
    pub(crate) group_id: String,
    pub(crate) member_agent_id: String,
    /// Names one join attempt.
    pub(crate) seq: u64,
    /// Oldest first, unique by digest.
    pub(crate) leaves: Vec<LeaveRef>,
    pub(crate) member_public_key_b64: String,
    pub(crate) signature_b64: String,
}

impl RejoinStatementV1 {
    /// Sign a statement for `keypair`'s own agent.
    ///
    /// # Errors
    ///
    /// Returns a [`StatementError`] if the leaves are not valid or signing
    /// fails.
    pub(crate) fn sign(
        group_id: String,
        seq: u64,
        leaves: Vec<LeaveRef>,
        keypair: &AgentKeypair,
    ) -> Result<Self, StatementError> {
        let mut statement = Self {
            group_id,
            member_agent_id: hex::encode(keypair.agent_id().as_bytes()),
            seq,
            leaves,
            member_public_key_b64: BASE64.encode(keypair.public_key().as_bytes()),
            signature_b64: String::new(),
        };
        statement.check_leaves()?;
        let signature = sign_with_ml_dsa(keypair.secret_key(), &statement.signing_input())
            .map_err(|_| StatementError::BadSignature)?;
        statement.signature_b64 = BASE64.encode(signature.as_bytes());
        Ok(statement)
    }

    /// The bytes the member signs.
    #[must_use]
    pub(crate) fn signing_input(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 * 1024);
        buf.extend_from_slice(MEMBER_REJOIN_DOMAIN);
        push_len_prefixed(&mut buf, self.group_id.as_bytes());
        push_len_prefixed(&mut buf, self.member_agent_id.as_bytes());
        buf.extend_from_slice(&self.seq.to_le_bytes());
        buf.extend_from_slice(&(self.leaves.len() as u32).to_le_bytes());
        for leave in &self.leaves {
            push_len_prefixed(&mut buf, leave.leave_digest.as_bytes());
            buf.extend_from_slice(&leave.leave_revision.to_le_bytes());
        }
        push_len_prefixed(&mut buf, self.member_public_key_b64.as_bytes());
        buf
    }

    fn check_leaves(&self) -> Result<(), StatementError> {
        if self.leaves.is_empty() || self.leaves.len() > MAX_STATEMENT_LEAVES {
            return Err(StatementError::LeaveCount);
        }
        if !self
            .leaves
            .iter()
            .all(|leave| is_canonical_hex(&leave.leave_digest))
        {
            return Err(StatementError::NonCanonicalHex);
        }
        let unique: BTreeSet<&str> = self
            .leaves
            .iter()
            .map(|leave| leave.leave_digest.as_str())
            .collect();
        if unique.len() != self.leaves.len() {
            return Err(StatementError::DuplicateLeave);
        }
        if self
            .leaves
            .windows(2)
            .any(|pair| pair[0].leave_revision > pair[1].leave_revision)
        {
            return Err(StatementError::RevisionOrder);
        }
        Ok(())
    }

    /// Check the statement for one group, member and local head.
    ///
    /// # Errors
    ///
    /// Returns the first [`StatementError`] found. The signature is checked
    /// last, after every cheap limit.
    pub(crate) fn verify(
        &self,
        group_id: &str,
        member_agent_id: &str,
        head_revision: u64,
    ) -> Result<(), StatementError> {
        let encoded = serde_json::to_vec(self).map_err(|_| StatementError::TooLarge)?;
        if encoded.len() > MAX_STATEMENT_BYTES {
            return Err(StatementError::TooLarge);
        }
        if !is_canonical_hex(&self.member_agent_id) {
            return Err(StatementError::NonCanonicalHex);
        }
        if self.group_id != group_id || self.member_agent_id != member_agent_id {
            return Err(StatementError::WrongSubject);
        }
        self.check_leaves()?;
        let limit = head_revision.saturating_add(COMMIT_LOG_CAP as u64);
        if self.highest_leave_revision() > limit {
            return Err(StatementError::RevisionTooHigh);
        }
        let (derived, key) = agent_id_from_public_key_b64(&self.member_public_key_b64)
            .ok_or(StatementError::BadKey)?;
        if derived != self.member_agent_id {
            return Err(StatementError::BadKey);
        }
        let signature = decode_canonical_b64(&self.signature_b64)
            .and_then(|bytes| MlDsaSignature::from_bytes(&bytes).ok())
            .ok_or(StatementError::BadSignature)?;
        verify_with_ml_dsa(&key, &self.signing_input(), &signature)
            .map_err(|_| StatementError::BadSignature)
    }

    /// True if the statement lists this exact leave. The claimed revision
    /// covers nothing.
    #[must_use]
    pub(crate) fn covers(&self, leave_digest: &str) -> bool {
        self.leaves
            .iter()
            .any(|leave| leave.leave_digest == leave_digest)
    }

    #[must_use]
    pub(crate) fn highest_leave_revision(&self) -> u64 {
        self.leaves
            .iter()
            .map(|leave| leave.leave_revision)
            .max()
            .unwrap_or(0)
    }

    /// True if this statement wins over `other` for the same member: the
    /// higher `seq`, then the lower BLAKE3 of the signing input.
    #[must_use]
    pub(crate) fn supersedes(&self, other: &Self) -> bool {
        match self.seq.cmp(&other.seq) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => {
                blake3::hash(&self.signing_input()).as_bytes()
                    < blake3::hash(&other.signing_input()).as_bytes()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: &str = "group";

    fn digest(n: u8) -> String {
        hex::encode([n; 32])
    }

    fn leaves(refs: &[(u8, u64)]) -> Vec<LeaveRef> {
        refs.iter()
            .map(|(n, leave_revision)| LeaveRef {
                leave_digest: digest(*n),
                leave_revision: *leave_revision,
            })
            .collect()
    }

    fn signed(keypair: &AgentKeypair, seq: u64, refs: &[(u8, u64)]) -> RejoinStatementV1 {
        RejoinStatementV1::sign(GROUP.into(), seq, leaves(refs), keypair).unwrap()
    }

    /// Sign whatever the fields now say, so only the checked rule can fail.
    fn resign(statement: &mut RejoinStatementV1, keypair: &AgentKeypair) {
        let signature = sign_with_ml_dsa(keypair.secret_key(), &statement.signing_input()).unwrap();
        statement.signature_b64 = BASE64.encode(signature.as_bytes());
    }

    fn commit(keypair: &AgentKeypair, committed_at: u64) -> GroupStateCommit {
        GroupStateCommit::sign(
            GROUP.into(),
            7,
            Some(digest(1)),
            digest(2),
            digest(3),
            digest(4),
            None,
            false,
            committed_at,
            keypair,
        )
        .unwrap()
    }

    #[test]
    fn commit_digest_separates_leaves_that_share_a_state_hash() {
        let keypair = AgentKeypair::generate().unwrap();
        let first = commit(&keypair, 1_000);
        let second = commit(&keypair, 1_001);
        assert_eq!(first.state_hash, second.state_hash);
        assert_ne!(commit_digest(&first), commit_digest(&second));

        let mut input = b"x0x.group.commit-id.v1".to_vec();
        input.extend_from_slice(&first.signable_bytes());
        assert_eq!(
            commit_digest(&first),
            hex::encode(blake3::hash(&input).as_bytes())
        );
        let mut resigned = first.clone();
        resigned.signature = "00".into();
        assert_eq!(commit_digest(&first), commit_digest(&resigned));
    }

    #[test]
    fn signing_input_has_the_frozen_layout() {
        let keypair = AgentKeypair::generate().unwrap();
        let statement = signed(&keypair, 9, &[(1, 5)]);
        fn lp(buf: &mut Vec<u8>, value: &str) {
            buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
            buf.extend_from_slice(value.as_bytes());
        }
        let mut want = b"x0x.group.member-rejoin.v1".to_vec();
        lp(&mut want, GROUP);
        lp(&mut want, &statement.member_agent_id);
        want.extend_from_slice(&9u64.to_le_bytes());
        want.extend_from_slice(&1u32.to_le_bytes());
        lp(&mut want, &digest(1));
        want.extend_from_slice(&5u64.to_le_bytes());
        lp(&mut want, &statement.member_public_key_b64);
        assert_eq!(statement.signing_input(), want);
    }

    #[test]
    fn a_signed_statement_verifies_and_every_field_is_bound() {
        let keypair = AgentKeypair::generate().unwrap();
        let good = signed(&keypair, 9, &[(1, 5), (2, 5), (3, 8)]);
        let member = good.member_agent_id.clone();
        assert_eq!(good.verify(GROUP, &member, 8), Ok(()));
        let wire: RejoinStatementV1 =
            serde_json::from_slice(&serde_json::to_vec(&good).unwrap()).unwrap();
        assert_eq!(wire.verify(GROUP, &member, 8), Ok(()));

        let mut seq = good.clone();
        seq.seq += 1;
        let mut revision = good.clone();
        revision.leaves[2].leave_revision += 1;
        let mut leaf = good.clone();
        leaf.leaves[0].leave_digest = digest(9);
        for changed in [seq, revision, leaf] {
            assert_eq!(
                changed.verify(GROUP, &member, 8),
                Err(StatementError::BadSignature)
            );
        }
        assert_eq!(
            good.verify("other", &member, 8),
            Err(StatementError::WrongSubject)
        );
        assert_eq!(
            good.verify(GROUP, &digest(7), 8),
            Err(StatementError::WrongSubject)
        );

        let other = AgentKeypair::generate().unwrap();
        let mut key = good.clone();
        key.member_public_key_b64 = BASE64.encode(other.public_key().as_bytes());
        resign(&mut key, &other);
        assert_eq!(key.verify(GROUP, &member, 8), Err(StatementError::BadKey));
    }

    #[test]
    fn uppercase_or_short_hex_is_refused_not_normalised() {
        let keypair = AgentKeypair::generate().unwrap();
        for bad in ["AB".repeat(32), "ab".repeat(31), "zz".repeat(32)] {
            let mut leaf = signed(&keypair, 1, &[(1, 5)]);
            leaf.leaves[0].leave_digest = bad.clone();
            resign(&mut leaf, &keypair);
            let member = leaf.member_agent_id.clone();
            assert_eq!(
                leaf.verify(GROUP, &member, 5),
                Err(StatementError::NonCanonicalHex)
            );
        }
        let mut upper = signed(&keypair, 1, &[(1, 5)]);
        upper.member_agent_id = "AB".repeat(32);
        resign(&mut upper, &keypair);
        let claimed = upper.member_agent_id.clone();
        assert_eq!(
            upper.verify(GROUP, &claimed, 5),
            Err(StatementError::NonCanonicalHex)
        );
    }

    #[test]
    fn non_canonical_base64_is_refused() {
        let keypair = AgentKeypair::generate().unwrap();
        let good = signed(&keypair, 1, &[(1, 5)]);
        let member = good.member_agent_id.clone();
        let mut key = good.clone();
        key.member_public_key_b64.push('\n');
        assert_eq!(key.verify(GROUP, &member, 5), Err(StatementError::BadKey));
        let mut signature = good;
        signature.signature_b64.push('\n');
        assert_eq!(
            signature.verify(GROUP, &member, 5),
            Err(StatementError::BadSignature)
        );
    }

    #[test]
    fn leave_list_limits_hold() {
        let keypair = AgentKeypair::generate().unwrap();
        let full: Vec<(u8, u64)> = (1..=8).map(|n| (n, u64::from(n))).collect();
        let good = signed(&keypair, 1, &full);
        assert_eq!(good.verify(GROUP, &good.member_agent_id, 8), Ok(()));

        let sign = |refs: &[(u8, u64)]| {
            RejoinStatementV1::sign(GROUP.into(), 1, leaves(refs), &keypair).unwrap_err()
        };
        assert_eq!(sign(&[]), StatementError::LeaveCount);
        let nine: Vec<(u8, u64)> = (1..=9).map(|n| (n, u64::from(n))).collect();
        assert_eq!(sign(&nine), StatementError::LeaveCount);
        assert_eq!(sign(&[(1, 5), (1, 6)]), StatementError::DuplicateLeave);
        assert_eq!(sign(&[(1, 6), (2, 5)]), StatementError::RevisionOrder);

        let mut received = good.clone();
        received.leaves = leaves(&nine);
        resign(&mut received, &keypair);
        assert_eq!(
            received.verify(GROUP, &good.member_agent_id, 9),
            Err(StatementError::LeaveCount)
        );
    }

    #[test]
    fn huge_revisions_and_maximum_seq_do_not_overflow() {
        let keypair = AgentKeypair::generate().unwrap();
        let cap = COMMIT_LOG_CAP as u64;
        let edge = signed(&keypair, u64::MAX, &[(1, 10 + cap)]);
        let member = edge.member_agent_id.clone();
        assert_eq!(edge.verify(GROUP, &member, 10), Ok(()));
        assert_eq!(
            edge.verify(GROUP, &member, 9),
            Err(StatementError::RevisionTooHigh)
        );
        let huge = signed(&keypair, 1, &[(1, u64::MAX)]);
        assert_eq!(
            huge.verify(GROUP, &member, 10),
            Err(StatementError::RevisionTooHigh)
        );
        assert_eq!(huge.verify(GROUP, &member, u64::MAX), Ok(()));

        assert_eq!(next_seq(5, 100), 100);
        assert_eq!(next_seq(100, 100), 101);
        assert_eq!(next_seq(u64::MAX, 100), u64::MAX);
    }

    #[test]
    fn an_oversized_statement_is_refused_before_the_signature() {
        let keypair = AgentKeypair::generate().unwrap();
        let mut big = signed(&keypair, 1, &[(1, 5)]);
        big.signature_b64 = "A".repeat(MAX_STATEMENT_BYTES);
        let member = big.member_agent_id.clone();
        assert_eq!(big.verify(GROUP, &member, 5), Err(StatementError::TooLarge));
    }

    #[test]
    fn coverage_is_by_exact_digest_and_conflicts_have_one_winner() {
        let keypair = AgentKeypair::generate().unwrap();
        let one = signed(&keypair, 5, &[(1, 5)]);
        assert!(one.covers(&digest(1)));
        assert!(!one.covers(&digest(2)));
        assert_eq!(one.highest_leave_revision(), 5);

        let newer = signed(&keypair, 6, &[(1, 5)]);
        assert!(newer.supersedes(&one) && !one.supersedes(&newer));
        let sibling = signed(&keypair, 5, &[(2, 5)]);
        assert_ne!(sibling.supersedes(&one), one.supersedes(&sibling));
        assert!(!one.supersedes(&one));
    }
}
