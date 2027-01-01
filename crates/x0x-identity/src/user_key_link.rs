//! Candidate signed user-key succession records and a pure trust
//! carry-over resolver (issues #2478 and #2750).
//!
//! Status: local-only candidate encoding, not a wire format. #2478 is a
//! planning issue whose wire design returns to David for sign-off before any
//! protocol code, and the user-id-keyed stores it carries over (#2472
//! per-human allow/block, #2477 PeerUser disclosure policy) are not on main
//! yet. Nothing in the daemon, routes, gossip, owner sync or storage calls
//! this module. It exists so the verification and carry-over rules can be
//! reviewed and tested ahead of that sign-off; the byte layouts below are a
//! proposal, not an agreed format.
//!
//! # Records
//!
//! All signed bytes are fixed-width, hand-laid and domain-separated:
//!
//! - [NextKeyCommitment]: domain, current_pk, BLAKE3(digest domain ||
//!   next_pk), seq, issued_at; signed by the current user key. Published in
//!   advance; the next secret is kept off the device (pre-rotation, as #2750
//!   suggests).
//! - [UserKeyLink]: domain, old_pk, new_pk, seq, issued_at; signed by BOTH
//!   the old and the new key (planned rotation while the old key is held).
//! - [UserKeyRecovery]: domain, old_pk, new_pk, seq, issued_at, BLAKE3 of
//!   the commitment; signed by the NEW key only and bound to one exact
//!   commitment by the old key (lost or compromised old key).
//! - [UserKeyRevocation]: domain, user_pk, seq, issued_at, authority;
//!   signed by the key itself (authority 0) or by the key committed as its
//!   successor (authority 1, user-level revocation after the key is lost).
//!
//! # Succession rules (enforced by [SuccessionLedger])
//!
//! 1. A successor of O1 is accepted only if O1 has exactly one committed
//!    next-key digest and the successor opens it. A dual-signed link to any
//!    other key is not a successor: a thief holding O1 can dual-sign a link
//!    to an attacker key, so dual-signing proves possession, not custody.
//! 2. No commitment, no successor. An identity that never committed a next
//!    key cannot be carried over; its owner re-establishes trust out of band.
//! 3. The first accepted commitment for a key is the only one. A later
//!    commitment by the same key to a different digest is held as conflict
//!    evidence and makes the lineage conflicted (fail closed); it never
//!    replaces the first. This holds only if the honest commitment reached
//!    the peer before the compromise, which is a distribution requirement.
//! 4. After a successor is accepted, O1 is retired: new statements by O1 are
//!    refused ([SuccessionLedger::is_retired]), including a later commitment,
//!    which is ignored and never marks the lineage conflicted.
//! 7. A lineage holds at most [MAX_LINEAGE_DEPTH] succession hops, so every
//!    resolver walk sees the whole lineage and no block can fall off the end
//!    of a truncated walk. If a walk is nevertheless cut short (depth cap or
//!    cycle), the resolver fails closed and reports the key as blocked.
//! 5. A revocation of O1 signed by O1 itself does not override a commitment:
//!    the committed next key can still succeed or revoke O1. A revocation
//!    signed by the committed next key is final.
//! 6. seq orders a key's own statements only as "commitment before
//!    succession/revocation" (seq strictly greater). issued_at is audit
//!    metadata and never decides anything.
//!
//! # Carry-over rules ([SuccessionLedger::resolve_stance])
//!
//! Stances are stored against the user_id the peer recorded (often an old
//! key). Evaluation walks the verified lineage of the presented key:
//!
//! - A block anywhere in the lineage blocks the presented key: rotation must
//!   not launder a block.
//! - Allows and disclosures carry forward only along a unique,
//!   commitment-consistent lineage, and never onto a revoked key.
//! - A conflicted lineage carries blocks to every branch but carries no
//!   allow or disclosure, except a stance recorded on the presented key
//!   itself.

use std::collections::{BTreeSet, HashMap, HashSet};

use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaPublicKey, MlDsaSignature,
};
use serde::{Deserialize, Serialize};

use crate::identity::{UserId, UserKeypair};

/// Domain prefix for a next-key commitment.
pub const NEXT_KEY_COMMIT_DOMAIN: &[u8] = b"x0x-user-next-key-commit-v1";
/// Domain prefix hashed with the next public key to form the committed digest.
pub const NEXT_KEY_DIGEST_DOMAIN: &[u8] = b"x0x-user-next-key-v1";
/// Domain prefix for a dual-signed planned rotation link.
pub const USER_KEY_LINK_DOMAIN: &[u8] = b"x0x-user-key-link-v1";
/// Domain prefix for a commitment-backed recovery.
pub const USER_KEY_RECOVERY_DOMAIN: &[u8] = b"x0x-user-key-recovery-v1";
/// Domain prefix for a user-level key revocation.
pub const USER_KEY_REVOKE_DOMAIN: &[u8] = b"x0x-user-key-revoke-v1";

/// ML-DSA-65 public key length in bytes.
pub const USER_PUBLIC_KEY_LEN: usize = 1952;
/// ML-DSA-65 signature length in bytes.
pub const USER_SIGNATURE_LEN: usize = 3309;

/// Longest succession chain the resolver follows.
pub const MAX_LINEAGE_DEPTH: usize = 16;
/// Most statements of one kind a ledger accepts (bounds memory per ledger).
pub const MAX_STATEMENTS_PER_KIND: usize = 4096;

const REVOKE_BY_SELF: u8 = 0;
const REVOKE_BY_COMMITTED_NEXT: u8 = 1;

/// Why a succession statement or ledger insertion was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UserKeyLinkError {
    /// A public key is not a valid ML-DSA-65 key.
    #[error("invalid ML-DSA-65 public key: {0}")]
    InvalidPublicKey(&'static str),
    /// A signature is malformed or does not verify.
    #[error("invalid signature: {0}")]
    InvalidSignature(&'static str),
    /// The old and new keys are the same key.
    #[error("old and new user keys are identical")]
    SameKey,
    /// The signing key is not the key the statement needs.
    #[error("wrong signing key: {0}")]
    WrongSigner(&'static str),
    /// The successor does not open the commitment.
    #[error("successor does not match the committed next key")]
    CommitmentMismatch,
    /// The successor has no commitment from the old key.
    #[error("no next-key commitment for the old key")]
    NoCommitment,
    /// The sequence number does not place the statement after its commitment.
    #[error("sequence number does not follow the commitment")]
    SequenceNotAfterCommitment,
    /// The revocation authority byte is unknown.
    #[error("unknown revocation authority")]
    UnknownAuthority,
    /// The ledger already holds the maximum number of this statement kind.
    #[error("ledger is full")]
    LedgerFull,
    /// Signing failed.
    #[error("signing failed: {0}")]
    Signing(String),
}

type LinkResult<T> = Result<T, UserKeyLinkError>;

fn parse_public_key(bytes: &[u8], which: &'static str) -> LinkResult<MlDsaPublicKey> {
    if bytes.len() != USER_PUBLIC_KEY_LEN {
        return Err(UserKeyLinkError::InvalidPublicKey(which));
    }
    MlDsaPublicKey::from_bytes(bytes).map_err(|_| UserKeyLinkError::InvalidPublicKey(which))
}

fn check_signature_len(bytes: &[u8], which: &'static str) -> LinkResult<MlDsaSignature> {
    if bytes.len() != USER_SIGNATURE_LEN {
        return Err(UserKeyLinkError::InvalidSignature(which));
    }
    MlDsaSignature::from_bytes(bytes).map_err(|_| UserKeyLinkError::InvalidSignature(which))
}

fn verify(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8], which: &'static str) -> LinkResult<()> {
    let pk = parse_public_key(pk_bytes, which)?;
    let sig = check_signature_len(sig_bytes, which)?;
    verify_with_ml_dsa(&pk, msg, &sig).map_err(|_| UserKeyLinkError::InvalidSignature(which))
}

fn sign(kp: &UserKeypair, msg: &[u8]) -> LinkResult<Vec<u8>> {
    sign_with_ml_dsa(kp.secret_key(), msg)
        .map(|s| s.as_bytes().to_vec())
        .map_err(|e| UserKeyLinkError::Signing(format!("{e:?}")))
}

fn user_id_of(pk_bytes: &[u8]) -> LinkResult<UserId> {
    let pk = parse_public_key(pk_bytes, "user")?;
    Ok(UserId::from_public_key(&pk))
}

/// The digest a [NextKeyCommitment] commits to for a next public key.
#[must_use]
pub fn next_key_digest(next_public_key: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(NEXT_KEY_DIGEST_DOMAIN);
    hasher.update(next_public_key);
    *hasher.finalize().as_bytes()
}

fn commit_message(current_pk: &[u8], digest: &[u8; 32], seq: u64, issued_at: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(NEXT_KEY_COMMIT_DOMAIN.len() + current_pk.len() + 32 + 16);
    msg.extend_from_slice(NEXT_KEY_COMMIT_DOMAIN);
    msg.extend_from_slice(current_pk);
    msg.extend_from_slice(digest);
    msg.extend_from_slice(&seq.to_le_bytes());
    msg.extend_from_slice(&issued_at.to_le_bytes());
    msg
}

fn pair_message(domain: &[u8], old_pk: &[u8], new_pk: &[u8], seq: u64, issued_at: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(domain.len() + old_pk.len() + new_pk.len() + 16);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(old_pk);
    msg.extend_from_slice(new_pk);
    msg.extend_from_slice(&seq.to_le_bytes());
    msg.extend_from_slice(&issued_at.to_le_bytes());
    msg
}

fn recovery_message(
    old_pk: &[u8],
    new_pk: &[u8],
    seq: u64,
    issued_at: u64,
    commitment_hash: &[u8; 32],
) -> Vec<u8> {
    let mut msg = pair_message(USER_KEY_RECOVERY_DOMAIN, old_pk, new_pk, seq, issued_at);
    msg.extend_from_slice(commitment_hash);
    msg
}

fn revoke_message(user_pk: &[u8], seq: u64, issued_at: u64, authority: u8) -> Vec<u8> {
    let mut msg = Vec::with_capacity(USER_KEY_REVOKE_DOMAIN.len() + user_pk.len() + 17);
    msg.extend_from_slice(USER_KEY_REVOKE_DOMAIN);
    msg.extend_from_slice(user_pk);
    msg.extend_from_slice(&seq.to_le_bytes());
    msg.extend_from_slice(&issued_at.to_le_bytes());
    msg.push(authority);
    msg
}

/// A pre-rotation commitment by a user key to the digest of its next key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextKeyCommitment {
    /// The committing user key (ML-DSA-65 public key bytes).
    pub current_public_key: Vec<u8>,
    /// [next_key_digest] of the committed next public key.
    pub next_key_digest: [u8; 32],
    /// Sequence number chosen by the committing key.
    pub seq: u64,
    /// Unix seconds, audit only.
    pub issued_at: u64,
    /// Signature by the committing key.
    pub signature: Vec<u8>,
}

impl NextKeyCommitment {
    /// Commit the current key to a next public key.
    ///
    /// # Errors
    ///
    /// Refuses an invalid or identical next key, or a signing failure.
    pub fn issue(
        current: &UserKeypair,
        next_public_key: &[u8],
        seq: u64,
        issued_at: u64,
    ) -> LinkResult<Self> {
        parse_public_key(next_public_key, "next")?;
        let current_public_key = current.public_key().as_bytes().to_vec();
        if current_public_key == next_public_key {
            return Err(UserKeyLinkError::SameKey);
        }
        let next_key_digest = next_key_digest(next_public_key);
        let signature = sign(
            current,
            &commit_message(&current_public_key, &next_key_digest, seq, issued_at),
        )?;
        Ok(Self {
            current_public_key,
            next_key_digest,
            seq,
            issued_at,
            signature,
        })
    }

    /// The signed bytes.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        commit_message(
            &self.current_public_key,
            &self.next_key_digest,
            self.seq,
            self.issued_at,
        )
    }

    /// BLAKE3 of the signed bytes and signature, binding a recovery to this
    /// exact commitment.
    #[must_use]
    pub fn commitment_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.signed_bytes());
        hasher.update(&self.signature);
        *hasher.finalize().as_bytes()
    }

    /// Verify the commitment signature.
    ///
    /// # Errors
    ///
    /// Refuses malformed keys or signatures and bad signatures.
    pub fn verify(&self) -> LinkResult<()> {
        verify(
            &self.current_public_key,
            &self.signed_bytes(),
            &self.signature,
            "commitment",
        )
    }

    /// The user id of the committing key.
    ///
    /// # Errors
    ///
    /// Refuses a malformed key.
    pub fn current_user_id(&self) -> LinkResult<UserId> {
        user_id_of(&self.current_public_key)
    }

    /// Whether a candidate public key opens this commitment.
    #[must_use]
    pub fn commits_to(&self, candidate_public_key: &[u8]) -> bool {
        candidate_public_key.len() == USER_PUBLIC_KEY_LEN
            && next_key_digest(candidate_public_key) == self.next_key_digest
    }
}

/// A planned rotation link signed by both the old and the new key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserKeyLink {
    /// The old user public key.
    pub old_public_key: Vec<u8>,
    /// The new user public key.
    pub new_public_key: Vec<u8>,
    /// Sequence number.
    pub seq: u64,
    /// Unix seconds, audit only.
    pub issued_at: u64,
    /// Signature by the old key.
    pub old_signature: Vec<u8>,
    /// Signature by the new key.
    pub new_signature: Vec<u8>,
}

impl UserKeyLink {
    /// Create a dual-signed link from the old key to the new key.
    ///
    /// # Errors
    ///
    /// Refuses identical keys or a signing failure.
    pub fn issue(
        old: &UserKeypair,
        new: &UserKeypair,
        seq: u64,
        issued_at: u64,
    ) -> LinkResult<Self> {
        let old_public_key = old.public_key().as_bytes().to_vec();
        let new_public_key = new.public_key().as_bytes().to_vec();
        if old_public_key == new_public_key {
            return Err(UserKeyLinkError::SameKey);
        }
        let msg = pair_message(
            USER_KEY_LINK_DOMAIN,
            &old_public_key,
            &new_public_key,
            seq,
            issued_at,
        );
        Ok(Self {
            old_signature: sign(old, &msg)?,
            new_signature: sign(new, &msg)?,
            old_public_key,
            new_public_key,
            seq,
            issued_at,
        })
    }

    /// The signed bytes (same for both signatures).
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        pair_message(
            USER_KEY_LINK_DOMAIN,
            &self.old_public_key,
            &self.new_public_key,
            self.seq,
            self.issued_at,
        )
    }

    /// Verify both signatures and that the keys differ.
    ///
    /// A verified link proves both keys consented. It is a successor only if
    /// the ledger also holds a commitment by the old key to the new key.
    ///
    /// # Errors
    ///
    /// Refuses malformed keys, identical keys, and bad signatures.
    pub fn verify(&self) -> LinkResult<()> {
        parse_public_key(&self.old_public_key, "old")?;
        parse_public_key(&self.new_public_key, "new")?;
        if self.old_public_key == self.new_public_key {
            return Err(UserKeyLinkError::SameKey);
        }
        let msg = self.signed_bytes();
        verify(&self.old_public_key, &msg, &self.old_signature, "link old")?;
        verify(&self.new_public_key, &msg, &self.new_signature, "link new")
    }
}

/// A recovery of an old key by its committed next key, signed by the new key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserKeyRecovery {
    /// The old user public key.
    pub old_public_key: Vec<u8>,
    /// The new user public key.
    pub new_public_key: Vec<u8>,
    /// Sequence number, must exceed the commitment's.
    pub seq: u64,
    /// Unix seconds, audit only.
    pub issued_at: u64,
    /// [NextKeyCommitment::commitment_hash] of the commitment this opens.
    pub commitment_hash: [u8; 32],
    /// Signature by the new key.
    pub new_signature: Vec<u8>,
}

impl UserKeyRecovery {
    /// Create a recovery from the old key to the new key that opens a commitment.
    ///
    /// # Errors
    ///
    /// Refuses an invalid commitment, a commitment not made by the old key, a
    /// new key the commitment does not commit to, a seq not after the
    /// commitment, or a signing failure.
    pub fn issue(
        old_public_key: &[u8],
        new: &UserKeypair,
        commitment: &NextKeyCommitment,
        seq: u64,
        issued_at: u64,
    ) -> LinkResult<Self> {
        commitment.verify()?;
        parse_public_key(old_public_key, "old")?;
        if commitment.current_public_key != old_public_key {
            return Err(UserKeyLinkError::WrongSigner(
                "commitment was not made by the old key",
            ));
        }
        let new_public_key = new.public_key().as_bytes().to_vec();
        if new_public_key == old_public_key {
            return Err(UserKeyLinkError::SameKey);
        }
        if !commitment.commits_to(&new_public_key) {
            return Err(UserKeyLinkError::CommitmentMismatch);
        }
        if seq <= commitment.seq {
            return Err(UserKeyLinkError::SequenceNotAfterCommitment);
        }
        let commitment_hash = commitment.commitment_hash();
        let new_signature = sign(
            new,
            &recovery_message(
                old_public_key,
                &new_public_key,
                seq,
                issued_at,
                &commitment_hash,
            ),
        )?;
        Ok(Self {
            old_public_key: old_public_key.to_vec(),
            new_public_key,
            seq,
            issued_at,
            commitment_hash,
            new_signature,
        })
    }

    /// The signed bytes.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        recovery_message(
            &self.old_public_key,
            &self.new_public_key,
            self.seq,
            self.issued_at,
            &self.commitment_hash,
        )
    }

    /// Verify the recovery against the commitment it names.
    ///
    /// # Errors
    ///
    /// Refuses an invalid commitment, mismatched keys, a successor that does
    /// not open the commitment, a seq not after the commitment, a different
    /// commitment hash, or a bad new-key signature.
    pub fn verify(&self, commitment: &NextKeyCommitment) -> LinkResult<()> {
        commitment.verify()?;
        parse_public_key(&self.old_public_key, "old")?;
        parse_public_key(&self.new_public_key, "new")?;
        if self.old_public_key == self.new_public_key {
            return Err(UserKeyLinkError::SameKey);
        }
        if commitment.current_public_key != self.old_public_key {
            return Err(UserKeyLinkError::WrongSigner(
                "commitment was not made by the old key",
            ));
        }
        if commitment.commitment_hash() != self.commitment_hash {
            return Err(UserKeyLinkError::CommitmentMismatch);
        }
        if !commitment.commits_to(&self.new_public_key) {
            return Err(UserKeyLinkError::CommitmentMismatch);
        }
        if self.seq <= commitment.seq {
            return Err(UserKeyLinkError::SequenceNotAfterCommitment);
        }
        verify(
            &self.new_public_key,
            &self.signed_bytes(),
            &self.new_signature,
            "recovery new",
        )
    }
}

/// A user-level revocation of a user key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserKeyRevocation {
    /// The revoked user public key.
    pub user_public_key: Vec<u8>,
    /// Sequence number.
    pub seq: u64,
    /// Unix seconds, audit only.
    pub issued_at: u64,
    /// 0 = signed by the revoked key, 1 = signed by its committed next key.
    pub authority: u8,
    /// The committed next public key when authority is 1, else empty.
    pub signer_public_key: Vec<u8>,
    /// The signature.
    pub signature: Vec<u8>,
}

/// Who authorised a verified [UserKeyRevocation].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationAuthority {
    /// The revoked key itself.
    RevokedKey,
    /// The key committed as the revoked key's successor.
    CommittedNextKey,
}

impl UserKeyRevocation {
    /// Revoke one's own user key.
    ///
    /// # Errors
    ///
    /// Refuses a signing failure.
    pub fn issue_self(user: &UserKeypair, seq: u64, issued_at: u64) -> LinkResult<Self> {
        let user_public_key = user.public_key().as_bytes().to_vec();
        let signature = sign(
            user,
            &revoke_message(&user_public_key, seq, issued_at, REVOKE_BY_SELF),
        )?;
        Ok(Self {
            user_public_key,
            seq,
            issued_at,
            authority: REVOKE_BY_SELF,
            signer_public_key: Vec::new(),
            signature,
        })
    }

    /// Revoke the commitment's key using the committed next key.
    ///
    /// # Errors
    ///
    /// Refuses an invalid commitment, a next key the commitment does not
    /// commit to, a seq not after the commitment, or a signing failure.
    pub fn issue_by_committed_next(
        next: &UserKeypair,
        commitment: &NextKeyCommitment,
        seq: u64,
        issued_at: u64,
    ) -> LinkResult<Self> {
        commitment.verify()?;
        let signer_public_key = next.public_key().as_bytes().to_vec();
        if !commitment.commits_to(&signer_public_key) {
            return Err(UserKeyLinkError::CommitmentMismatch);
        }
        if seq <= commitment.seq {
            return Err(UserKeyLinkError::SequenceNotAfterCommitment);
        }
        let user_public_key = commitment.current_public_key.clone();
        let signature = sign(
            next,
            &revoke_message(&user_public_key, seq, issued_at, REVOKE_BY_COMMITTED_NEXT),
        )?;
        Ok(Self {
            user_public_key,
            seq,
            issued_at,
            authority: REVOKE_BY_COMMITTED_NEXT,
            signer_public_key,
            signature,
        })
    }

    /// The signed bytes.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        revoke_message(
            &self.user_public_key,
            self.seq,
            self.issued_at,
            self.authority,
        )
    }

    /// Verify the revocation. For authority 1, the commitment must be the
    /// revoked key's commitment and must commit to the signer.
    ///
    /// # Errors
    ///
    /// Refuses unknown authority, malformed keys, a missing or mismatched
    /// commitment, a seq not after the commitment, or a bad signature.
    pub fn verify(
        &self,
        commitment: Option<&NextKeyCommitment>,
    ) -> LinkResult<RevocationAuthority> {
        parse_public_key(&self.user_public_key, "revoked")?;
        match self.authority {
            REVOKE_BY_SELF => {
                if !self.signer_public_key.is_empty() {
                    return Err(UserKeyLinkError::UnknownAuthority);
                }
                verify(
                    &self.user_public_key,
                    &self.signed_bytes(),
                    &self.signature,
                    "revocation self",
                )?;
                Ok(RevocationAuthority::RevokedKey)
            }
            REVOKE_BY_COMMITTED_NEXT => {
                let commitment = commitment.ok_or(UserKeyLinkError::NoCommitment)?;
                commitment.verify()?;
                if commitment.current_public_key != self.user_public_key {
                    return Err(UserKeyLinkError::WrongSigner(
                        "commitment was not made by the revoked key",
                    ));
                }
                if !commitment.commits_to(&self.signer_public_key) {
                    return Err(UserKeyLinkError::CommitmentMismatch);
                }
                if self.seq <= commitment.seq {
                    return Err(UserKeyLinkError::SequenceNotAfterCommitment);
                }
                verify(
                    &self.signer_public_key,
                    &self.signed_bytes(),
                    &self.signature,
                    "revocation next",
                )?;
                Ok(RevocationAuthority::CommittedNextKey)
            }
            _ => Err(UserKeyLinkError::UnknownAuthority),
        }
    }
}

/// A peer's stance toward one human, keyed by user id (#2472 / #2477).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stance {
    /// The human is allowed.
    Allow,
    /// The human is blocked.
    Block,
    /// A disclosure policy applies to the human.
    Disclose,
}

/// The outcome of resolving a presented user key against stored stances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedStance {
    /// The stance that applies to the presented key, if any.
    pub stance: Option<Stance>,
    /// The presented key has an accepted successor, so it is retired for new
    /// statements (#2750: peers refuse the old key).
    pub retired: bool,
    /// The presented key is revoked with no accepted successor.
    pub revoked: bool,
    /// The lineage contains conflicting succession evidence.
    pub conflicted: bool,
    /// The oldest key in the presented key's lineage.
    pub root: UserId,
}

#[derive(Debug, Clone, Default)]
struct KeyState {
    public_key: Vec<u8>,
    commitment: Option<NextKeyCommitment>,
    conflicting_commitment: bool,
    successor: Option<Vec<u8>>,
    revoked_by_self: bool,
    revoked_by_next: bool,
}

/// A grow-only set of verified succession statements for user keys.
///
/// Insertion verifies every statement. The ledger never forgets a statement,
/// so replaying one is idempotent and there is no rollback.
#[derive(Debug, Clone, Default)]
pub struct SuccessionLedger {
    keys: HashMap<UserId, KeyState>,
    commitments: usize,
    links: usize,
    recoveries: usize,
    revocations: usize,
}

#[derive(Debug, Clone, Copy)]
enum StatementKind {
    Link,
    Recovery,
}

fn same_commitment(a: &NextKeyCommitment, b: &NextKeyCommitment) -> bool {
    a.commitment_hash() == b.commitment_hash()
}

impl SuccessionLedger {
    /// An empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn state_mut(&mut self, id: UserId, pk: &[u8]) -> &mut KeyState {
        let state = self.keys.entry(id).or_default();
        if state.public_key.is_empty() {
            state.public_key = pk.to_vec();
        }
        state
    }

    fn successor_of(&self, id: &UserId) -> Option<UserId> {
        let next = self.keys.get(id)?.successor.as_ref()?;
        user_id_of(next).ok()
    }

    /// Whether a user id has an accepted successor (retired for new statements).
    #[must_use]
    pub fn is_retired(&self, id: &UserId) -> bool {
        self.keys.get(id).is_some_and(|s| s.successor.is_some())
    }

    /// Whether a user id is revoked with no accepted successor.
    #[must_use]
    pub fn is_revoked(&self, id: &UserId) -> bool {
        self.keys
            .get(id)
            .is_some_and(|s| (s.revoked_by_self || s.revoked_by_next) && s.successor.is_none())
    }

    /// Number of accepted succession hops from the oldest key down to id.
    fn ancestor_hops(&self, id: UserId) -> usize {
        let mut hops = 0;
        let mut cursor = id;
        let mut seen = HashSet::from([id]);
        while let Some(prev) = self.predecessors(&cursor).first().copied() {
            if !seen.insert(prev) || hops > MAX_LINEAGE_DEPTH {
                break;
            }
            hops += 1;
            cursor = prev;
        }
        hops
    }

    /// Record a next-key commitment.
    ///
    /// Returns true if it became (or already was) the key's commitment, false
    /// if it conflicts with the first commitment or arrived after the key was
    /// retired.
    ///
    /// # Errors
    ///
    /// Refuses an invalid commitment or a full ledger.
    pub fn insert_commitment(&mut self, commitment: NextKeyCommitment) -> LinkResult<bool> {
        commitment.verify()?;
        let id = commitment.current_user_id()?;
        let retired = self.is_retired(&id);
        let existing = self.keys.get(&id).and_then(|s| s.commitment.clone());
        match existing {
            None if retired => Ok(false),
            None => {
                if self.commitments >= MAX_STATEMENTS_PER_KIND {
                    return Err(UserKeyLinkError::LedgerFull);
                }
                let state = self.state_mut(id, &commitment.current_public_key);
                state.commitment = Some(commitment);
                self.commitments += 1;
                Ok(true)
            }
            Some(first) if same_commitment(&first, &commitment) => Ok(true),
            // A retired key's later statements are ignored, never conflict evidence.
            Some(_) if retired => Ok(false),
            Some(first) => {
                if first.next_key_digest != commitment.next_key_digest {
                    let state = self.state_mut(id, &commitment.current_public_key);
                    state.conflicting_commitment = true;
                }
                Ok(false)
            }
        }
    }

    fn commitment_for(&self, old_pk: &[u8]) -> Option<&NextKeyCommitment> {
        let id = user_id_of(old_pk).ok()?;
        self.keys.get(&id)?.commitment.as_ref()
    }

    /// Would accepting old -> new create a cycle?
    fn would_cycle(&self, old: UserId, new: UserId) -> bool {
        let mut cursor = new;
        for _ in 0..=MAX_LINEAGE_DEPTH {
            if cursor == old {
                return true;
            }
            match self.successor_of(&cursor) {
                Some(next) => cursor = next,
                None => return false,
            }
        }
        true
    }

    fn predecessors(&self, id: &UserId) -> Vec<UserId> {
        self.keys
            .iter()
            .filter(|(_, s)| {
                s.successor
                    .as_ref()
                    .and_then(|pk| user_id_of(pk).ok())
                    .as_ref()
                    == Some(id)
            })
            .map(|(k, _)| *k)
            .collect()
    }

    fn accept_successor(&mut self, old_pk: &[u8], new_pk: &[u8], seq: u64) -> LinkResult<bool> {
        let commitment = self
            .commitment_for(old_pk)
            .ok_or(UserKeyLinkError::NoCommitment)?
            .clone();
        if !commitment.commits_to(new_pk) {
            return Err(UserKeyLinkError::CommitmentMismatch);
        }
        if seq <= commitment.seq {
            return Err(UserKeyLinkError::SequenceNotAfterCommitment);
        }
        let old_id = user_id_of(old_pk)?;
        let new_id = user_id_of(new_pk)?;
        if self.would_cycle(old_id, new_id) {
            return Ok(false);
        }
        let already = self.keys.get(&old_id).and_then(|s| s.successor.clone());
        if already.is_none() && self.ancestor_hops(old_id) >= MAX_LINEAGE_DEPTH {
            // Keep every lineage within the resolver's walk, so a block on an
            // old key can never fall outside a truncated walk.
            return Ok(false);
        }
        if already.is_none() && !self.predecessors(&new_id).is_empty() {
            // The new key already succeeded a different old key: two humans
            // claiming one key. Record a conflict and do not link.
            let state = self.state_mut(old_id, old_pk);
            state.conflicting_commitment = true;
            return Ok(false);
        }
        let state = self.state_mut(old_id, old_pk);
        if state.revoked_by_next {
            return Ok(false);
        }
        match &state.successor {
            Some(existing) if existing == new_pk => Ok(true),
            Some(_) => {
                state.conflicting_commitment = true;
                Ok(false)
            }
            None => {
                state.successor = Some(new_pk.to_vec());
                self.state_mut(new_id, new_pk);
                Ok(true)
            }
        }
    }

    /// Record a dual-signed planned rotation link.
    ///
    /// Returns true when the link became the old key's successor.
    ///
    /// # Errors
    ///
    /// Refuses an invalid link, a link with no commitment by the old key, a
    /// link to a key other than the committed one, or a full ledger.
    pub fn insert_link(&mut self, link: &UserKeyLink) -> LinkResult<bool> {
        link.verify()?;
        self.record_successor(
            &link.old_public_key,
            &link.new_public_key,
            link.seq,
            StatementKind::Link,
        )
    }

    /// Accept a successor and count it only when it is newly stored, so
    /// replays and refused statements never exhaust the ledger.
    fn record_successor(
        &mut self,
        old_pk: &[u8],
        new_pk: &[u8],
        seq: u64,
        kind: StatementKind,
    ) -> LinkResult<bool> {
        let old_id = user_id_of(old_pk)?;
        let had = self.keys.get(&old_id).and_then(|s| s.successor.clone());
        let count = match kind {
            StatementKind::Link => self.links,
            StatementKind::Recovery => self.recoveries,
        };
        let is_new = had.is_none();
        if is_new && count >= MAX_STATEMENTS_PER_KIND {
            return Err(UserKeyLinkError::LedgerFull);
        }
        let accepted = self.accept_successor(old_pk, new_pk, seq)?;
        if accepted && is_new {
            match kind {
                StatementKind::Link => self.links += 1,
                StatementKind::Recovery => self.recoveries += 1,
            }
        }
        Ok(accepted)
    }

    /// Record a commitment-backed recovery.
    ///
    /// # Errors
    ///
    /// Refuses a recovery whose commitment the ledger does not hold, an
    /// invalid recovery, or a full ledger.
    pub fn insert_recovery(&mut self, recovery: &UserKeyRecovery) -> LinkResult<bool> {
        let commitment = self
            .commitment_for(&recovery.old_public_key)
            .ok_or(UserKeyLinkError::NoCommitment)?
            .clone();
        recovery.verify(&commitment)?;
        self.record_successor(
            &recovery.old_public_key,
            &recovery.new_public_key,
            recovery.seq,
            StatementKind::Recovery,
        )
    }

    /// Record a user-level revocation.
    ///
    /// # Errors
    ///
    /// Refuses an invalid revocation or a full ledger.
    pub fn insert_revocation(&mut self, revocation: &UserKeyRevocation) -> LinkResult<()> {
        let commitment = self.commitment_for(&revocation.user_public_key).cloned();
        let authority = revocation.verify(commitment.as_ref())?;
        let id = user_id_of(&revocation.user_public_key)?;
        let already = self.keys.get(&id).is_some_and(|s| match authority {
            RevocationAuthority::RevokedKey => s.revoked_by_self,
            RevocationAuthority::CommittedNextKey => s.revoked_by_next,
        });
        if already {
            return Ok(());
        }
        if self.revocations >= MAX_STATEMENTS_PER_KIND {
            return Err(UserKeyLinkError::LedgerFull);
        }
        self.revocations += 1;
        let state = self.state_mut(id, &revocation.user_public_key);
        match authority {
            RevocationAuthority::RevokedKey => state.revoked_by_self = true,
            RevocationAuthority::CommittedNextKey => state.revoked_by_next = true,
        }
        Ok(())
    }

    /// Resolve the stance that applies to a presented user public key.
    ///
    /// # Errors
    ///
    /// Refuses a malformed presented key.
    pub fn resolve_stance(
        &self,
        presented_public_key: &[u8],
        stances: &HashMap<UserId, Stance>,
    ) -> LinkResult<ResolvedStance> {
        let presented = user_id_of(presented_public_key)?;

        let mut ancestors: Vec<UserId> = Vec::new();
        let mut conflicted = false;
        let mut truncated = false;
        let mut cursor = presented;
        let mut seen: HashSet<UserId> = HashSet::from([presented]);
        loop {
            let preds = self.predecessors(&cursor);
            if preds.len() > 1 {
                conflicted = true;
            }
            let Some(prev) = preds.first().copied() else {
                break;
            };
            if !seen.insert(prev) || ancestors.len() >= MAX_LINEAGE_DEPTH {
                conflicted = true;
                truncated = true;
                break;
            }
            ancestors.push(prev);
            cursor = prev;
        }
        let root = cursor;

        let mut descendants: Vec<UserId> = Vec::new();
        let mut cursor = presented;
        let mut seen_fwd: HashSet<UserId> = HashSet::from([presented]);
        while let Some(next) = self.successor_of(&cursor) {
            if !seen_fwd.insert(next) || descendants.len() >= MAX_LINEAGE_DEPTH {
                conflicted = true;
                truncated = true;
                break;
            }
            descendants.push(next);
            cursor = next;
        }

        let lineage: Vec<UserId> = ancestors
            .iter()
            .copied()
            .chain(std::iter::once(presented))
            .chain(descendants.iter().copied())
            .collect();
        for id in &lineage {
            if self.keys.get(id).is_some_and(|s| s.conflicting_commitment) {
                conflicted = true;
            }
        }
        for id in &descendants {
            if self.predecessors(id).len() > 1 {
                conflicted = true;
            }
        }

        let retired = self.is_retired(&presented);
        let revoked = self.is_revoked(&presented);

        // A truncated walk may have missed a block, so fail closed.
        let blocked = truncated
            || lineage
                .iter()
                .any(|id| stances.get(id) == Some(&Stance::Block));
        let stance = if blocked {
            Some(Stance::Block)
        } else if revoked {
            None
        } else if conflicted {
            stances.get(&presented).copied()
        } else {
            stances.get(&presented).copied().or_else(|| {
                ancestors
                    .iter()
                    .find_map(|id| stances.get(id).copied())
                    .filter(|s| *s != Stance::Block)
            })
        };

        Ok(ResolvedStance {
            stance,
            retired,
            revoked,
            conflicted,
            root,
        })
    }

    /// Every user id the ledger knows, for diagnostics and tests.
    #[must_use]
    pub fn known_keys(&self) -> BTreeSet<[u8; 32]> {
        self.keys.keys().map(|k| k.0).collect()
    }

    /// Whether the ledger contains no user-key statements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Verified ML-DSA-65 public key recorded for `id`, if known to the ledger.
    #[must_use]
    pub fn public_key_for(&self, id: &UserId) -> Option<&[u8]> {
        self.keys
            .get(id)
            .filter(|s| !s.public_key.is_empty())
            .map(|s| s.public_key.as_slice())
    }

    /// Whether the ledger holds a commitment from `id`.
    #[must_use]
    pub fn has_commitment(&self, id: &UserId) -> bool {
        self.keys.get(id).is_some_and(|s| s.commitment.is_some())
    }

    /// Return the lineage summary for `id` without modifying the ledger.
    #[must_use]
    pub fn lineage(&self, id: &UserId) -> UserKeyLineage {
        let mut ancestors: Vec<UserId> = Vec::new();
        let mut conflicted = false;
        let mut cursor = *id;
        let mut seen: HashSet<UserId> = HashSet::from([*id]);
        loop {
            let preds = self.predecessors(&cursor);
            if preds.len() > 1 {
                conflicted = true;
            }
            let Some(prev) = preds.first().copied() else {
                break;
            };
            if !seen.insert(prev) || ancestors.len() >= MAX_LINEAGE_DEPTH {
                conflicted = true;
                break;
            }
            ancestors.push(prev);
            cursor = prev;
        }
        let root = cursor;

        let mut descendants: Vec<UserId> = Vec::new();
        let mut cursor = *id;
        let mut seen_fwd: HashSet<UserId> = HashSet::from([*id]);
        while let Some(next) = self.successor_of(&cursor) {
            if !seen_fwd.insert(next) || descendants.len() >= MAX_LINEAGE_DEPTH {
                conflicted = true;
                break;
            }
            descendants.push(next);
            cursor = next;
        }

        for member in ancestors
            .iter()
            .copied()
            .chain(std::iter::once(*id))
            .chain(descendants.iter().copied())
        {
            if self
                .keys
                .get(&member)
                .is_some_and(|s| s.conflicting_commitment)
            {
                conflicted = true;
            }
        }
        for member in &descendants {
            if self.predecessors(member).len() > 1 {
                conflicted = true;
            }
        }

        let state = self.keys.get(id);
        let successor = self.successor_of(id);
        let has_commitment = state.is_some_and(|s| s.commitment.is_some());
        let revoked_by_self = state.is_some_and(|s| s.revoked_by_self);
        let revoked_by_next = state.is_some_and(|s| s.revoked_by_next);
        UserKeyLineage {
            user_id: *id,
            root,
            ancestors,
            descendants,
            successor,
            has_commitment,
            retired: successor.is_some(),
            revoked: (revoked_by_self || revoked_by_next) && successor.is_none(),
            revoked_by_self,
            revoked_by_next,
            conflicted,
        }
    }
}

/// Snapshot of a user key's verified lineage in a [`SuccessionLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserKeyLineage {
    pub user_id: UserId,
    pub root: UserId,
    pub ancestors: Vec<UserId>,
    pub descendants: Vec<UserId>,
    pub successor: Option<UserId>,
    pub has_commitment: bool,
    pub retired: bool,
    pub revoked: bool,
    pub revoked_by_self: bool,
    pub revoked_by_next: bool,
    pub conflicted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kp() -> UserKeypair {
        UserKeypair::generate().expect("keygen")
    }

    fn pk(k: &UserKeypair) -> Vec<u8> {
        k.public_key().as_bytes().to_vec()
    }

    fn stances(items: &[(&UserKeypair, Stance)]) -> HashMap<UserId, Stance> {
        items.iter().map(|(k, s)| (k.user_id(), *s)).collect()
    }

    /// O1 commits to O2, then O1 -> O2 by dual-signed link.
    fn planned(o1: &UserKeypair, o2: &UserKeypair, ledger: &mut SuccessionLedger) {
        let c = NextKeyCommitment::issue(o1, &pk(o2), 1, 100).unwrap();
        assert!(ledger.insert_commitment(c).unwrap());
        let link = UserKeyLink::issue(o1, o2, 2, 200).unwrap();
        assert!(ledger.insert_link(&link).unwrap());
    }

    #[test]
    fn issue2478_records_round_trip_and_verify() {
        let (o1, o2) = (kp(), kp());
        let c = NextKeyCommitment::issue(&o1, &pk(&o2), 1, 10).unwrap();
        c.verify().unwrap();
        assert!(c.commits_to(&pk(&o2)));
        assert!(!c.commits_to(&pk(&o1)));
        let link = UserKeyLink::issue(&o1, &o2, 2, 20).unwrap();
        link.verify().unwrap();
        let rec = UserKeyRecovery::issue(&pk(&o1), &o2, &c, 2, 20).unwrap();
        rec.verify(&c).unwrap();
        UserKeyRevocation::issue_self(&o1, 3, 30)
            .unwrap()
            .verify(None)
            .unwrap();
        let rn = UserKeyRevocation::issue_by_committed_next(&o2, &c, 3, 30).unwrap();
        assert_eq!(
            rn.verify(Some(&c)).unwrap(),
            RevocationAuthority::CommittedNextKey
        );
    }

    #[test]
    fn issue2478_canonical_bytes_are_fixed_width_and_domain_separated() {
        let (o1, o2) = (kp(), kp());
        let c = NextKeyCommitment::issue(&o1, &pk(&o2), 1, 10).unwrap();
        assert!(c.signed_bytes().starts_with(NEXT_KEY_COMMIT_DOMAIN));
        assert_eq!(
            c.signed_bytes().len(),
            NEXT_KEY_COMMIT_DOMAIN.len() + USER_PUBLIC_KEY_LEN + 32 + 16
        );
        let link = UserKeyLink::issue(&o1, &o2, 2, 20).unwrap();
        assert!(link.signed_bytes().starts_with(USER_KEY_LINK_DOMAIN));
        assert_eq!(
            link.signed_bytes().len(),
            USER_KEY_LINK_DOMAIN.len() + 2 * USER_PUBLIC_KEY_LEN + 16
        );
        let rec = UserKeyRecovery::issue(&pk(&o1), &o2, &c, 2, 20).unwrap();
        assert!(rec.signed_bytes().starts_with(USER_KEY_RECOVERY_DOMAIN));
        let rv = UserKeyRevocation::issue_self(&o1, 3, 30).unwrap();
        assert!(rv.signed_bytes().starts_with(USER_KEY_REVOKE_DOMAIN));
        // Domains are pairwise distinct and disjoint from existing prefixes.
        let domains: [&[u8]; 5] = [
            NEXT_KEY_COMMIT_DOMAIN,
            USER_KEY_LINK_DOMAIN,
            USER_KEY_RECOVERY_DOMAIN,
            USER_KEY_REVOKE_DOMAIN,
            b"x0x-agent-cert-v1",
        ];
        for (i, a) in domains.iter().enumerate() {
            for b in domains.iter().skip(i + 1) {
                assert!(!a.starts_with(b) && !b.starts_with(a));
            }
        }
    }

    #[test]
    fn issue2478_tampering_and_wrong_signers_are_rejected() {
        let (o1, o2, att) = (kp(), kp(), kp());
        let c = NextKeyCommitment::issue(&o1, &pk(&o2), 1, 10).unwrap();

        let mut bad = c.clone();
        bad.next_key_digest = next_key_digest(&pk(&att));
        assert!(bad.verify().is_err());

        let mut bad = c.clone();
        bad.seq = 9;
        assert!(bad.verify().is_err());

        let mut trunc = c.clone();
        trunc.current_public_key.pop();
        assert!(matches!(
            trunc.verify(),
            Err(UserKeyLinkError::InvalidPublicKey(_))
        ));

        let link = UserKeyLink::issue(&o1, &o2, 2, 20).unwrap();
        let mut one_sided = link.clone();
        one_sided.new_signature = one_sided.old_signature.clone();
        assert!(one_sided.verify().is_err());
        let mut swapped = link.clone();
        std::mem::swap(&mut swapped.old_signature, &mut swapped.new_signature);
        assert!(swapped.verify().is_err());

        // Recovery signed by a key the commitment does not name.
        assert_eq!(
            UserKeyRecovery::issue(&pk(&o1), &att, &c, 2, 20),
            Err(UserKeyLinkError::CommitmentMismatch)
        );
        let mut rec = UserKeyRecovery::issue(&pk(&o1), &o2, &c, 2, 20).unwrap();
        rec.new_signature = link.old_signature.clone();
        assert!(rec.verify(&c).is_err());

        // Recovery bound to a different commitment by the same key.
        let c_other = NextKeyCommitment::issue(&o1, &pk(&o2), 5, 11).unwrap();
        let rec = UserKeyRecovery::issue(&pk(&o1), &o2, &c, 6, 20).unwrap();
        assert_eq!(
            rec.verify(&c_other),
            Err(UserKeyLinkError::CommitmentMismatch)
        );

        // seq must follow the commitment.
        assert_eq!(
            UserKeyRecovery::issue(&pk(&o1), &o2, &c, 1, 20),
            Err(UserKeyLinkError::SequenceNotAfterCommitment)
        );

        // Same key.
        assert_eq!(
            NextKeyCommitment::issue(&o1, &pk(&o1), 1, 1),
            Err(UserKeyLinkError::SameKey)
        );
        assert_eq!(
            UserKeyLink::issue(&o1, &o1, 1, 1),
            Err(UserKeyLinkError::SameKey)
        );

        // Revocation by a key that is not the committed next key.
        assert_eq!(
            UserKeyRevocation::issue_by_committed_next(&att, &c, 3, 30),
            Err(UserKeyLinkError::CommitmentMismatch)
        );
        let mut rv = UserKeyRevocation::issue_self(&o1, 3, 30).unwrap();
        rv.authority = 7;
        assert_eq!(rv.verify(None), Err(UserKeyLinkError::UnknownAuthority));
        let rn = UserKeyRevocation::issue_by_committed_next(&o2, &c, 3, 30).unwrap();
        assert_eq!(rn.verify(None), Err(UserKeyLinkError::NoCommitment));
    }

    #[test]
    fn issue2478_cross_protocol_signature_replay_is_rejected() {
        let (o1, o2) = (kp(), kp());
        // A signature over a link's bytes cannot stand in for a recovery,
        // and a commitment signature cannot stand in for a link.
        let link = UserKeyLink::issue(&o1, &o2, 2, 20).unwrap();
        let c = NextKeyCommitment::issue(&o1, &pk(&o2), 1, 10).unwrap();
        let mut rec = UserKeyRecovery::issue(&pk(&o1), &o2, &c, 2, 20).unwrap();
        rec.new_signature = link.new_signature.clone();
        assert!(rec.verify(&c).is_err());
        let mut l2 = link.clone();
        l2.old_signature = c.signature.clone();
        assert!(l2.verify().is_err());
    }

    #[test]
    fn issue2478_allow_block_and_disclosure_carry_to_new_key() {
        let (o1, o2, o3) = (kp(), kp(), kp());
        let mut ledger = SuccessionLedger::new();
        planned(&o1, &o2, &mut ledger);
        // second rotation O2 -> O3 by recovery (old key lost)
        let c2 = NextKeyCommitment::issue(&o2, &pk(&o3), 1, 300).unwrap();
        ledger.insert_commitment(c2.clone()).unwrap();
        let rec = UserKeyRecovery::issue(&pk(&o2), &o3, &c2, 2, 400).unwrap();
        assert!(ledger.insert_recovery(&rec).unwrap());

        for s in [Stance::Allow, Stance::Block, Stance::Disclose] {
            let map = stances(&[(&o1, s)]);
            let r = ledger.resolve_stance(&pk(&o3), &map).unwrap();
            assert_eq!(r.stance, Some(s));
            assert_eq!(r.root, o1.user_id());
            assert!(!r.conflicted);
            let r2 = ledger.resolve_stance(&pk(&o2), &map).unwrap();
            assert_eq!(r2.stance, Some(s));
            assert!(r2.retired, "O2 has successor O3");
        }
        assert!(ledger.is_retired(&o1.user_id()));
        assert!(!ledger.is_retired(&o3.user_id()));
    }

    #[test]
    fn issue2478_block_anywhere_in_lineage_dominates_allow() {
        let (o1, o2) = (kp(), kp());
        let mut ledger = SuccessionLedger::new();
        planned(&o1, &o2, &mut ledger);
        let map = stances(&[(&o1, Stance::Allow), (&o2, Stance::Block)]);
        assert_eq!(
            ledger.resolve_stance(&pk(&o2), &map).unwrap().stance,
            Some(Stance::Block)
        );
        let map = stances(&[(&o1, Stance::Block), (&o2, Stance::Allow)]);
        assert_eq!(
            ledger.resolve_stance(&pk(&o2), &map).unwrap().stance,
            Some(Stance::Block)
        );
        // Rotation must not launder a block.
        let map = stances(&[(&o1, Stance::Block)]);
        assert_eq!(
            ledger.resolve_stance(&pk(&o2), &map).unwrap().stance,
            Some(Stance::Block)
        );
    }

    #[test]
    fn issue2478_unrelated_key_gets_no_stance() {
        let (o1, o2, other) = (kp(), kp(), kp());
        let mut ledger = SuccessionLedger::new();
        planned(&o1, &o2, &mut ledger);
        let map = stances(&[(&o1, Stance::Allow)]);
        let r = ledger.resolve_stance(&pk(&other), &map).unwrap();
        assert_eq!(r.stance, None);
        assert_eq!(r.root, other.user_id());
    }

    #[test]
    fn issue2478_no_commitment_means_no_successor() {
        let (o1, o2) = (kp(), kp());
        let mut ledger = SuccessionLedger::new();
        let link = UserKeyLink::issue(&o1, &o2, 2, 20).unwrap();
        assert_eq!(
            ledger.insert_link(&link),
            Err(UserKeyLinkError::NoCommitment)
        );
        let map = stances(&[(&o1, Stance::Allow)]);
        assert_eq!(ledger.resolve_stance(&pk(&o2), &map).unwrap().stance, None);
    }

    #[test]
    fn issue2478_thief_dual_signed_link_cannot_take_committed_identity() {
        let (o1, o2, att) = (kp(), kp(), kp());
        let mut ledger = SuccessionLedger::new();
        let c = NextKeyCommitment::issue(&o1, &pk(&o2), 1, 100).unwrap();
        ledger.insert_commitment(c.clone()).unwrap();
        // Thief holds O1 and dual-signs a link to its own key, first.
        let thief = UserKeyLink::issue(&o1, &att, 2, 150).unwrap();
        thief.verify().unwrap();
        assert_eq!(
            ledger.insert_link(&thief),
            Err(UserKeyLinkError::CommitmentMismatch)
        );
        // Owner recovers with the committed offline key.
        let rec = UserKeyRecovery::issue(&pk(&o1), &o2, &c, 3, 200).unwrap();
        assert!(ledger.insert_recovery(&rec).unwrap());

        let allow = stances(&[(&o1, Stance::Allow)]);
        let ra = ledger.resolve_stance(&pk(&att), &allow).unwrap();
        assert_eq!(ra.stance, None, "attacker never inherits an allow");
        let ro = ledger.resolve_stance(&pk(&o2), &allow).unwrap();
        assert_eq!(ro.stance, Some(Stance::Allow));
        assert!(!ro.conflicted);

        let disclose = stances(&[(&o1, Stance::Disclose)]);
        assert_eq!(
            ledger.resolve_stance(&pk(&att), &disclose).unwrap().stance,
            None
        );
    }

    #[test]
    fn issue2478_thief_replacement_commitment_conflicts_and_fails_closed() {
        let (o1, o2, att) = (kp(), kp(), kp());
        let mut ledger = SuccessionLedger::new();
        let honest = NextKeyCommitment::issue(&o1, &pk(&o2), 1, 100).unwrap();
        assert!(ledger.insert_commitment(honest.clone()).unwrap());
        // Thief, holding O1, commits to its own key with a higher seq.
        let forged = NextKeyCommitment::issue(&o1, &pk(&att), 99, 150).unwrap();
        assert!(!ledger.insert_commitment(forged).unwrap());
        let rec = UserKeyRecovery::issue(&pk(&o1), &o2, &honest, 2, 200).unwrap();
        assert!(ledger.insert_recovery(&rec).unwrap());

        let allow = stances(&[(&o1, Stance::Allow)]);
        let r = ledger.resolve_stance(&pk(&o2), &allow).unwrap();
        assert!(r.conflicted);
        assert_eq!(r.stance, None, "allow does not carry across a conflict");
        assert_eq!(
            ledger.resolve_stance(&pk(&att), &allow).unwrap().stance,
            None
        );

        let block = stances(&[(&o1, Stance::Block)]);
        assert_eq!(
            ledger.resolve_stance(&pk(&o2), &block).unwrap().stance,
            Some(Stance::Block),
            "blocks still propagate through a conflict"
        );
    }

    #[test]
    fn issue2478_replayed_commitment_is_idempotent() {
        let (o1, o2) = (kp(), kp());
        let mut ledger = SuccessionLedger::new();
        let c = NextKeyCommitment::issue(&o1, &pk(&o2), 1, 100).unwrap();
        assert!(ledger.insert_commitment(c.clone()).unwrap());
        assert!(ledger.insert_commitment(c).unwrap());
        let link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();
        assert!(ledger.insert_link(&link).unwrap());
        assert!(ledger.insert_link(&link).unwrap());
        let r = ledger
            .resolve_stance(&pk(&o2), &stances(&[(&o1, Stance::Allow)]))
            .unwrap();
        assert!(!r.conflicted);
        assert_eq!(r.stance, Some(Stance::Allow));
    }

    #[test]
    fn issue2478_link_seq_must_follow_commitment() {
        let (o1, o2) = (kp(), kp());
        let mut ledger = SuccessionLedger::new();
        let c = NextKeyCommitment::issue(&o1, &pk(&o2), 5, 100).unwrap();
        ledger.insert_commitment(c).unwrap();
        let link = UserKeyLink::issue(&o1, &o2, 5, 200).unwrap();
        assert_eq!(
            ledger.insert_link(&link),
            Err(UserKeyLinkError::SequenceNotAfterCommitment)
        );
    }

    #[test]
    fn issue2478_self_revocation_does_not_lock_out_committed_next_key() {
        let (o1, o2) = (kp(), kp());
        let mut ledger = SuccessionLedger::new();
        let c = NextKeyCommitment::issue(&o1, &pk(&o2), 1, 100).unwrap();
        ledger.insert_commitment(c.clone()).unwrap();
        // Thief holding O1 revokes it to lock the owner out.
        ledger
            .insert_revocation(&UserKeyRevocation::issue_self(&o1, 2, 150).unwrap())
            .unwrap();
        assert!(ledger.is_revoked(&o1.user_id()));
        let rec = UserKeyRecovery::issue(&pk(&o1), &o2, &c, 3, 200).unwrap();
        assert!(ledger.insert_recovery(&rec).unwrap());
        assert!(!ledger.is_revoked(&o1.user_id()));
        let r = ledger
            .resolve_stance(&pk(&o2), &stances(&[(&o1, Stance::Disclose)]))
            .unwrap();
        assert_eq!(r.stance, Some(Stance::Disclose));
    }

    #[test]
    fn issue2478_revoked_without_successor_drops_allow_keeps_block() {
        let (o1, o2) = (kp(), kp());
        let mut ledger = SuccessionLedger::new();
        planned(&o1, &o2, &mut ledger);
        // O2 committed nothing; O2 revokes itself (or is revoked).
        ledger
            .insert_revocation(&UserKeyRevocation::issue_self(&o2, 1, 500).unwrap())
            .unwrap();
        let r = ledger
            .resolve_stance(&pk(&o2), &stances(&[(&o1, Stance::Allow)]))
            .unwrap();
        assert!(r.revoked);
        assert_eq!(r.stance, None);
        let r = ledger
            .resolve_stance(&pk(&o2), &stances(&[(&o1, Stance::Block)]))
            .unwrap();
        assert_eq!(r.stance, Some(Stance::Block));
    }

    #[test]
    fn issue2478_committed_next_key_revocation_is_final() {
        let (o1, o2) = (kp(), kp());
        let mut ledger = SuccessionLedger::new();
        let c = NextKeyCommitment::issue(&o1, &pk(&o2), 1, 100).unwrap();
        ledger.insert_commitment(c.clone()).unwrap();
        ledger
            .insert_revocation(
                &UserKeyRevocation::issue_by_committed_next(&o2, &c, 2, 150).unwrap(),
            )
            .unwrap();
        let rec = UserKeyRecovery::issue(&pk(&o1), &o2, &c, 3, 200).unwrap();
        assert!(!ledger.insert_recovery(&rec).unwrap());
        assert!(ledger.is_revoked(&o1.user_id()));
    }

    #[test]
    fn issue2478_cycle_is_refused() {
        let (o1, o2) = (kp(), kp());
        let mut ledger = SuccessionLedger::new();
        planned(&o1, &o2, &mut ledger);
        let back = NextKeyCommitment::issue(&o2, &pk(&o1), 1, 300).unwrap();
        ledger.insert_commitment(back).unwrap();
        let link = UserKeyLink::issue(&o2, &o1, 2, 400).unwrap();
        assert!(!ledger.insert_link(&link).unwrap());
        assert!(!ledger.is_retired(&o2.user_id()));
    }

    #[test]
    fn issue2478_statement_after_retirement_is_ignored() {
        let (o1, o2, o3) = (kp(), kp(), kp());
        let mut ledger = SuccessionLedger::new();
        planned(&o1, &o2, &mut ledger);
        // Retired O1 cannot add a commitment afterwards.
        let late = NextKeyCommitment::issue(&o1, &pk(&o3), 9, 900).unwrap();
        // Same digest? No: different next key. It conflicts only if digest differs.
        assert!(!ledger.insert_commitment(late).unwrap());
    }

    #[test]
    fn issue2478_commitment_after_retirement_does_not_conflict_successor() {
        let (o1, o2, att) = (kp(), kp(), kp());
        let mut ledger = SuccessionLedger::new();
        planned(&o1, &o2, &mut ledger);
        // Thief still holding retired O1 publishes a different commitment.
        let late = NextKeyCommitment::issue(&o1, &pk(&att), 9, 900).unwrap();
        assert!(!ledger.insert_commitment(late).unwrap());
        let allow = stances(&[(&o1, Stance::Allow)]);
        let r = ledger.resolve_stance(&pk(&o2), &allow).unwrap();
        assert!(!r.conflicted, "retired key cannot conflict its lineage");
        assert_eq!(r.stance, Some(Stance::Allow));
    }

    #[test]
    fn issue2478_long_rotation_chain_cannot_launder_block() {
        let keys: Vec<UserKeypair> = (0..MAX_LINEAGE_DEPTH + 2).map(|_| kp()).collect();
        let mut ledger = SuccessionLedger::new();
        let mut accepted = 0;
        for pair in keys.windows(2) {
            let c = NextKeyCommitment::issue(&pair[0], &pk(&pair[1]), 1, 100).unwrap();
            assert!(ledger.insert_commitment(c).unwrap());
            let link = UserKeyLink::issue(&pair[0], &pair[1], 2, 200).unwrap();
            if ledger.insert_link(&link).unwrap() {
                accepted += 1;
            }
        }
        assert_eq!(accepted, MAX_LINEAGE_DEPTH);
        let block = stances(&[(&keys[0], Stance::Block)]);
        for k in keys.iter().take(MAX_LINEAGE_DEPTH + 1) {
            assert_eq!(
                ledger.resolve_stance(&pk(k), &block).unwrap().stance,
                Some(Stance::Block)
            );
        }
        let tip = &keys[MAX_LINEAGE_DEPTH];
        assert!(!ledger.is_retired(&tip.user_id()));
    }

    #[test]
    fn issue2478_replays_and_refused_links_do_not_exhaust_ledger() {
        let (o1, o2, att) = (kp(), kp(), kp());
        let mut ledger = SuccessionLedger::new();
        let c = NextKeyCommitment::issue(&o1, &pk(&o2), 1, 100).unwrap();
        assert!(ledger.insert_commitment(c.clone()).unwrap());
        for _ in 0..MAX_STATEMENTS_PER_KIND + 1 {
            assert!(ledger.insert_commitment(c.clone()).unwrap());
        }
        assert_eq!(ledger.commitments, 1);
        let thief = UserKeyLink::issue(&o1, &att, 2, 150).unwrap();
        for _ in 0..MAX_STATEMENTS_PER_KIND + 1 {
            assert_eq!(
                ledger.insert_link(&thief),
                Err(UserKeyLinkError::CommitmentMismatch)
            );
        }
        assert_eq!(ledger.links, 0);
        let link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();
        assert!(ledger.insert_link(&link).unwrap());
        assert!(ledger.insert_link(&link).unwrap());
        assert_eq!(ledger.links, 1);
        let rv = UserKeyRevocation::issue_self(&o2, 3, 300).unwrap();
        ledger.insert_revocation(&rv).unwrap();
        ledger.insert_revocation(&rv).unwrap();
        assert_eq!(ledger.revocations, 1);
    }
}
