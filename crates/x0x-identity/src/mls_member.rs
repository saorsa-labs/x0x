//! Permissive TreeKEM MLS member preparation over `saorsa-mls`.

use crate::identity::AgentId;
use saorsa_mls::{CipherSuite, MemberIdentity};
use serde::Serialize;
use thiserror::Error;

/// Error returned during MLS member identity derivation or key-package encoding.
#[derive(Debug, Error)]
pub enum MlsMemberError {
    /// Member identity generation or handling failed.
    #[error("MLS identity error: {0}")]
    Identity(String),

    /// Postcard encoding of the key package failed.
    #[error("MLS operation failed: {0}")]
    Encode(String),
}

/// Result type for MLS member preparation.
pub type Result<T> = std::result::Result<T, MlsMemberError>;

/// Cipher suite used for all x0x TreeKEM groups: ML-KEM-768 + ML-DSA-65 +
/// ChaCha20-Poly1305 (saorsa-mls SPEC-2 default, `0x0B01`).
#[must_use]
pub fn suite() -> CipherSuite {
    CipherSuite::default()
}

/// Derive the per-group saorsa-mls `MemberId` (16 bytes) from the identity `seed`.
#[must_use]
pub fn member_id_from_seed(seed: &[u8; 32]) -> saorsa_mls::MemberId {
    let mut hasher = blake3::Hasher::new_derive_key("x0x treekem member-id v1");
    hasher.update(seed);
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    saorsa_mls::MemberId::from_bytes(bytes)
}

/// Deterministically derive a `MemberIdentity` from a per-group `seed`.
pub fn identity_from_seed(seed: &[u8; 32]) -> Result<MemberIdentity> {
    let member_id = member_id_from_seed(seed);
    MemberIdentity::from_seed(member_id, suite(), seed)
        .map_err(|e| MlsMemberError::Identity(format!("from_seed: {e}")))
}

fn encode<T: Serialize>(value: &T, what: &str) -> Result<Vec<u8>> {
    postcard::to_stdvec(value).map_err(|e| MlsMemberError::Encode(format!("encode {what}: {e}")))
}

/// A member's freshly-minted identity plus the public key package to hand to an
/// inviter.
///
/// Carries the agent's KEM/signing **secret** key material in memory; never
/// serialize this to disk in the clear.
pub struct PreparedMember {
    agent: AgentId,
    identity: MemberIdentity,
    key_package_bytes: Vec<u8>,
}

impl PreparedMember {
    /// The serialized public `KeyPackage` to publish / hand to the inviter.
    #[must_use]
    pub fn key_package_bytes(&self) -> &[u8] {
        &self.key_package_bytes
    }

    /// The agent this prepared identity belongs to.
    #[must_use]
    pub fn agent(&self) -> &AgentId {
        &self.agent
    }

    /// Consume this prepared member into its owning agent id and `saorsa-mls`
    /// `MemberIdentity` for joining from a `Welcome`.
    #[must_use]
    pub fn into_parts(self) -> (AgentId, MemberIdentity) {
        (self.agent, self.identity)
    }
}

impl std::fmt::Debug for PreparedMember {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedMember")
            .field("agent", &self.agent)
            .field(
                "key_package_bytes",
                &format!("{} bytes", self.key_package_bytes.len()),
            )
            .finish_non_exhaustive()
    }
}

/// Derive `agent`'s member identity + public key package (from `seed`) to be
/// handed to a group member.
///
/// # Errors
/// Returns [`MlsMemberError`] if identity derivation or key-package encoding fails.
pub fn prepare_member(agent: AgentId, seed: &[u8; 32]) -> Result<PreparedMember> {
    let identity = identity_from_seed(seed)?;
    let key_package_bytes = encode(&identity.key_package, "key package")?;
    Ok(PreparedMember {
        agent,
        identity,
        key_package_bytes,
    })
}
