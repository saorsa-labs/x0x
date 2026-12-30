//! The `supersedes` link of a renewal grant (XX-312 G3).
//!
//! A renewal can name the grant it renews. The link is information for the
//! owner and the grantee only: the old grant is not changed, stays valid to
//! its own expiry, and is revoked on its own.
//!
//! [`ShareGrant`] is strict positional bincode with an owner signature over
//! fixed fields, so a new field would make every older peer refuse the grant.
//! The link is therefore a separate owner-signed section around the unchanged
//! v1 grant, in a new typed DM: `x0x-sharegrant-v3\0` ‖ bincode of the grant,
//! the optional ADR 0079 names section, and the link. Its signature covers
//! the SHA-256 of the grant's signed bytes, so a link cannot be moved to
//! another grant.
//!
//! Senders use v3 only toward a recipient whose verified advert sets
//! [`crate::dm::CapabilityRegistry::SHARE_GRANT_SUPERSEDES_V1`]. Any other
//! recipient gets the same grant as v1 or v2, without the link. A grant with
//! no link is always sent as v1 or v2.

use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaPublicKey, MlDsaSignature,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::names::{ShareGrantV2, SignedGrantNames, MAX_SHARE_GRANT_V2_BYTES};
use super::{strict_decode, ShareGrant, ShareGrantError};
use crate::identity::UserKeypair;

/// Versioned, NUL-terminated DM prefix of a v3 share-grant delivery.
pub const SHARE_GRANT_V3_DM_PREFIX: &[u8] = b"x0x-sharegrant-v3\0";

/// Domain separation for the link signature.
const SUPERSEDES_SIG_DOMAIN: &[u8] = b"x0x-sharegrant-supersedes-v1";

/// File of the links, next to [`super::SHARE_GRANT_STORE_FILE`]. A separate
/// file, because an older daemon refuses a grant store whose format changed
/// and would then honour no grant at all after a rollback.
pub const SHARE_GRANT_LINKS_FILE: &str = "share-grant-links.bin";

/// Magic of [`SHARE_GRANT_LINKS_FILE`].
pub(super) const LINKS_MAGIC: &[u8; 4] = b"X0SL";

/// An owner-signed statement that a grant renews the grant `grant_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSupersedes {
    /// The renewed (older) grant.
    pub grant_id: [u8; 32],
    /// ML-DSA-65 signature by the grant's owner over
    /// [`supersedes_signed_bytes`].
    pub signature: Vec<u8>,
}

/// The bytes the link signature covers:
/// `"x0x-sharegrant-supersedes-v1" ‖ SHA-256(grant.signed_bytes()) ‖ id`.
#[must_use]
pub fn supersedes_signed_bytes(grant: &ShareGrant, superseded: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SUPERSEDES_SIG_DOMAIN.len() + 64);
    out.extend_from_slice(SUPERSEDES_SIG_DOMAIN);
    out.extend_from_slice(&Sha256::digest(grant.signed_bytes()));
    out.extend_from_slice(superseded);
    out
}

impl SignedSupersedes {
    /// Sign that `grant` renews `superseded`.
    ///
    /// # Errors
    /// [`ShareGrantError::Invalid`] when `owner_key` is not the grant's owner
    /// or the grant names itself; [`ShareGrantError::BadSignature`] when
    /// signing fails.
    pub fn sign(
        owner_key: &UserKeypair,
        grant: &ShareGrant,
        superseded: [u8; 32],
    ) -> Result<Self, ShareGrantError> {
        if owner_key.user_id() != grant.owner {
            return Err(ShareGrantError::Invalid(
                "supersedes must be signed by the grant's owner key".into(),
            ));
        }
        refuse_self_link(grant, &superseded)?;
        let signature = sign_with_ml_dsa(
            owner_key.secret_key(),
            &supersedes_signed_bytes(grant, &superseded),
        )
        .map_err(|e| ShareGrantError::BadSignature(format!("supersedes signing failed: {e:?}")))?;
        Ok(Self {
            grant_id: superseded,
            signature: signature.as_bytes().to_vec(),
        })
    }

    /// Check the link against `grant`, whose own signature the caller
    /// verifies separately.
    ///
    /// # Errors
    /// [`ShareGrantError::Invalid`] or [`ShareGrantError::BadSignature`].
    pub fn verify(&self, grant: &ShareGrant) -> Result<(), ShareGrantError> {
        refuse_self_link(grant, &self.grant_id)?;
        let key = MlDsaPublicKey::from_bytes(&grant.owner_public_key)
            .map_err(|_| ShareGrantError::BadSignature("invalid owner public key".into()))?;
        let signature = MlDsaSignature::from_bytes(&self.signature).map_err(|e| {
            ShareGrantError::BadSignature(format!("supersedes signature format: {e:?}"))
        })?;
        verify_with_ml_dsa(
            &key,
            &supersedes_signed_bytes(grant, &self.grant_id),
            &signature,
        )
        .map_err(|e| ShareGrantError::BadSignature(format!("supersedes signature: {e:?}")))
    }
}

fn refuse_self_link(grant: &ShareGrant, superseded: &[u8; 32]) -> Result<(), ShareGrantError> {
    if grant.grant_id == *superseded {
        return Err(ShareGrantError::Invalid(
            "supersedes: a grant cannot supersede itself".into(),
        ));
    }
    Ok(())
}

/// The link rule: a renewal has the issuer and the grantee of the grant it
/// supersedes.
///
/// # Errors
/// [`ShareGrantError::Invalid`] naming the mismatch.
pub fn check_supersedes(
    grant: &ShareGrant,
    superseded: &ShareGrant,
) -> Result<(), ShareGrantError> {
    refuse_self_link(grant, &superseded.grant_id)?;
    if grant.owner != superseded.owner {
        return Err(ShareGrantError::Invalid(
            "supersedes: the named grant has another issuer".into(),
        ));
    }
    if grant.grantee != superseded.grantee {
        return Err(ShareGrantError::Invalid(
            "supersedes: the named grant has another grantee".into(),
        ));
    }
    Ok(())
}

/// A v3 share-grant delivery: the unchanged v1 grant, the optional names
/// section of a v2 delivery, and the link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareGrantV3 {
    /// The unchanged v1 grant with its v1 signature.
    pub grant: ShareGrant,
    /// The ADR 0079 names section, for a grantee-side recipient.
    pub names: Option<SignedGrantNames>,
    /// The link to the renewed grant.
    pub supersedes: SignedSupersedes,
}

impl ShareGrantV3 {
    /// Verify the grant, the names section if there is one, and the link.
    ///
    /// # Errors
    /// [`ShareGrantError::Invalid`] or [`ShareGrantError::BadSignature`].
    pub fn verify(&self) -> Result<(), ShareGrantError> {
        match &self.names {
            Some(names) => {
                ShareGrantV2::from_parts(self.grant.clone(), names.clone()).verify()?;
            }
            None => self.grant.verify()?,
        }
        self.supersedes.verify(&self.grant)
    }

    /// Typed DM payload: `SHARE_GRANT_V3_DM_PREFIX ‖ bincode(envelope)`.
    ///
    /// # Errors
    /// [`ShareGrantError::Malformed`] on encode failure.
    pub fn to_dm_payload(&self) -> Result<Vec<u8>, ShareGrantError> {
        let body = bincode::serialize(self)
            .map_err(|e| ShareGrantError::Malformed(format!("encode: {e}")))?;
        Ok([SHARE_GRANT_V3_DM_PREFIX, &body].concat())
    }

    /// Strictly decode a typed DM payload (prefix, size bound, canonical
    /// body). Verification is separate ([`Self::verify`]).
    ///
    /// # Errors
    /// [`ShareGrantError::Malformed`].
    pub fn from_dm_payload(payload: &[u8]) -> Result<Self, ShareGrantError> {
        Self::decode(payload, |e| {
            crate::wire_compat::classify_bincode("ShareGrantV3", e).to_string()
        })
    }

    /// [`Self::from_dm_payload`] without the `wire_compat` unknown-variant
    /// count, for classifiers that probe user text.
    ///
    /// # Errors
    /// [`ShareGrantError::Malformed`].
    pub fn from_dm_payload_quiet(payload: &[u8]) -> Result<Self, ShareGrantError> {
        Self::decode(payload, |e| e.to_string())
    }

    fn decode(
        payload: &[u8],
        describe: impl Fn(&bincode::Error) -> String,
    ) -> Result<Self, ShareGrantError> {
        let malformed = ShareGrantError::Malformed;
        let body = payload
            .strip_prefix(SHARE_GRANT_V3_DM_PREFIX)
            .ok_or_else(|| malformed("missing v3 prefix".into()))?;
        // The link adds one signature to a v2 envelope of at most ~22 KiB,
        // so the v2 bound still holds.
        if body.len() > MAX_SHARE_GRANT_V2_BYTES {
            return Err(malformed("oversized".into()));
        }
        let envelope: Self = strict_decode(body, MAX_SHARE_GRANT_V2_BYTES as u64)
            .map_err(|e| malformed(format!("decode: {}", describe(&e))))?;
        let canonical =
            bincode::serialize(&envelope).map_err(|e| malformed(format!("re-encode: {e}")))?;
        if canonical != body {
            return Err(malformed("non-canonical encoding".into()));
        }
        Ok(envelope)
    }
}

#[cfg(test)]
mod tests;
