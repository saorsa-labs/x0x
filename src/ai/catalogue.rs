//! Signed local-model catalogue verification and built-in default catalogue.

use x0x_api::ai_catalogue::{CatalogueEntry, MemoryTier, ModelCatalogue};

use crate::ai::AiError;
use crate::upgrade::signature::{verify_bytes_signature_with_key, RELEASE_SIGNING_KEY};

/// Domain-separation prefix prepended to raw catalogue JSON bytes before signing.
pub const CATALOGUE_SIGNING_DOMAIN: &[u8] = b"x0x-model-catalogue-v1\0";

const DEFAULT_CATALOGUE_JSON: &str = include_str!("default-catalogue.json");

/// Build the domain-separated byte sequence signed for a model catalogue.
#[must_use]
pub fn catalogue_signing_payload(json: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(CATALOGUE_SIGNING_DOMAIN.len() + json.len());
    payload.extend_from_slice(CATALOGUE_SIGNING_DOMAIN);
    payload.extend_from_slice(json);
    payload
}

/// Verify an ML-DSA-65 signature over domain-separated catalogue JSON, then parse and validate.
pub fn verify_signed_catalogue(
    json: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<ModelCatalogue, AiError> {
    let payload = catalogue_signing_payload(json);
    verify_bytes_signature_with_key(&payload, signature, public_key)?;
    let catalogue: ModelCatalogue = serde_json::from_slice(json)?;
    catalogue.validate()?;
    Ok(catalogue)
}

/// Verify a signed catalogue against the embedded [`RELEASE_SIGNING_KEY`].
pub fn verify_signed_catalogue_with_release_key(
    json: &[u8],
    signature: &[u8],
) -> Result<ModelCatalogue, AiError> {
    verify_signed_catalogue(json, signature, RELEASE_SIGNING_KEY)
}

/// Return the built-in default catalogue compiled into the binary.
#[must_use]
pub fn builtin_catalogue() -> ModelCatalogue {
    // Fallback returns a schema-0 empty catalogue so `validate()` fails closed if ever corrupted.
    serde_json::from_str(DEFAULT_CATALOGUE_JSON).unwrap_or_else(|_| ModelCatalogue {
        schema: 0,
        issued_at: 0,
        entries: Vec::new(),
    })
}

/// Return the default catalogue entry for the requested memory tier, if present.
#[must_use]
pub fn default_for_tier(catalogue: &ModelCatalogue, tier: MemoryTier) -> Option<&CatalogueEntry> {
    catalogue.entries.iter().find(|entry| entry.tier == tier)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade::signature::sign_with_context;
    use saorsa_pqc::api::sig::ml_dsa_65;
    use x0x_api::ai_catalogue::CatalogueError;

    fn generate_test_keypair() -> (Vec<u8>, Vec<u8>) {
        let dsa = ml_dsa_65();
        let (public_key, secret_key) = dsa.generate_keypair().unwrap();
        (public_key.to_bytes(), secret_key.to_bytes())
    }

    fn sign_catalogue(secret_key: &[u8], json: &[u8]) -> Vec<u8> {
        let payload = catalogue_signing_payload(json);
        sign_with_context(secret_key, &payload).unwrap()
    }

    #[test]
    fn builtin_catalogue_validates_and_has_one_entry_per_tier() {
        let parsed: ModelCatalogue = serde_json::from_str(DEFAULT_CATALOGUE_JSON).unwrap();
        let cat = builtin_catalogue();
        assert_eq!(cat, parsed);
        cat.validate().unwrap();
        assert_eq!(cat.schema, 1);
        assert_eq!(cat.issued_at, 1_796_774_400);
        assert_eq!(cat.entries.len(), 4);

        let expected = [
            (MemoryTier::Gb16, "qwen3.5-9b-q4_k_m"),
            (MemoryTier::Gb32, "qwen3.8-27b-ud-q4_k_m"),
            (MemoryTier::Gb64, "qwen3.6-35b-a3b-ud-q6_k"),
            (MemoryTier::Helper, "qwen3.5-2b-q4_k_m"),
        ];
        for (tier, expected_id) in expected {
            let matching: Vec<_> = cat.entries.iter().filter(|e| e.tier == tier).collect();
            assert_eq!(matching.len(), 1);
            let entry = default_for_tier(&cat, tier).unwrap();
            assert_eq!(entry.id, expected_id);
            assert!(entry.shareable_by_default());
        }
    }

    #[test]
    fn verify_signed_catalogue_accepts_valid_signature() {
        let (pk, sk) = generate_test_keypair();
        let json = DEFAULT_CATALOGUE_JSON.as_bytes();
        let sig = sign_catalogue(&sk, json);

        let verified = verify_signed_catalogue(json, &sig, &pk).unwrap();
        assert_eq!(verified, builtin_catalogue());
    }

    #[test]
    fn verify_signed_catalogue_rejects_tampered_json() {
        let (pk, sk) = generate_test_keypair();
        let json = DEFAULT_CATALOGUE_JSON.as_bytes();
        let sig = sign_catalogue(&sk, json);

        let mut tampered = json.to_vec();
        tampered[0] ^= 0x01;
        assert!(matches!(
            verify_signed_catalogue(&tampered, &sig, &pk),
            Err(AiError::Signature(_))
        ));
    }

    #[test]
    fn verify_signed_catalogue_rejects_tampered_signature() {
        let (pk, sk) = generate_test_keypair();
        let json = DEFAULT_CATALOGUE_JSON.as_bytes();
        let mut sig = sign_catalogue(&sk, json);
        sig[0] ^= 0xff;

        assert!(matches!(
            verify_signed_catalogue(json, &sig, &pk),
            Err(AiError::Signature(_))
        ));
    }

    #[test]
    fn verify_signed_catalogue_rejects_wrong_key() {
        let (_pk1, sk1) = generate_test_keypair();
        let (pk2, _sk2) = generate_test_keypair();
        let json = DEFAULT_CATALOGUE_JSON.as_bytes();
        let sig = sign_catalogue(&sk1, json);

        assert!(matches!(
            verify_signed_catalogue(json, &sig, &pk2),
            Err(AiError::Signature(_))
        ));
    }

    #[test]
    fn verify_signed_catalogue_rejects_signature_without_domain_prefix() {
        let (pk, sk) = generate_test_keypair();
        let json = DEFAULT_CATALOGUE_JSON.as_bytes();
        let raw_sig = sign_with_context(&sk, json).unwrap();

        assert!(matches!(
            verify_signed_catalogue(json, &raw_sig, &pk),
            Err(AiError::Signature(_))
        ));
    }

    #[test]
    fn verify_signed_catalogue_rejects_signed_but_invalid_catalogue() {
        let (pk, sk) = generate_test_keypair();
        let invalid_json = br#"{"schema":1,"issued_at":1796774400,"entries":[]}"#;
        let sig = sign_catalogue(&sk, invalid_json);

        assert!(matches!(
            verify_signed_catalogue(invalid_json, &sig, &pk),
            Err(AiError::Catalogue(CatalogueError::EmptyEntries))
        ));
    }

    #[test]
    fn verify_signed_catalogue_with_release_key_rejects_other_key() {
        let (_pk, sk) = generate_test_keypair();
        let json = DEFAULT_CATALOGUE_JSON.as_bytes();
        let sig = sign_catalogue(&sk, json);

        assert!(matches!(
            verify_signed_catalogue_with_release_key(json, &sig),
            Err(AiError::Signature(_))
        ));
    }

    #[test]
    fn default_for_tier_returns_none_when_tier_absent() {
        let mut cat = builtin_catalogue();
        cat.entries.retain(|e| e.tier != MemoryTier::Helper);
        assert!(default_for_tier(&cat, MemoryTier::Helper).is_none());
        assert!(default_for_tier(&cat, MemoryTier::Gb16).is_some());
    }
}
