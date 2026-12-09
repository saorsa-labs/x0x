//! Signed local-model catalogue verification.

use x0x_api::ai_catalogue::ModelCatalogue;

use crate::ai::AiError;
use crate::upgrade::signature::{verify_bytes_signature_with_key, RELEASE_SIGNING_KEY};

/// Domain-separation prefix prepended to raw catalogue JSON bytes before signing.
pub const CATALOGUE_SIGNING_DOMAIN: &[u8] = b"x0x-model-catalogue-v1\0";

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai::{builtin_catalogue, DEFAULT_CATALOGUE_JSON};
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
    fn verify_signed_catalogue_accepts_valid_signature() {
        let (pk, sk) = generate_test_keypair();
        let json = DEFAULT_CATALOGUE_JSON.as_bytes();
        let sig = sign_catalogue(&sk, json);

        let verified = verify_signed_catalogue(json, &sig, &pk).unwrap();
        assert_eq!(verified, builtin_catalogue().unwrap());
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
}
