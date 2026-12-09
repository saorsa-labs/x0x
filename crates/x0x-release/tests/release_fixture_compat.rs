use x0x_release::manifest::{decode_signed_manifest, encode_signed_manifest, ReleaseManifest};
use x0x_release::signature::{
    verify_bytes_signature_with_key, verify_manifest_signature, SignatureError,
};

const MAIN_MANIFEST: &[u8] = include_bytes!("fixtures/main-test-key/release-manifest.json");
const MAIN_SIGNATURE: &[u8] = include_bytes!("fixtures/main-test-key/release-manifest.json.sig");
const MAIN_PUBLIC_KEY: &[u8] = include_bytes!("fixtures/main-test-key/test-signing-public-key.bin");
const PRODUCTION_MANIFEST: &[u8] = include_bytes!("fixtures/v0.46.3/release-manifest.json");
const PRODUCTION_SIGNATURE: &[u8] = include_bytes!("fixtures/v0.46.3/release-manifest.json.sig");

#[test]
fn main_signed_fixture_verifies_under_its_key() {
    verify_bytes_signature_with_key(MAIN_MANIFEST, MAIN_SIGNATURE, MAIN_PUBLIC_KEY)
        .expect("fixture signed by the pre-split main build");
    let manifest: ReleaseManifest = serde_json::from_slice(MAIN_MANIFEST).unwrap();
    assert_eq!(manifest.version, "0.62.1");
    assert_eq!(manifest.channel, "stable");
}

#[test]
fn tampered_main_fixture_fails_with_main_error_text() {
    let mut tampered = MAIN_MANIFEST.to_vec();
    tampered.push(b' ');
    let error = verify_bytes_signature_with_key(&tampered, MAIN_SIGNATURE, MAIN_PUBLIC_KEY)
        .expect_err("tampered bytes must not verify");
    assert!(matches!(error, SignatureError::SignatureMismatch));
    assert_eq!(error.to_string(), "signature is invalid for this binary");
}

#[test]
fn main_fixture_round_trips_the_gossip_wire_format() {
    let payload = encode_signed_manifest(MAIN_MANIFEST, MAIN_SIGNATURE);
    let (json, signature) = decode_signed_manifest(&payload).unwrap();
    assert_eq!(json, MAIN_MANIFEST);
    assert_eq!(signature, MAIN_SIGNATURE);
    verify_bytes_signature_with_key(json, signature, MAIN_PUBLIC_KEY).unwrap();
}

#[test]
fn compiled_trust_root_matches_the_build_feature() {
    let production = verify_manifest_signature(PRODUCTION_MANIFEST, PRODUCTION_SIGNATURE);
    let fixture = verify_manifest_signature(MAIN_MANIFEST, MAIN_SIGNATURE);
    if cfg!(feature = "upgrade-test-signing") {
        assert_eq!(
            production.unwrap_err().to_string(),
            "signature is invalid for this binary"
        );
        if x0x_release::signature::RELEASE_SIGNING_KEY.as_slice() == MAIN_PUBLIC_KEY {
            fixture.expect("fixture key embedded through X0X_UPGRADE_TEST_PUBLIC_KEY");
        }
    } else {
        production.expect("production v0.46.3 manifest verifies under the release key");
        assert_eq!(
            fixture.unwrap_err().to_string(),
            "signature is invalid for this binary"
        );
    }
}
