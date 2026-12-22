//! Cross-version wire compatibility test pinning `fips204` 0.4.6 → 0.5.2 for ML-DSA-65.
//!
//! Provenance: the fixture in `tests/fixtures/fips204_046_ml_dsa_65.json` was
//! generated under `fips204 0.4.6` by `saorsa-pqc`'s `scripts/gen_fips204_046_vectors`.
//!
//! These tests back the `CHANGELOG.md` claim that ML-DSA-65 key and signature
//! encodings, deterministic seeded keygen/signing, and verification results are
//! unchanged between `fips204 0.4.6` and `fips204 0.5.2`.

use ant_quic::crypto::raw_public_keys::pqc::{verify_with_ml_dsa, MlDsaSignature};
use fips204::ml_dsa_65::{self, PK_LEN, SIG_LEN, SK_LEN};
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::Deserialize;
use x0x_identity::UserKeypair;

const FIXTURE_JSON: &str = include_str!("fixtures/fips204_046_ml_dsa_65.json");

#[derive(Deserialize)]
struct RawVector {
    fips204_version: String,
    parameter_set: String,
    pk_len: usize,
    sk_len: usize,
    sig_len: usize,
    keygen_seed_hex: String,
    sign_seed_hex: String,
    message_utf8: String,
    message_hex: String,
    context_utf8: String,
    context_hex: String,
    pk_hex: String,
    sk_hex: String,
    sig_empty_ctx_hex: String,
    sig_with_ctx_hex: String,
}

struct Vector {
    keygen_seed: [u8; 32],
    sign_seed: [u8; 32],
    message: Vec<u8>,
    context: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    sig_empty_ctx: Vec<u8>,
    sig_with_ctx: Vec<u8>,
}

fn load_raw_vector() -> RawVector {
    serde_json::from_str(FIXTURE_JSON).expect("valid ML-DSA-65 fixture JSON")
}

fn decode_seed(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .expect("valid seed hex")
        .try_into()
        .expect("seed must be 32 bytes")
}

fn load_vector() -> Vector {
    let raw = load_raw_vector();
    Vector {
        keygen_seed: decode_seed(&raw.keygen_seed_hex),
        sign_seed: decode_seed(&raw.sign_seed_hex),
        message: hex::decode(&raw.message_hex).expect("valid message hex"),
        context: hex::decode(&raw.context_hex).expect("valid context hex"),
        pk: hex::decode(&raw.pk_hex).expect("valid pk hex"),
        sk: hex::decode(&raw.sk_hex).expect("valid sk hex"),
        sig_empty_ctx: hex::decode(&raw.sig_empty_ctx_hex).expect("valid sig_empty_ctx hex"),
        sig_with_ctx: hex::decode(&raw.sig_with_ctx_hex).expect("valid sig_with_ctx hex"),
    }
}

fn to_boxed_array<const N: usize>(bytes: &[u8]) -> Box<[u8; N]> {
    bytes
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|v: Box<[u8]>| panic!("expected {N} bytes, got {}", v.len()))
}

#[test]
fn ml_dsa_65_parameter_lengths_match_fips204() {
    assert_eq!(PK_LEN, 1952);
    assert_eq!(SK_LEN, 4032);
    assert_eq!(SIG_LEN, 3309);

    let raw = load_raw_vector();
    assert_eq!(raw.fips204_version, "0.4.6");
    assert_eq!(raw.parameter_set, "ML-DSA-65");
    assert_eq!(raw.pk_len, PK_LEN);
    assert_eq!(raw.sk_len, SK_LEN);
    assert_eq!(raw.sig_len, SIG_LEN);

    let v = load_vector();
    assert_eq!(v.pk.len(), PK_LEN);
    assert_eq!(v.sk.len(), SK_LEN);
    assert_eq!(v.sig_empty_ctx.len(), SIG_LEN);
    assert_eq!(v.sig_with_ctx.len(), SIG_LEN);
    assert_eq!(v.message, raw.message_utf8.as_bytes());
    assert_eq!(v.context, raw.context_utf8.as_bytes());
}

#[test]
fn ml_dsa_65_046_keys_deserialize_and_match_seeded_keygen() {
    let v = load_vector();

    {
        let pk = Box::new(
            ml_dsa_65::PublicKey::try_from_bytes(*to_boxed_array::<PK_LEN>(&v.pk))
                .expect("0.4.6 public key must deserialize under 0.5.2"),
        );
        assert_eq!(pk.into_bytes().as_slice(), v.pk.as_slice());
    }

    {
        let sk = Box::new(
            ml_dsa_65::PrivateKey::try_from_bytes(*to_boxed_array::<SK_LEN>(&v.sk))
                .expect("0.4.6 secret key must deserialize under 0.5.2"),
        );
        assert_eq!(sk.get_public_key().into_bytes().as_slice(), v.pk.as_slice());
        assert_eq!(sk.into_bytes().as_slice(), v.sk.as_slice());
    }

    let (derived_pk, derived_sk) = ml_dsa_65::KG::keygen_from_seed(&v.keygen_seed);
    let derived_pk = Box::new(derived_pk);
    let derived_sk = Box::new(derived_sk);
    assert_eq!(derived_pk.into_bytes().as_slice(), v.pk.as_slice());
    assert_eq!(derived_sk.into_bytes().as_slice(), v.sk.as_slice());
}

#[test]
fn ml_dsa_65_046_signatures_verify_reproduce_and_reject_tampering() {
    let v = load_vector();

    let pk = Box::new(
        ml_dsa_65::PublicKey::try_from_bytes(*to_boxed_array::<PK_LEN>(&v.pk))
            .expect("0.4.6 public key must deserialize under 0.5.2"),
    );
    let sk = Box::new(
        ml_dsa_65::PrivateKey::try_from_bytes(*to_boxed_array::<SK_LEN>(&v.sk))
            .expect("0.4.6 secret key must deserialize under 0.5.2"),
    );
    let sig_empty = to_boxed_array::<SIG_LEN>(&v.sig_empty_ctx);
    let sig_ctx = to_boxed_array::<SIG_LEN>(&v.sig_with_ctx);

    // 0.4.6 signatures verify under 0.5.2 with both empty and non-empty contexts.
    assert!(pk.verify(&v.message, &sig_empty, &[]));
    assert!(pk.verify(&v.message, &sig_ctx, &v.context));

    // Seeded signing under 0.5.2 reproduces the 0.4.6 signature bytes verbatim.
    let repro_empty = Box::new(
        sk.try_sign_with_seed(&v.sign_seed, &v.message, &[])
            .expect("seeded sign with empty context"),
    );
    assert_eq!(repro_empty.as_slice(), v.sig_empty_ctx.as_slice());

    let repro_ctx = Box::new(
        sk.try_sign_with_seed(&v.sign_seed, &v.message, &v.context)
            .expect("seeded sign with context"),
    );
    assert_eq!(repro_ctx.as_slice(), v.sig_with_ctx.as_slice());

    // Tampered signatures must fail verification.
    let mut bad_sig_empty = to_boxed_array::<SIG_LEN>(&v.sig_empty_ctx);
    bad_sig_empty[0] ^= 0x01;
    assert!(!pk.verify(&v.message, &bad_sig_empty, &[]));

    let mut bad_sig_ctx = to_boxed_array::<SIG_LEN>(&v.sig_with_ctx);
    bad_sig_ctx[0] ^= 0x01;
    assert!(!pk.verify(&v.message, &bad_sig_ctx, &v.context));

    // Tampered message must fail verification.
    let mut bad_msg = v.message.clone();
    bad_msg[0] ^= 0x01;
    assert!(!pk.verify(&bad_msg, &sig_empty, &[]));
    assert!(!pk.verify(&bad_msg, &sig_ctx, &v.context));

    // Wrong context must fail verification.
    assert!(!pk.verify(&v.message, &sig_empty, &v.context));
    assert!(!pk.verify(&v.message, &sig_ctx, &[]));
    let mut bad_ctx = v.context.clone();
    bad_ctx[0] ^= 0x01;
    assert!(!pk.verify(&v.message, &sig_ctx, &bad_ctx));
}

#[test]
fn x0x_identity_seeded_user_keypair_and_verify_path_compat() {
    let v = load_vector();

    let derived = UserKeypair::from_seed(&v.keygen_seed).expect("UserKeypair::from_seed");
    let (derived_pk, derived_sk) = derived.to_bytes();
    assert_eq!(derived_pk, v.pk);
    assert_eq!(derived_sk, v.sk);

    let loaded =
        UserKeypair::from_bytes(&v.pk, &v.sk).expect("0.4.6 keypair bytes load into UserKeypair");
    assert_eq!(loaded.user_id(), derived.user_id());
    loaded
        .user_id()
        .verify(loaded.public_key())
        .expect("UserId binds to 0.4.6 public key");

    let sig = MlDsaSignature::from_bytes(&v.sig_empty_ctx)
        .expect("0.4.6 signature loads into MlDsaSignature");
    verify_with_ml_dsa(loaded.public_key(), &v.message, &sig)
        .expect("0.4.6 signature verifies through ant-quic/x0x-identity path");

    let mut bad_sig_bytes = v.sig_empty_ctx.clone();
    bad_sig_bytes[0] ^= 0x01;
    let bad_sig = MlDsaSignature::from_bytes(&bad_sig_bytes)
        .expect("tampered signature still has valid byte length");
    assert!(verify_with_ml_dsa(loaded.public_key(), &v.message, &bad_sig).is_err());

    let mut bad_msg = v.message.clone();
    bad_msg[0] ^= 0x01;
    assert!(verify_with_ml_dsa(loaded.public_key(), &bad_msg, &sig).is_err());
}
