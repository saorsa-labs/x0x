use ant_quic::crypto::raw_public_keys::pqc::{verify_with_ml_dsa, MlDsaSignature};
use serde::Deserialize;
use std::path::PathBuf;
use x0x_identity::identity::UserKeypair;
use x0x_identity::rider::{rider_delegation_v2_bytes, sign_rider_delegation_v2};
use x0x_identity::storage::{
    deserialize_agent_keypair, deserialize_agent_keypair_with_expiry, deserialize_machine_keypair,
    deserialize_machine_keypair_with_expiry, deserialize_user_keypair, serialize_agent_keypair,
    serialize_agent_keypair_with_expiry, serialize_machine_keypair,
    serialize_machine_keypair_with_expiry, serialize_user_keypair,
};

#[derive(Deserialize)]
struct RiderV2Fixture {
    daemon_agent_id: String,
    groups: Vec<String>,
    token_scopes: Vec<String>,
    family_id: u64,
    prev_token_id: u64,
    refresh_seq: u64,
    not_after: u64,
    payload_b64: String,
    signature_hex: String,
    signature_deterministic: bool,
}

#[derive(Deserialize)]
struct Expected {
    machine_id: String,
    machine_not_after: u64,
    agent_id: String,
    agent_not_after: u64,
    user_seed_hex: String,
    user_id: String,
    rider_v2: RiderV2Fixture,
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v0621")
}

fn load_expected() -> Expected {
    let raw = std::fs::read_to_string(fixture_dir().join("expected.json")).unwrap();
    serde_json::from_str(&raw).unwrap()
}

#[test]
fn v0621_machine_key_v1_and_v2_roundtrip_byte_for_byte() {
    let expected = load_expected();
    let v1_bytes = std::fs::read(fixture_dir().join("machine.key")).unwrap();
    let kp = deserialize_machine_keypair(&v1_bytes).unwrap();
    assert_eq!(hex::encode(kp.machine_id().as_bytes()), expected.machine_id);
    assert_eq!(serialize_machine_keypair(&kp).unwrap(), v1_bytes);

    let (kp_v1, expiry_v1) = deserialize_machine_keypair_with_expiry(&v1_bytes).unwrap();
    assert_eq!(kp_v1.machine_id(), kp.machine_id());
    assert_eq!(expiry_v1, None);

    let v2_bytes = std::fs::read(fixture_dir().join("machine_v2.key")).unwrap();
    let (kp_v2, expiry_v2) = deserialize_machine_keypair_with_expiry(&v2_bytes).unwrap();
    assert_eq!(kp_v2.machine_id(), kp.machine_id());
    assert_eq!(expiry_v2, Some(expected.machine_not_after));
    assert_eq!(
        serialize_machine_keypair_with_expiry(&kp_v2, expiry_v2).unwrap(),
        v2_bytes
    );
}

#[test]
fn v0621_agent_key_v1_and_v2_roundtrip_byte_for_byte() {
    let expected = load_expected();
    let v1_bytes = std::fs::read(fixture_dir().join("agent.key")).unwrap();
    let kp = deserialize_agent_keypair(&v1_bytes).unwrap();
    assert_eq!(hex::encode(kp.agent_id().as_bytes()), expected.agent_id);
    assert_eq!(serialize_agent_keypair(&kp).unwrap(), v1_bytes);

    let (kp_v1, expiry_v1) = deserialize_agent_keypair_with_expiry(&v1_bytes).unwrap();
    assert_eq!(kp_v1.agent_id(), kp.agent_id());
    assert_eq!(expiry_v1, None);

    let v2_bytes = std::fs::read(fixture_dir().join("agent_v2.key")).unwrap();
    let (kp_v2, expiry_v2) = deserialize_agent_keypair_with_expiry(&v2_bytes).unwrap();
    assert_eq!(kp_v2.agent_id(), kp.agent_id());
    assert_eq!(expiry_v2, Some(expected.agent_not_after));
    assert_eq!(
        serialize_agent_keypair_with_expiry(&kp_v2, expiry_v2).unwrap(),
        v2_bytes
    );
}

#[test]
fn v0621_user_key_and_seeded_derivation_roundtrip_byte_for_byte() {
    let expected = load_expected();
    let v1_bytes = std::fs::read(fixture_dir().join("user.key")).unwrap();
    let kp = deserialize_user_keypair(&v1_bytes).unwrap();
    assert_eq!(hex::encode(kp.user_id().as_bytes()), expected.user_id);
    assert_eq!(serialize_user_keypair(&kp).unwrap(), v1_bytes);

    let seed_vec = hex::decode(&expected.user_seed_hex).unwrap();
    let seed: [u8; 32] = seed_vec.try_into().unwrap();
    let derived = UserKeypair::from_seed(&seed).unwrap();
    assert_eq!(derived.user_id(), kp.user_id());
    assert_eq!(serialize_user_keypair(&derived).unwrap(), v1_bytes);
}

#[test]
fn v0621_rider_delegation_v2_bytes_and_signature_compat() {
    let expected = load_expected();
    let r = &expected.rider_v2;
    let agent_bytes = std::fs::read(fixture_dir().join("agent.key")).unwrap();
    let sub_kp = deserialize_agent_keypair(&agent_bytes).unwrap();
    let expected_payload =
        std::fs::read(fixture_dir().join("rider_delegation_v2.payload")).unwrap();

    let payload = rider_delegation_v2_bytes(
        &expected.agent_id,
        &r.daemon_agent_id,
        &r.groups,
        &r.token_scopes,
        r.family_id,
        r.prev_token_id,
        r.refresh_seq,
        r.not_after,
    );
    assert_eq!(payload, expected_payload);

    let old_sig_bytes = hex::decode(&r.signature_hex).unwrap();
    let old_sig = MlDsaSignature::from_bytes(&old_sig_bytes).unwrap();
    verify_with_ml_dsa(sub_kp.public_key(), &payload, &old_sig).unwrap();

    let (payload_b64, sig_hex) = sign_rider_delegation_v2(
        &sub_kp,
        &r.daemon_agent_id,
        &r.groups,
        &r.token_scopes,
        r.family_id,
        r.prev_token_id,
        r.refresh_seq,
        r.not_after,
    )
    .unwrap();
    assert_eq!(payload_b64, r.payload_b64);
    if r.signature_deterministic {
        assert_eq!(sig_hex, r.signature_hex);
    }
    let new_sig_bytes = hex::decode(&sig_hex).unwrap();
    let new_sig = MlDsaSignature::from_bytes(&new_sig_bytes).unwrap();
    verify_with_ml_dsa(sub_kp.public_key(), &expected_payload, &new_sig).unwrap();
}
