#![cfg(test)]
//! #2472: the `UserTrust` kind (0x08), SyncV1 protocol 6, its record shape
//! rules, the future-time bound, persistence in `user_trust_records.json`,
//! the index projection and the local mint.

use super::tests::{clock, machine, names_value, owner_kp};
use super::*;
use crate::user_trust::{user_trust_key, user_trust_version, UserTrustState};

const OWNER_SEED: u8 = 7;

fn human(tag: u16) -> [u8; 32] {
    let mut id = [0x5au8; 32];
    id[..2].copy_from_slice(&tag.to_le_bytes());
    id
}

fn allowed(user_id: [u8; 32], label: Option<&str>, t: u64) -> UserTrustState {
    UserTrustState::Allowed {
        user_id,
        label: label.map(str::to_string),
        allowed_at_ms: t,
    }
}

fn blocked(user_id: [u8; 32], t: u64) -> UserTrustState {
    UserTrustState::Blocked {
        user_id,
        label: None,
        blocked_at_ms: t,
    }
}

fn removed(user_id: [u8; 32], t: u64) -> UserTrustState {
    UserTrustState::Removed {
        user_id,
        deleted_at_ms: t,
    }
}

fn trust_record_with(
    owner: &UserKeypair,
    key: &str,
    state: UserTrustState,
    version: u64,
) -> VersionedRecord {
    VersionedRecord::sign(
        SyncKind::UserTrust,
        key,
        &SyncValue::UserTrust { state },
        RecordClock {
            version,
            signed_at_ms: 1,
            writer_machine: machine(1).0,
        },
        owner,
    )
    .expect("sign")
}

fn trust_record(owner: &UserKeypair, state: UserTrustState) -> VersionedRecord {
    let version = user_trust_version(&state).expect("version fits");
    trust_record_with(owner, &user_trust_key(&state.user_id()), state, version)
}

fn names_record(owner: &UserKeypair) -> VersionedRecord {
    VersionedRecord::sign(
        SyncKind::MachineNames,
        &hex::encode(machine(2).0),
        &names_value("n"),
        clock(1, 1, 1),
        owner,
    )
    .expect("sign")
}

#[test]
fn kind_0x08_and_value_go_last_and_round_trip() {
    assert_eq!(SyncKind::UserTrust.as_u8(), 0x08);
    assert_eq!(crate::user_trust::USER_TRUST_KIND_BYTE, 0x08);
    assert_eq!(SyncKind::from_u8(0x08), Some(SyncKind::UserTrust));
    assert_eq!(SyncKind::from_u8(0x09), None);
    assert_eq!(SyncKind::ALL.len(), 8);
    assert_eq!(SyncKind::ALL[7], SyncKind::UserTrust);
    // serde encodes the variant index: the new kinds are appended.
    assert_eq!(
        bincode::serialize(&SyncKind::HarnessDirectory).expect("encode"),
        6u32.to_le_bytes()
    );
    assert_eq!(
        bincode::serialize(&SyncKind::UserTrust).expect("encode"),
        7u32.to_le_bytes()
    );
    let owner = owner_kp(OWNER_SEED);
    for state in [
        allowed(human(1), Some("Ben"), 1_000),
        blocked(human(2), 1_000),
        removed(human(3), 1_000),
    ] {
        let value = SyncValue::UserTrust {
            state: state.clone(),
        };
        assert_eq!(value.kind(), SyncKind::UserTrust);
        assert_eq!(
            bincode::serialize(&value).expect("encode")[..4],
            7u32.to_le_bytes()
        );
        let record = trust_record(&owner, state);
        let bytes = bincode::serialize(&record).expect("encode");
        let back: VersionedRecord = bincode::deserialize(&bytes).expect("decode");
        assert_eq!(back, record);
        back.verify_owner(&owner.user_id()).expect("verifies");
        assert_eq!(record.kind.records_file(), "user_trust_records.json");
    }
}

#[test]
fn protocol_6_carries_user_trust_and_a_v5_session_does_not() {
    assert_eq!(SYNC_PROTOCOL_VERSION, 6);
    assert_eq!(USER_TRUST_PROTOCOL_VERSION, 6);
    assert_eq!(MIN_SYNC_PROTOCOL_VERSION, 2);
    // A v6 node and a v5 node negotiate 5.
    assert_eq!(negotiated_protocol(6, 5), Some(5));
    assert_eq!(negotiated_protocol(5, 6), Some(5));
    assert_eq!(negotiated_protocol(6, 6), Some(6));
    for version in 2..=5 {
        assert!(
            !SyncKind::UserTrust.carried_at(version),
            "protocol {version} must not carry kind 0x08"
        );
    }
    assert!(SyncKind::UserTrust.carried_at(6));
    // Older kinds keep their carriage.
    assert!(SyncKind::HarnessDirectory.carried_at(5));
    assert!(SyncKind::OwnerProfile.carried_at(2));
}

#[test]
fn shape_checks_refuse_bad_key_mismatch_label_and_version() {
    let owner = owner_kp(OWNER_SEED);
    let u = human(1);
    trust_record(&owner, allowed(u, None, 5))
        .verify()
        .expect("well-formed record verifies");

    // Uppercase key.
    let upper = trust_record_with(
        &owner,
        &user_trust_key(&u).to_uppercase(),
        allowed(u, None, 5),
        15,
    );
    assert!(matches!(upper.verify(), Err(SyncError::MalformedFrame(_))));
    // Key names another human than the value.
    let other = trust_record_with(&owner, &user_trust_key(&human(2)), allowed(u, None, 5), 15);
    assert!(matches!(other.verify(), Err(SyncError::MalformedFrame(_))));
    // Version does not follow 3*t_ms + rank.
    let bad_version = trust_record_with(&owner, &user_trust_key(&u), allowed(u, None, 5), 16);
    assert!(matches!(
        bad_version.verify(),
        Err(SyncError::MalformedFrame(_))
    ));
    // Label with a control character, and a label over 128 bytes.
    for label in ["a\nb".to_string(), "x".repeat(129)] {
        let bad_label = trust_record(&owner, allowed(u, Some(&label), 5));
        assert!(matches!(
            bad_label.verify(),
            Err(SyncError::MalformedFrame(_))
        ));
    }
    // Kind tag and value must agree.
    let mut mismatch = trust_record(&owner, allowed(u, None, 5));
    mismatch.kind = SyncKind::HarnessDirectory;
    assert_eq!(mismatch.verify(), Err(SyncError::KindMismatch));
}

#[test]
fn a_record_naming_the_owner_is_refused_by_verify_owner() {
    let owner = owner_kp(OWNER_SEED);
    let own = owner.user_id().0;
    let record = trust_record(&owner, blocked(own, 5));
    // The shape is fine without the owner...
    record.verify().expect("owner-independent shape");
    // ...but the owner cannot block itself.
    assert!(matches!(
        record.verify_owner(&owner.user_id()),
        Err(SyncError::MalformedFrame(_))
    ));
    trust_record(&owner, blocked(human(9), 5))
        .verify_owner(&owner.user_id())
        .expect("another human verifies");
}

#[tokio::test]
async fn commit_refuses_self_trust_and_skips_future_records_without_error() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let store = OwnerSyncStore::load(dir.path()).await.expect("store");
    let owner = owner_kp(OWNER_SEED);
    let owner_id = owner.user_id();
    let now = now_unix_ms();
    let bound = crate::user_trust::USER_TRUST_FUTURE_BOUND_MS;

    let outcome = store
        .commit_batch(
            vec![
                trust_record(&owner, allowed(human(1), None, now + bound + 60_000)),
                trust_record(&owner, blocked(human(2), now + 60_000)),
                names_record(&owner),
            ],
            &owner_id,
        )
        .await
        .expect("a future record is skipped, not an error");
    assert_eq!(outcome.accepted.len(), 2);
    assert!(store
        .stored_value(SyncKind::UserTrust, &user_trust_key(&human(1)))
        .await
        .is_none());
    assert!(store
        .stored_value(SyncKind::UserTrust, &user_trust_key(&human(2)))
        .await
        .is_some());

    assert!(store
        .commit_batch(
            vec![trust_record(&owner, blocked(owner_id.0, now))],
            &owner_id
        )
        .await
        .is_err());
}

#[tokio::test]
async fn user_trust_records_persist_in_their_own_file_across_reload() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(OWNER_SEED);
    let owner_id = owner.user_id();
    let now = now_unix_ms();
    {
        let store = OwnerSyncStore::load(dir.path()).await.expect("store");
        store
            .commit_batch(
                vec![
                    trust_record(&owner, allowed(human(1), Some("a"), now)),
                    trust_record(&owner, blocked(human(2), now)),
                    names_record(&owner),
                ],
                &owner_id,
            )
            .await
            .expect("commit");
    }
    let sync_dir = dir.path().join(SYNC_DIR);
    let own = std::fs::read_to_string(sync_dir.join("user_trust_records.json")).expect("own file");
    assert!(own.contains(&user_trust_key(&human(1))));
    assert!(own.contains(&user_trust_key(&human(2))));
    let main = std::fs::read_to_string(sync_dir.join("records.json")).expect("records.json");
    assert!(!main.contains(&user_trust_key(&human(1))));

    let reloaded = OwnerSyncStore::load(dir.path()).await.expect("reload");
    let index = reloaded.user_trust_index().await;
    assert!(index.is_allowed(&human(1)));
    assert!(index.is_blocked(&human(2)));
}

#[tokio::test]
async fn mint_is_monotonic_idempotent_projects_and_kicks() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let store = OwnerSyncStore::load(dir.path()).await.expect("store");
    let owner = owner_kp(OWNER_SEED);
    let m = machine(1);
    let u = human(1);
    let mut generation = store.generation_rx();

    let first = store
        .mint_user_trust(&allowed(u, Some("Ben"), 0), &owner, m)
        .await
        .expect("mint")
        .expect("minted");
    first
        .verify_owner(&owner.user_id())
        .expect("minted verifies");
    assert!(generation.has_changed().expect("generation"));
    generation.borrow_and_update();
    assert!(store.user_trust_index().await.is_allowed(&u));

    // Same state and label: nothing minted, no kick.
    assert!(store
        .mint_user_trust(&allowed(u, Some("Ben"), 123), &owner, m)
        .await
        .expect("mint")
        .is_none());
    assert!(!generation.has_changed().expect("generation"));

    // Label edit, then block, then remove: each strictly outranks the last.
    let mut last = first.clock.version;
    for next in [
        allowed(u, Some("Benjamin"), 0),
        blocked(u, 0),
        removed(u, 0),
    ] {
        let minted = store
            .mint_user_trust(&next, &owner, m)
            .await
            .expect("mint")
            .expect("minted");
        assert!(minted.clock.version > last, "{next:?}");
        assert_eq!(
            minted.clock.version,
            user_trust_version(match &minted.value {
                SyncValue::UserTrust { state } => state,
                _ => unreachable!(),
            })
            .expect("version")
        );
        last = minted.clock.version;
    }
    let index = store.user_trust_index().await;
    assert!(!index.is_allowed(&u));
    assert!(!index.is_blocked(&u));
    assert!(matches!(
        index.get(&u),
        Some(UserTrustState::Removed { .. })
    ));

    // An older allow arriving later does not undo the removal.
    let outcome = store
        .commit_batch(
            vec![trust_record(&owner, allowed(u, None, 1))],
            &owner.user_id(),
        )
        .await
        .expect("commit");
    assert!(outcome.accepted.is_empty());
    assert_eq!(outcome.superseded, 1);
}

#[tokio::test]
async fn mint_refuses_self_and_bad_label_and_generic_mint_refuses_kind_0x08() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let store = OwnerSyncStore::load(dir.path()).await.expect("store");
    let owner = owner_kp(OWNER_SEED);
    let m = machine(1);
    assert!(store
        .mint_user_trust(&allowed(owner.user_id().0, None, 0), &owner, m)
        .await
        .is_err());
    assert!(store
        .mint_user_trust(&allowed(human(1), Some("bad\u{7}"), 0), &owner, m)
        .await
        .is_err());
    let value = SyncValue::UserTrust {
        state: allowed(human(1), None, 0),
    };
    assert!(store
        .mint(
            SyncKind::UserTrust,
            &user_trust_key(&human(1)),
            &value,
            &owner,
            m
        )
        .await
        .is_err());
    assert!(store.user_trust_index().await.get(&human(1)).is_none());
}

#[tokio::test]
async fn soft_cap_refuses_only_a_new_active_allow() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let store = OwnerSyncStore::load(dir.path()).await.expect("store");
    let owner = owner_kp(OWNER_SEED);
    let owner_id = owner.user_id();
    let now = now_unix_ms();
    let cap = crate::user_trust::USER_TRUST_ACTIVE_ALLOW_SOFT_CAP;
    let full: Vec<VersionedRecord> = (0..cap)
        .map(|i| trust_record(&owner, allowed(human(1000 + i as u16), None, now)))
        .collect();
    let outcome = store.commit_batch(full, &owner_id).await.expect("commit");
    assert_eq!(outcome.accepted.len(), cap);
    assert_eq!(store.user_trust_index().await.active_allows(), cap);

    let err = store
        .mint_user_trust(&allowed(human(5), None, 0), &owner, machine(1))
        .await
        .expect_err("new allow over the soft cap");
    assert!(format!("{err:?}").contains("TrustQuotaExceeded"), "{err:?}");
    // Blocks, removals and updates to an existing allow still mint.
    for state in [
        blocked(human(6), 0),
        removed(human(7), 0),
        allowed(human(1000), Some("relabel"), 0),
    ] {
        assert!(store
            .mint_user_trust(&state, &owner, machine(1))
            .await
            .expect("mint")
            .is_some());
    }
}
