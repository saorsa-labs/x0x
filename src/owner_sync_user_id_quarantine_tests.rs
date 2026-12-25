#![cfg(test)]

use x0x_identity::identity::{MachineId, UserKeypair};
use x0x_identity::profile::OwnerProfile;
use x0x_identity::storage::{load_user_keypair_from, save_user_keypair_to};

use super::{
    register_cli_quarantine_hook, OwnerEnrollment, OwnerSyncStore, RecordClock, SyncKind,
    SyncValue, VersionedRecord, HOME_POINTER_KEY,
};
use crate::cli::commands::user_id::{
    adopt_with, confirm_owner_switch_with_tty, create_with_data_dir, resolve_sync_data_dir_in,
    AdoptBlocker,
};
use crate::groups::GroupPolicy;

const SEED_A: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const SEED_B: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

#[tokio::test]
async fn rotate_owner_quarantines_foreign_sync_state_and_preserves_new_owner_enrollments() {
    register_cli_quarantine_hook();
    let temp_dir = tempfile::tempdir().unwrap();
    let key_path = temp_dir.path().join("user.key");
    let data_dir = temp_dir.path().join("data");
    create_with_data_dir(
        Some(key_path.clone()),
        Some(data_dir.clone()),
        Some(SEED_A),
        false,
        false,
    )
    .await
    .unwrap();
    let old_owner = load_user_keypair_from(&key_path).await.unwrap();
    let new_owner_seed = hex::decode(SEED_B).unwrap();
    let new_owner = UserKeypair::from_seed(new_owner_seed.as_slice().try_into().unwrap()).unwrap();

    let store = OwnerSyncStore::load(&data_dir).await.unwrap();
    let foreign_rec = VersionedRecord::sign(
        SyncKind::MachineNames,
        &hex::encode([0x11u8; 32]),
        &SyncValue::MachineNames {
            display_name: Some("old".to_string()),
            machine_name: None,
        },
        RecordClock {
            version: 1,
            signed_at_ms: 1_000,
            writer_machine: [0x11; 32],
        },
        &old_owner,
    )
    .unwrap();
    store
        .commit_batch(vec![foreign_rec], &old_owner.user_id())
        .await
        .unwrap();
    store
        .enroll(OwnerEnrollment::sign(MachineId([0x22; 32]), &new_owner, 2_000, None).unwrap())
        .await
        .unwrap();
    drop(store);

    let (_, quarantined) = create_with_data_dir(
        Some(key_path),
        Some(data_dir.clone()),
        Some(SEED_B),
        true,
        false,
    )
    .await
    .unwrap();
    let summary = quarantined.expect("rotate returns summary");
    assert_eq!(summary.records_moved, 1);
    assert_eq!(summary.enrollments_moved, 0);

    let reloaded = OwnerSyncStore::load(&data_dir).await.unwrap();
    assert!(reloaded
        .stored_value(SyncKind::MachineNames, &hex::encode([0x11u8; 32]))
        .await
        .is_none());
    assert!(
        reloaded
            .is_enrolled(&MachineId([0x22; 32]), &new_owner.user_id())
            .await
    );
}

#[tokio::test]
async fn adopt_existing_and_source_key_and_refuses_when_daemon_running_or_unconfirmed() {
    register_cli_quarantine_hook();
    let temp_dir = tempfile::tempdir().unwrap();
    let key_path = temp_dir.path().join("user.key");
    let data_dir = temp_dir.path().join("data");
    let source_path = temp_dir.path().join("source.key");

    create_with_data_dir(
        Some(key_path.clone()),
        Some(data_dir.clone()),
        Some(SEED_A),
        false,
        false,
    )
    .await
    .unwrap();
    let owner_a = load_user_keypair_from(&key_path).await.unwrap();
    let owner_path = OwnerProfile::path_for_key(&key_path);
    let mut prof_a = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();
    prof_a.human_name = Some("Old Owner".to_string());
    prof_a.save_to(&owner_path).await.unwrap();

    let seed_b_bytes = hex::decode(SEED_B).unwrap();
    let owner_b = UserKeypair::from_seed(seed_b_bytes.as_slice().try_into().unwrap()).unwrap();
    save_user_keypair_to(&owner_b, &source_path).await.unwrap();

    let err_running = adopt_with(
        key_path.clone(),
        data_dir.clone(),
        Some(&source_path),
        None,
        true,
        |_| Some(AdoptBlocker::Unsupervised),
        |_, _| Ok(true),
    )
    .await
    .expect_err("must refuse while daemon is listening");
    assert!(err_running.to_string().contains("stop"), "{err_running}");

    let bad_source = temp_dir.path().join("bad.key");
    tokio::fs::write(&bad_source, b"not-a-key").await.unwrap();
    let err_corrupt = adopt_with(
        key_path.clone(),
        data_dir.clone(),
        Some(&bad_source),
        None,
        true,
        |_| None,
        |_, _| Ok(true),
    )
    .await
    .expect_err("corrupt source key must fail before write");
    assert!(err_corrupt.to_string().contains("invalid"), "{err_corrupt}");
    assert_eq!(
        load_user_keypair_from(&key_path).await.unwrap().user_id(),
        owner_a.user_id()
    );

    let err_unconfirmed = adopt_with(
        key_path.clone(),
        data_dir.clone(),
        Some(&source_path),
        None,
        false,
        |_| None,
        |old, new| {
            assert_eq!(old, hex::encode(owner_a.user_id().as_bytes()));
            assert_eq!(new, hex::encode(owner_b.user_id().as_bytes()));
            Ok(false)
        },
    )
    .await
    .expect_err("declined switch must refuse");
    assert!(err_unconfirmed.to_string().contains("aborted"));
    assert_eq!(
        OwnerProfile::load_from(&owner_path)
            .await
            .unwrap()
            .unwrap()
            .user_id,
        hex::encode(owner_a.user_id().as_bytes())
    );

    let err_non_tty = adopt_with(
        key_path.clone(),
        data_dir.clone(),
        Some(&source_path),
        None,
        false,
        |_| None,
        |old, new| confirm_owner_switch_with_tty(old, new, None, false),
    )
    .await
    .expect_err("non-TTY without --yes must refuse switch");
    assert!(err_non_tty.to_string().contains("--yes"), "{err_non_tty}");

    let store = OwnerSyncStore::load(&data_dir).await.unwrap();
    let foreign_names = VersionedRecord::sign(
        SyncKind::MachineNames,
        &hex::encode([0x11u8; 32]),
        &SyncValue::MachineNames {
            display_name: Some("old-machine".to_string()),
            machine_name: None,
        },
        RecordClock {
            version: 1,
            signed_at_ms: 1_000,
            writer_machine: [0x11; 32],
        },
        &owner_a,
    )
    .unwrap();
    let foreign_home = VersionedRecord::sign(
        SyncKind::HomePointer,
        HOME_POINTER_KEY,
        &SyncValue::HomePointer {
            group_id: "old-home".to_string(),
            policy: GroupPolicy::default(),
            roster: Vec::new(),
            primary_agent: "old-agent".to_string(),
            provisioned_at_ms: 1_000,
        },
        RecordClock {
            version: 1,
            signed_at_ms: 1_000,
            writer_machine: [0x11; 32],
        },
        &owner_a,
    )
    .unwrap();
    store
        .commit_batch(vec![foreign_names, foreign_home], &owner_a.user_id())
        .await
        .unwrap();
    store
        .enroll(OwnerEnrollment::sign(MachineId([0x22; 32]), &owner_b, 2_000, None).unwrap())
        .await
        .unwrap();
    drop(store);

    let report = adopt_with(
        key_path.clone(),
        data_dir.clone(),
        Some(&source_path),
        None,
        true,
        |_| None,
        |_, _| Ok(false),
    )
    .await
    .unwrap();
    assert!(!report.already_matched);
    assert!(report.copied_source);
    assert_eq!(report.user_id, hex::encode(owner_b.user_id().as_bytes()));
    assert_eq!(
        report.previous_user_id.as_deref(),
        Some(hex::encode(owner_a.user_id().as_bytes()).as_str())
    );
    assert_eq!(report.quarantined_records, 2);
    assert!(report.quarantine_dir.is_some());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let updated_owner = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();
    assert_eq!(
        updated_owner.user_id,
        hex::encode(owner_b.user_id().as_bytes())
    );
    assert!(updated_owner.human_name.is_none());

    let reloaded = OwnerSyncStore::load(&data_dir).await.unwrap();
    assert!(
        reloaded
            .is_enrolled(&MachineId([0x22; 32]), &owner_b.user_id())
            .await
    );
    assert!(reloaded
        .stored_value(SyncKind::HomePointer, HOME_POINTER_KEY)
        .await
        .is_none());

    let idempotent = adopt_with(
        key_path.clone(),
        data_dir.clone(),
        None,
        None,
        false,
        |_| None,
        |_, _| panic!("matching adopt must not prompt"),
    )
    .await
    .unwrap();
    assert!(idempotent.already_matched);
    assert!(!idempotent.copied_source);
    assert_eq!(idempotent.quarantined_records, 0);

    tokio::fs::remove_file(&owner_path).await.unwrap();
    let adopted_missing_owner = adopt_with(
        key_path,
        data_dir,
        None,
        None,
        false,
        |_| None,
        |_, _| panic!("missing owner.json must not prompt"),
    )
    .await
    .unwrap();
    assert!(!adopted_missing_owner.already_matched);
    assert_eq!(
        OwnerProfile::load_from(&owner_path)
            .await
            .unwrap()
            .unwrap()
            .user_id,
        hex::encode(owner_b.user_id().as_bytes())
    );
}

#[tokio::test]
async fn rotate_owner_with_name_and_x0x_home_quarantines_daemon_data_dir() {
    register_cli_quarantine_hook();
    let temp_dir = tempfile::tempdir().unwrap();
    let x0x_home = temp_dir.path().join("x0x-home");
    let config_base = temp_dir.path().join("config");
    let data_base = temp_dir.path().join("data");
    let unnamed_key = x0x_home.join("user.key");
    let alice_key = temp_dir.path().join(".x0x-alice").join("user.key");

    let unnamed_data_dir = resolve_sync_data_dir_in(
        Some(&unnamed_key),
        None,
        Some(&unnamed_key),
        None,
        Some(&config_base),
        Some(&data_base),
    )
    .unwrap();
    let alice_data_dir = resolve_sync_data_dir_in(
        Some(&alice_key),
        Some("alice"),
        Some(&unnamed_key),
        Some(&alice_key),
        Some(&config_base),
        Some(&data_base),
    )
    .unwrap();
    assert_eq!(unnamed_data_dir, data_base.join("x0x"));
    assert_eq!(alice_data_dir, data_base.join("x0x-alice"));

    create_with_data_dir(
        Some(unnamed_key.clone()),
        Some(unnamed_data_dir.clone()),
        Some(SEED_A),
        false,
        false,
    )
    .await
    .unwrap();
    create_with_data_dir(
        Some(alice_key.clone()),
        Some(alice_data_dir.clone()),
        Some(SEED_A),
        false,
        false,
    )
    .await
    .unwrap();
    let old_owner = load_user_keypair_from(&unnamed_key).await.unwrap();

    for (dir, label) in [
        (&x0x_home, "decoy"),
        (&unnamed_data_dir, "unnamed"),
        (&alice_data_dir, "alice"),
    ] {
        let store = OwnerSyncStore::load(dir).await.unwrap();
        let rec = VersionedRecord::sign(
            SyncKind::MachineNames,
            &hex::encode([0x11u8; 32]),
            &SyncValue::MachineNames {
                display_name: Some(label.to_string()),
                machine_name: None,
            },
            RecordClock {
                version: 1,
                signed_at_ms: 1_000,
                writer_machine: [0x11; 32],
            },
            &old_owner,
        )
        .unwrap();
        store
            .commit_batch(vec![rec], &old_owner.user_id())
            .await
            .unwrap();
    }

    let (_, q_unnamed) = create_with_data_dir(
        Some(unnamed_key),
        Some(unnamed_data_dir.clone()),
        Some(SEED_B),
        true,
        false,
    )
    .await
    .unwrap();
    let (_, q_alice) = create_with_data_dir(
        Some(alice_key),
        Some(alice_data_dir.clone()),
        Some(SEED_B),
        true,
        false,
    )
    .await
    .unwrap();

    assert_eq!(q_unnamed.unwrap().records_moved, 1);
    assert_eq!(q_alice.unwrap().records_moved, 1);

    let key = hex::encode([0x11u8; 32]);
    let reloaded_unnamed = OwnerSyncStore::load(&unnamed_data_dir).await.unwrap();
    assert!(reloaded_unnamed
        .stored_value(SyncKind::MachineNames, &key)
        .await
        .is_none());

    let reloaded_alice = OwnerSyncStore::load(&alice_data_dir).await.unwrap();
    assert!(reloaded_alice
        .stored_value(SyncKind::MachineNames, &key)
        .await
        .is_none());

    let reloaded_decoy = OwnerSyncStore::load(&x0x_home).await.unwrap();
    assert!(reloaded_decoy
        .stored_value(SyncKind::MachineNames, &key)
        .await
        .is_some());
}

#[test]
fn cli_and_server_resolve_daemon_data_dir_agree() {
    let temp_dir = tempfile::tempdir().unwrap();
    let config_base = temp_dir.path().join("config");
    let data_base = temp_dir.path().join("data");
    let default_key = temp_dir.path().join("x0x-home").join("user.key");
    let alice_key = temp_dir.path().join(".x0x-alice").join("user.key");

    assert_eq!(
        resolve_sync_data_dir_in(
            None,
            None,
            Some(&default_key),
            None,
            Some(&config_base),
            Some(&data_base),
        ),
        Some(crate::server::resolve_daemon_data_dir_in(
            Some(&config_base),
            Some(&data_base),
            None,
        ))
    );
    assert_eq!(
        resolve_sync_data_dir_in(
            None,
            Some("alice"),
            Some(&default_key),
            Some(&alice_key),
            Some(&config_base),
            Some(&data_base),
        ),
        Some(crate::server::resolve_daemon_data_dir_in(
            Some(&config_base),
            Some(&data_base),
            Some("alice"),
        ))
    );

    let alice_config = config_base.join("x0x-alice").join("config.toml");
    std::fs::create_dir_all(alice_config.parent().unwrap()).unwrap();
    let custom_alice_data = temp_dir.path().join("custom-alice-data");
    std::fs::write(
        &alice_config,
        format!("data_dir = \"{}\"\n", custom_alice_data.display()),
    )
    .unwrap();
    assert_eq!(
        resolve_sync_data_dir_in(
            Some(&alice_key),
            Some("alice"),
            Some(&default_key),
            Some(&alice_key),
            Some(&config_base),
            Some(&data_base),
        ),
        Some(crate::server::resolve_daemon_data_dir_in(
            Some(&config_base),
            Some(&data_base),
            Some("alice"),
        ))
    );

    let unnamed_config = config_base.join("x0x").join("config.toml");
    std::fs::create_dir_all(unnamed_config.parent().unwrap()).unwrap();
    std::fs::write(&unnamed_config, "instance_name = \"carol\"\n").unwrap();
    assert_eq!(
        resolve_sync_data_dir_in(
            Some(&default_key),
            None,
            Some(&default_key),
            None,
            Some(&config_base),
            Some(&data_base),
        ),
        Some(crate::server::resolve_daemon_data_dir_in(
            Some(&config_base),
            Some(&data_base),
            None,
        ))
    );
}
