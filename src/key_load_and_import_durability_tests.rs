#![cfg(test)]
//! Key files are never replaced on a failed load, and an imported agent key
//! is on disk before its import receipt is recorded.

use super::*;
use std::path::Path;

fn builder_on(dir: &Path) -> AgentBuilder {
    Agent::builder()
        .with_identity_dir(dir)
        .with_machine_key(dir.join("machine.key"))
        .with_agent_key_path(dir.join("agent.key"))
        .with_agent_cert_path(dir.join("agent.cert"))
        .with_user_key_path(dir.join("user.key"))
        .with_contact_store_path(dir.join("contacts.json"))
        .with_peer_cache_disabled()
}

/// A first start with a user key, so a certificate exists too.
async fn seed_identity(dir: &Path) -> (identity::MachineId, identity::AgentId) {
    let user = identity::UserKeypair::generate().unwrap();
    storage::save_user_keypair_to(&user, dir.join("user.key"))
        .await
        .unwrap();
    let agent = builder_on(dir).build().await.unwrap();
    let ids = (agent.machine_id(), agent.agent_id());
    agent.shutdown().await;
    ids
}

async fn build_error(dir: &Path) -> error::IdentityError {
    match builder_on(dir).build().await {
        Ok(_) => panic!("build must fail on an unreadable key file"),
        Err(e) => e,
    }
}

#[tokio::test]
async fn missing_key_files_are_generated_and_then_reused() {
    let dir = tempfile::tempdir().unwrap();
    let first = seed_identity(dir.path()).await;
    let again = builder_on(dir.path()).build().await.unwrap();
    assert_eq!((again.machine_id(), again.agent_id()), first);
    again.shutdown().await;
}

#[tokio::test]
async fn corrupt_key_files_fail_the_build_and_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    seed_identity(dir.path()).await;
    let cert = std::fs::read(dir.path().join("agent.cert")).unwrap();

    for name in ["machine.key", "agent.key"] {
        let path = dir.path().join(name);
        let good = std::fs::read(&path).unwrap();
        for bad in [&good[..10], &good[..good.len() - 1], b"", b"garbage"] {
            std::fs::write(&path, bad).unwrap();
            let err = build_error(dir.path()).await.to_string();
            assert!(err.contains(name), "the error names the file: {err}");
            assert_eq!(std::fs::read(&path).unwrap(), bad, "{name} is kept");
            assert_eq!(
                std::fs::read(dir.path().join("agent.cert")).unwrap(),
                cert,
                "the certificate is not reissued"
            );
        }
        std::fs::write(&path, &good).unwrap();
    }
}

/// A directory at the key path gives a read error other than `NotFound` for
/// every user, root included.
#[tokio::test]
async fn key_read_errors_fail_the_build() {
    let dir = tempfile::tempdir().unwrap();
    seed_identity(dir.path()).await;
    for name in ["machine.key", "agent.key"] {
        let path = dir.path().join(name);
        let good = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let err = build_error(dir.path()).await.to_string();
        assert!(err.contains("refusing to replace"), "{err}");
        assert!(path.is_dir());
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, good).unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn permission_denied_fails_the_build_and_keeps_the_key() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    seed_identity(dir.path()).await;
    for name in ["machine.key", "agent.key"] {
        let path = dir.path().join(name);
        let good = std::fs::read(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&path).is_ok() {
            return; // root ignores file modes
        }
        let err = build_error(dir.path()).await;
        assert!(
            matches!(&err, error::IdentityError::Storage(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied),
            "{err}"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), good);
    }
}

/// An import target, with the bundle that moves a foreign agent to it.
struct ImportRig {
    dir: tempfile::TempDir,
    target: Agent,
    moved: identity::AgentId,
    bundle: key_move::TransferBundle,
}

impl ImportRig {
    /// `co_resident` gives the target the owner key, so it chains the receipt.
    async fn new(co_resident: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let owner = identity::UserKeypair::generate().unwrap();
        let mut builder = builder_on(dir.path()).with_move_ceremony(true);
        if co_resident {
            builder = builder.with_user_key(
                identity::UserKeypair::from_bytes(
                    owner.public_key().as_bytes(),
                    owner.secret_key().as_bytes(),
                )
                .unwrap(),
            );
        }
        let target = builder.build().await.unwrap();

        let source = identity::MachineKeypair::generate().unwrap();
        let moved_kp = identity::AgentKeypair::generate().unwrap();
        let moved = moved_kp.agent_id();
        let sign = |prev, record| {
            key_move::ChainedRecord::sign(
                prev,
                record,
                owner.public_key().as_bytes(),
                owner.secret_key(),
            )
            .unwrap()
        };
        if co_resident {
            let mut state = target.move_state.write().await;
            let mint = sign(
                state.head_hash(&moved),
                key_move::MoveRecord::PlacementMint {
                    agent_id: moved,
                    placement: key_move::Placement::Roaming,
                    custodian_machine: source.machine_id(),
                    issued_at: 1,
                },
            );
            state
                .append(&moved, mint, Some(owner.public_key()))
                .unwrap();
        }
        let auth = key_move::MoveAuthorization {
            agent_id: moved,
            move_epoch: 1,
            from_machine: source.machine_id(),
            to_machine: target.machine_id(),
            placement: key_move::Placement::Roaming,
            issued_at: 2,
        };
        let authorization = sign(
            target.move_state.read().await.head_hash(&moved),
            key_move::MoveRecord::MoveAuthorization(auth.clone()),
        );
        let (public, secret) = moved_kp.to_bytes();
        let mut payload = (public.len() as u64).to_le_bytes().to_vec();
        payload.extend_from_slice(&public);
        payload.extend_from_slice(&secret);
        let envelope = key_move::ExportEnvelope::seal(
            &target.machine_kem_public_key().unwrap(),
            &auth,
            &payload,
        )
        .unwrap();
        let export = |machine_signature| key_move::MoveRecord::ExportReceipt {
            auth_hash: auth.auth_hash(),
            envelope_digest: envelope.envelope_digest(),
            sealed_at: 3,
            machine_public_key: source.public_key().as_bytes().to_vec(),
            machine_signature,
        };
        let signature =
            key_move::sign_machine_receipt(&export(Vec::new()), source.secret_key()).unwrap();
        let export_receipt = sign(authorization.record_hash(), export(signature));
        Self {
            dir,
            target,
            moved,
            bundle: key_move::TransferBundle {
                authorization,
                export_receipt: Some(export_receipt),
                envelope: Some(envelope),
            },
        }
    }

    fn key_path(&self) -> std::path::PathBuf {
        self.target.imported_agent_key_path(&self.moved).unwrap()
    }

    async fn receipt_in_memory(&self) -> bool {
        has_import_receipt(self.target.move_state.read().await.log(&self.moved))
    }

    fn receipt_on_disk(&self) -> bool {
        let Ok(bytes) = std::fs::read(self.dir.path().join("moves.bin")) else {
            return false;
        };
        let state = key_move::MoveState::logs_from_bytes(&bytes).unwrap();
        has_import_receipt(state.log(&self.moved))
    }
}

fn has_import_receipt(log: &[key_move::ChainedRecord]) -> bool {
    log.iter()
        .any(|r| matches!(r.record, key_move::MoveRecord::ImportReceipt { .. }))
}

#[tokio::test]
async fn failed_key_write_records_no_import_receipt() {
    let rig = ImportRig::new(true).await;
    {
        let _seam = storage::arm_fail_durable_before_rename_for_testing(&rig.key_path());
        rig.target
            .move_import(rig.bundle.clone())
            .await
            .expect_err("the key write fails");
    }
    assert!(!rig.key_path().exists());
    assert!(!rig.receipt_in_memory().await);
    assert!(!rig.receipt_on_disk());

    let outcome = rig.target.move_import(rig.bundle.clone()).await.unwrap();
    assert!(outcome.receipt_chained);
    assert!(rig.target.holds_agent_key(&rig.moved));
    assert!(rig.receipt_on_disk());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(rig.key_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    rig.target.shutdown().await;
}

/// The parent-directory fsync is part of the key write: until it succeeds
/// the key can still vanish, so no receipt may exist.
#[tokio::test]
async fn unconfirmed_key_fsync_records_no_import_receipt() {
    let rig = ImportRig::new(true).await;
    let _seam = storage::arm_fail_parent_dir_fsync_for_testing(&rig.key_path());
    rig.target
        .move_import(rig.bundle.clone())
        .await
        .expect_err("the key is not confirmed durable");
    assert!(!rig.receipt_in_memory().await);
    assert!(!rig.receipt_on_disk());
    assert!(!rig.target.signing_gate_allows(&rig.moved).await);
    rig.target.shutdown().await;
}

#[tokio::test]
async fn key_is_on_disk_when_the_receipt_persist_fails() {
    let rig = ImportRig::new(true).await;
    let moves = rig.dir.path().join("moves.bin");
    std::fs::create_dir(&moves).unwrap();
    rig.target
        .move_import(rig.bundle.clone())
        .await
        .expect_err("the receipt cannot be persisted");
    assert!(rig.target.holds_agent_key(&rig.moved));
    assert!(!rig.target.signing_gate_allows(&rig.moved).await);

    std::fs::remove_dir(&moves).unwrap();
    rig.target.move_import(rig.bundle.clone()).await.unwrap();
    assert!(rig.receipt_on_disk());

    // The same path repairs a key damaged after its receipt was recorded.
    std::fs::write(rig.key_path(), b"").unwrap();
    assert!(!rig.target.holds_agent_key(&rig.moved));
    rig.target.move_import(rig.bundle.clone()).await.unwrap();
    assert!(rig.target.holds_agent_key(&rig.moved));
    rig.target.shutdown().await;
}

/// A target without the owner key returns the receipt to the operator, so
/// the key must be durable before the call succeeds.
#[tokio::test]
async fn target_only_import_returns_no_receipt_until_the_key_is_durable() {
    let rig = ImportRig::new(false).await;
    {
        let _seam = storage::arm_fail_parent_dir_fsync_for_testing(&rig.key_path());
        rig.target
            .move_import(rig.bundle.clone())
            .await
            .expect_err("no receipt for an unconfirmed key");
    }
    let outcome = rig.target.move_import(rig.bundle.clone()).await.unwrap();
    assert!(!outcome.receipt_chained);
    assert!(rig.target.holds_agent_key(&rig.moved));
    rig.target.shutdown().await;
}

#[tokio::test]
async fn refused_records_store_no_key() {
    let mut rig = ImportRig::new(true).await;
    rig.bundle.authorization.prev = [9; 32];
    rig.target
        .move_import(rig.bundle.clone())
        .await
        .expect_err("a forked authorization is refused");
    assert!(!rig.key_path().exists());
    assert!(!rig.receipt_in_memory().await);
    rig.target.shutdown().await;
}

#[tokio::test]
async fn holds_agent_key_requires_a_usable_key_for_that_agent() {
    let rig = ImportRig::new(false).await;
    rig.target.move_import(rig.bundle.clone()).await.unwrap();
    let path = rig.key_path();
    let good = std::fs::read(&path).unwrap();
    assert!(rig.target.holds_agent_key(&rig.moved));

    for bad in [&b""[..], &good[..10], &good[..good.len() - 1]] {
        std::fs::write(&path, bad).unwrap();
        assert!(!rig.target.holds_agent_key(&rig.moved));
    }
    let other = identity::AgentId([0xAB; 32]);
    std::fs::write(rig.target.imported_agent_key_path(&other).unwrap(), &good).unwrap();
    assert!(!rig.target.holds_agent_key(&other));

    std::fs::remove_file(&path).unwrap();
    assert!(!rig.target.holds_agent_key(&rig.moved));
    assert!(rig.target.holds_agent_key(&rig.target.agent_id()));
    rig.target.shutdown().await;
}
