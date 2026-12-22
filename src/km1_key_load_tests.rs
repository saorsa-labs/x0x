#![cfg(test)]
//! KM1: a key file that exists but cannot be loaded refuses the build and is
//! never overwritten; only a missing file leads to a new key.

use super::*;
use std::path::Path;

async fn build_on(dir: &Path) -> error::Result<Agent> {
    Agent::builder()
        .with_identity_dir(dir)
        .with_machine_key(dir.join("machine.key"))
        .with_agent_key_path(dir.join("agent.key"))
        .with_agent_cert_path(dir.join("agent.cert"))
        .with_user_key_path(dir.join("user.key"))
        .with_contact_store_path(dir.join("contacts.json"))
        .with_peer_cache_disabled()
        .build()
        .await
}

async fn seeded_dir() -> (tempfile::TempDir, identity::AgentId, identity::MachineId) {
    let dir = tempfile::tempdir().expect("tempdir");
    let user = identity::UserKeypair::generate().expect("user key");
    storage::save_user_keypair_to(&user, dir.path().join("user.key"))
        .await
        .expect("save user key");
    let agent = build_on(dir.path()).await.expect("first build");
    let ids = (agent.agent_id(), agent.machine_id());
    assert!(dir.path().join("agent.cert").exists());
    (dir, ids.0, ids.1)
}

fn read(dir: &Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join(name)).expect("read identity file")
}

async fn assert_corrupt_key_is_kept(key: &str) {
    let (dir, _, _) = seeded_dir().await;
    let dir = dir.path();
    let cert = read(dir, "agent.cert");
    let valid = read(dir, key);

    for corrupt in [&valid[..valid.len() / 2], &b"not a key"[..], &b""[..]] {
        std::fs::write(dir.join(key), corrupt).expect("corrupt key");
        for _ in 0..2 {
            assert!(build_on(dir).await.is_err(), "{key} must refuse the build");
            assert_eq!(read(dir, key), corrupt, "{key} was overwritten");
            assert_eq!(read(dir, "agent.cert"), cert, "agent.cert was re-issued");
        }
    }
}

#[tokio::test]
async fn km1_corrupt_agent_key_refuses_and_is_kept() {
    assert_corrupt_key_is_kept("agent.key").await;
}

#[tokio::test]
async fn km1_corrupt_machine_key_refuses_and_is_kept() {
    assert_corrupt_key_is_kept("machine.key").await;
}

#[cfg(unix)]
async fn assert_unreadable_key_recovers(key: &str) {
    use std::os::unix::fs::PermissionsExt as _;

    let (dir, agent_id, machine_id) = seeded_dir().await;
    let dir = dir.path();
    let path = dir.join(key);
    let cert = read(dir, "agent.cert");
    let set_mode = |mode| {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod")
    };

    set_mode(0o000);
    if std::fs::read(&path).is_ok() {
        eprintln!("skipped: file permissions are not enforced (root)");
        return;
    }
    assert!(build_on(dir).await.is_err(), "{key} must refuse the build");

    set_mode(0o600);
    assert_eq!(read(dir, "agent.cert"), cert);
    let agent = build_on(dir).await.expect("build after chmod 600");
    assert_eq!(agent.agent_id(), agent_id);
    assert_eq!(agent.machine_id(), machine_id);
}

#[cfg(unix)]
#[tokio::test]
async fn km1_unreadable_agent_key_refuses_then_recovers() {
    assert_unreadable_key_recovers("agent.key").await;
}

#[cfg(unix)]
#[tokio::test]
async fn km1_unreadable_machine_key_refuses_then_recovers() {
    assert_unreadable_key_recovers("machine.key").await;
}

#[tokio::test]
async fn km1_missing_keys_are_generated_and_reused() {
    let root = tempfile::tempdir().expect("tempdir");
    let dir = root.path().join("new");
    let first = build_on(&dir).await.expect("build with no keys");
    assert!(first.user_id().is_none());
    let second = build_on(&dir).await.expect("build with saved keys");
    assert_eq!(first.agent_id(), second.agent_id());
    assert_eq!(first.machine_id(), second.machine_id());
}

#[cfg(unix)]
#[tokio::test]
async fn km1_user_key_stat_error_refuses() {
    let (dir, _, _) = seeded_dir().await;
    let path = dir.path().join("user.key");
    std::fs::remove_file(&path).expect("remove user key");
    std::os::unix::fs::symlink("user.key", &path).expect("symlink loop");
    assert!(
        std::fs::exists(&path).is_err(),
        "a symlink loop fails to stat"
    );
    assert!(build_on(dir.path()).await.is_err());
}

#[cfg(unix)]
async fn assert_dangling_key_symlink_is_kept(key: &str) {
    let (dir, agent_id, machine_id) = seeded_dir().await;
    let dir = dir.path();
    let path = dir.join(key);
    let target = dir.join("nowhere.key");
    let valid = read(dir, key);
    let cert = read(dir, "agent.cert");
    std::fs::remove_file(&path).expect("remove key");
    std::os::unix::fs::symlink(&target, &path).expect("dangling symlink");

    for _ in 0..2 {
        assert!(build_on(dir).await.is_err(), "{key} must refuse the build");
        assert_eq!(
            std::fs::read_link(&path).expect("key is still a symlink"),
            target
        );
        assert!(!target.exists(), "a key was written through the symlink");
        assert_eq!(read(dir, "agent.cert"), cert, "agent.cert was re-issued");
    }

    std::fs::write(&target, valid).expect("restore the symlink target");
    let agent = build_on(dir).await.expect("build once the target is back");
    assert_eq!(agent.agent_id(), agent_id);
    assert_eq!(agent.machine_id(), machine_id);
}

#[cfg(unix)]
#[tokio::test]
async fn km1_dangling_agent_key_symlink_refuses_and_is_kept() {
    assert_dangling_key_symlink_is_kept("agent.key").await;
}

#[cfg(unix)]
#[tokio::test]
async fn km1_dangling_machine_key_symlink_refuses_and_is_kept() {
    assert_dangling_key_symlink_is_kept("machine.key").await;
}

#[cfg(unix)]
#[tokio::test]
async fn km1_dangling_user_key_symlink_refuses_and_is_kept() {
    assert_dangling_key_symlink_is_kept("user.key").await;
}
