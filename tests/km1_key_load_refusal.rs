//! KM1: the real `x0xd` exits with code 1 when a key file exists but cannot
//! be loaded, and leaves the key and `agent.cert` as they were.
//!
//! The daemon refuses before it opens a gossip socket. The config also has no
//! bootstrap peers, no mDNS and a private plane, so a regression that lets it
//! start stays off the real network until the timeout kills it.

use std::path::Path;
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

const BUILD_REFUSAL: &str = "cannot load key file";
const START_TIMEOUT: Duration = Duration::from_secs(120);

fn run_until_exit(root: &Path, extra_config: &str) -> (Option<ExitStatus>, String) {
    let config = root.join("config.toml");
    std::fs::write(
        &config,
        format!(
            "bind_address = '127.0.0.1:0'\napi_address = '127.0.0.1:0'\ndata_dir = '{}'\n\
             log_level = 'warn'\nbootstrap_peers = []\nnetwork_id = 'x0x-test-km1-{}'\n\
             mdns_enabled = false\n{extra_config}",
            root.join("data").display(),
            std::process::id(),
        ),
    )
    .expect("write config");

    let log_path = root.join("output.log");
    let log = std::fs::File::create(&log_path).expect("create log");
    let mut child = Command::new(env!("CARGO_BIN_EXE_x0xd"))
        .arg("--config")
        .arg(&config)
        .args(["--skip-update-check", "--no-hard-coded-bootstrap"])
        .current_dir(root)
        .env("HOME", root)
        .env("X0X_HOME", root.join("x0x-home"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_DATA_HOME", root.join("xdg-data"))
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG")
        .env_remove("X0X_LOG_DIR")
        .stdout(log.try_clone().expect("clone log handle"))
        .stderr(log)
        .spawn()
        .expect("spawn x0xd");

    let deadline = Instant::now() + START_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll x0xd") {
            break Some(status);
        }
        if Instant::now() >= deadline {
            child.kill().expect("kill x0xd");
            child.wait().expect("reap x0xd");
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = std::fs::read(&log_path).expect("read log");
    (status, String::from_utf8_lossy(&output).into_owned())
}

fn assert_refused(status: Option<ExitStatus>, output: &str, message: &str, key_path: &Path) {
    let status = status.unwrap_or_else(|| panic!("x0xd started instead of refusing: {output}"));
    assert_eq!(status.code(), Some(1), "{output}");
    assert!(
        output.contains(message) && output.contains(&key_path.display().to_string()),
        "{output}"
    );
}

#[tokio::test]
async fn km1_x0xd_refuses_truncated_agent_key_in_absolute_identity_dir() {
    let root = tempfile::tempdir().expect("tempdir");
    let identity = root.path().join("identity");
    let key_path = identity.join("agent.key");
    let cert_path = identity.join("agent.cert");

    let user = x0x::identity::UserKeypair::generate().expect("user key");
    x0x::storage::save_user_keypair_to(&user, identity.join("user.key"))
        .await
        .expect("save user key");
    x0x::Agent::builder()
        .with_identity_dir(&identity)
        .with_machine_key(identity.join("machine.key"))
        .with_agent_key_path(&key_path)
        .with_agent_cert_path(&cert_path)
        .with_user_key_path(identity.join("user.key"))
        .with_contact_store_path(root.path().join("contacts.json"))
        .with_peer_cache_disabled()
        .build()
        .await
        .expect("create identity");

    let cert = std::fs::read(&cert_path).expect("read cert");
    let mut truncated = std::fs::read(&key_path).expect("read key");
    truncated.truncate(truncated.len() / 2);
    std::fs::write(&key_path, &truncated).expect("truncate key");

    let extra = format!("identity_dir = '{}'\n", identity.display());
    let (status, output) = run_until_exit(root.path(), &extra);

    assert_refused(status, &output, BUILD_REFUSAL, &key_path);
    assert_eq!(std::fs::read(&key_path).expect("read key"), truncated);
    assert_eq!(std::fs::read(&cert_path).expect("read cert"), cert);
}

#[cfg(unix)]
fn assert_default_home_symlink_refused(key: &str, target: &str, message: &str) {
    let root = tempfile::tempdir().expect("tempdir");
    let home = root.path().join("x0x-home");
    std::fs::create_dir(&home).expect("create home");
    let key_path = home.join(key);
    std::os::unix::fs::symlink(target, &key_path).expect("create symlink");

    let (status, output) = run_until_exit(root.path(), "");

    assert_refused(status, &output, message, &key_path);
    assert_eq!(
        std::fs::read_link(&key_path).expect("key is still the symlink"),
        Path::new(target)
    );
}

#[cfg(unix)]
#[test]
fn km1_x0xd_refuses_default_home_key_stat_error() {
    std::thread::scope(|s| {
        for key in ["machine.key", "agent.key"] {
            s.spawn(move || assert_default_home_symlink_refused(key, key, BUILD_REFUSAL));
        }
        // The owner check that runs before the build reports this one.
        s.spawn(|| assert_default_home_symlink_refused("user.key", "user.key", "is unreadable"));
    });
}

#[cfg(unix)]
#[test]
fn km1_x0xd_refuses_default_home_dangling_key_symlink() {
    std::thread::scope(|s| {
        for key in ["machine.key", "agent.key", "user.key"] {
            s.spawn(move || assert_default_home_symlink_refused(key, "nowhere.key", BUILD_REFUSAL));
        }
    });
}
