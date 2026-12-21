//! Friend-UX acceptance tests for v0.67 (B4).
//!
//! Each test runs the real `x0x` binary (and, where needed, the `x0xd` it
//! starts) on a "computer" that exists only inside a temp directory: `HOME`
//! points into it and every child starts from an empty environment, so no test
//! reads or changes the real `~/.x0x`. The default config file in that HOME
//! keeps each daemon hermetic: loopback bind, no bootstrap peers, a private
//! gossip plane, mDNS off, update checks off.
//!
//! Unlike the older daemon-backed CLI tests these are NOT `#[ignore]`d: they
//! run in the ordinary `cargo test` suite. Every daemon is stopped through the
//! CLI in the computer's `Drop`, and killed by pid if it does not exit.

#![cfg(unix)]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::Value;

/// Hang guard for one CLI run. A first `setup` starts the daemon.
const CLI_TIMEOUT: Duration = Duration::from_secs(240);

const CARD_PREFIX: &str = "x0x://agent/";

struct Run {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

impl Run {
    fn all(&self) -> String {
        format!("stdout:\n{}\nstderr:\n{}", self.stdout, self.stderr)
    }

    fn code(&self) -> Option<i32> {
        self.status.code()
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|e| panic!("stdout is not JSON: {e}\n{}", self.all()))
    }
}

/// One isolated install: temp root, HOME inside it, stub agent CLIs on PATH.
struct Computer {
    root: tempfile::TempDir,
    env: Vec<(&'static str, OsString)>,
}

impl Computer {
    /// A fresh install with stub `claude` and `gemini` CLIs. Computers that
    /// share `plane` can reach each other; different planes are isolated.
    fn new(plane: &str) -> Self {
        let root = tempfile::tempdir().expect("temp dir");
        let bin = root.path().join("bin");
        let home = root.path().join("home");
        std::fs::create_dir_all(&bin).expect("mkdir bin");
        std::fs::create_dir_all(&home).expect("mkdir home");
        for name in ["claude", "gemini"] {
            let path = bin.join(name);
            std::fs::write(&path, "#!/bin/sh\nexit 0\n").expect("write stub");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod stub");
        }
        let config = format!(
            "bind_address = \"127.0.0.1:0\"\napi_address = \"127.0.0.1:0\"\n\
             bootstrap_peers = []\nnetwork_id = \"{plane}\"\nmdns_enabled = false\n\
             log_level = \"warn\"\n\n[update]\nenabled = false\n"
        );
        for dir in [".config/x0x", "Library/Application Support/x0x"] {
            let dir = home.join(dir);
            std::fs::create_dir_all(&dir).expect("mkdir config dir");
            std::fs::write(dir.join("config.toml"), &config).expect("write config");
        }
        let x0x_dir = Path::new(env!("CARGO_BIN_EXE_x0x"))
            .parent()
            .expect("x0x has a directory");
        let path = std::env::join_paths([&bin, x0x_dir, Path::new("/usr/bin"), Path::new("/bin")])
            .expect("join PATH");
        let env = vec![
            ("HOME", home.into_os_string()),
            ("PATH", path),
            ("DHAT_OUT_DIR", root.path().as_os_str().to_os_string()),
        ];
        Self { root, env }
    }

    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    fn user_key(&self) -> PathBuf {
        self.home().join(".x0x/user.key")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    async fn x0x(&self, args: &[&str]) -> Run {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_x0x"));
        command
            .env_clear()
            .envs(self.env.iter().map(|(key, value)| (key, value)))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = command
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", env!("CARGO_BIN_EXE_x0x")));
        let output = tokio::time::timeout(CLI_TIMEOUT, child.wait_with_output())
            .await
            .unwrap_or_else(|_| {
                panic!("`x0x {}` did not finish in {CLI_TIMEOUT:?}", args.join(" "))
            })
            .expect("wait for x0x");
        Run {
            status: output.status,
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    async fn ok(&self, args: &[&str]) -> Run {
        let run = self.x0x(args).await;
        assert!(
            run.status.success(),
            "`x0x {}` exited {:?}\n{}",
            args.join(" "),
            run.code(),
            run.all()
        );
        run
    }

    /// The new-owner path a friend's agent takes: fresh owner key, daemon
    /// started, agents enrolled, no hooks and no test message.
    async fn setup_new_owner(&self) {
        self.ok(&[
            "setup",
            "--yes",
            "--new-owner",
            "--no-recovery-phrase",
            "--no-test",
            "--no-hooks",
        ])
        .await;
    }

    async fn agent_json(&self) -> Value {
        self.ok(&["--json", "agent"]).await.json()
    }

    async fn agent_id(&self) -> String {
        field_str(&self.agent_json().await, "agent_id")
    }

    async fn user_id(&self) -> String {
        field_str(&self.agent_json().await, "user_id")
    }

    /// `x0x onboard --card-file`: returns (stdout recipe, card link).
    async fn onboard_card(&self, file: &Path) -> (String, String) {
        let run = self
            .ok(&["onboard", "--card-file", &file.display().to_string()])
            .await;
        let card = std::fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("read card {}: {e}", file.display()))
            .trim()
            .to_string();
        (run.stdout, card)
    }

    /// The daemon pid recorded by this install, if any.
    fn daemon_pid(&self) -> Option<u32> {
        let linux = self.home().join(".local/share/x0x");
        let data = if linux.exists() {
            linux
        } else {
            self.home().join("Library/Application Support/x0x")
        };
        std::fs::read_to_string(data.join("instance.lock"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    fn stop_blocking(&self) {
        let _ = std::process::Command::new(env!("CARGO_BIN_EXE_x0x"))
            .env_clear()
            .envs(self.env.iter().map(|(key, value)| (key, value)))
            .arg("stop")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let Some(pid) = self.daemon_pid() else {
            return;
        };
        let pid = pid.to_string();
        for _ in 0..100 {
            if !process_is_alive(&pid) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = std::process::Command::new("kill")
            .args(["-9", &pid])
            .status();
    }
}

impl Drop for Computer {
    fn drop(&mut self) {
        self.stop_blocking();
    }
}

fn process_is_alive(pid: &str) -> bool {
    let zombie = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| stat.rsplit(") ").next().map(|rest| rest.starts_with('Z')))
        .unwrap_or(false);
    !zombie
        && std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
}

fn plane(tag: &str) -> String {
    format!("x0x-test-b4-{tag}-{}", rand::random::<u32>())
}

fn field_str(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing string field {key:?} in {value}"))
        .to_string()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Decode the JSON body of an `x0x://agent/...` card link.
fn decode_card(link: &str) -> Value {
    let body = link
        .strip_prefix(CARD_PREFIX)
        .unwrap_or_else(|| panic!("card link lacks {CARD_PREFIX}: {:.40}", link));
    let bytes = URL_SAFE_NO_PAD
        .decode(body)
        .unwrap_or_else(|e| panic!("card link is not base64url: {e}"));
    serde_json::from_slice(&bytes).expect("card body is JSON")
}

fn trust_of(contacts: &Value, agent_id: &str) -> Option<String> {
    contacts
        .get("contacts")?
        .as_array()?
        .iter()
        .find(|c| c.get("agent_id").and_then(Value::as_str) == Some(agent_id))
        .and_then(|c| c.get("trust_level").and_then(Value::as_str))
        .map(str::to_string)
}

// ---------------------------------------------------------------------------
// (a) `x0x agent --json`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn agent_json_reports_ids_as_64_lowercase_hex() {
    let c = Computer::new(&plane("agent"));
    c.setup_new_owner().await;
    let run = c.ok(&["--json", "agent"]).await;
    let v = run.json();
    assert_eq!(v.get("ok"), Some(&Value::Bool(true)), "{}", run.all());
    for key in ["agent_id", "machine_id", "user_id"] {
        let id = field_str(&v, key);
        assert!(is_hex64(&id), "{key} is not 64 lowercase hex: {id:?}");
    }
    let words = field_str(&v, "user_words");
    assert_eq!(
        words.split_whitespace().count(),
        4,
        "user_words should be four words: {words:?}"
    );
    assert!(
        v.get("user_identity_consented")
            .is_some_and(Value::is_boolean),
        "user_identity_consented must be a boolean: {v}"
    );
    // The owner key on disk is the one the daemon reports.
    let inspect = c.ok(&["--json", "user-id", "inspect"]).await.json();
    assert_eq!(field_str(&inspect, "user_id"), field_str(&v, "user_id"));
}

// ---------------------------------------------------------------------------
// (b) `x0x onboard --card-file`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn onboard_writes_signed_card_without_dial_addresses() {
    let c = Computer::new(&plane("onboard"));
    c.setup_new_owner().await;
    let me = c.agent_json().await;
    let file = c.path("x0x-invite-card.txt");
    let (recipe, card) = c.onboard_card(&file).await;

    assert!(
        card.starts_with(CARD_PREFIX),
        "card file must hold an {CARD_PREFIX} link, got {:.40}",
        card
    );
    assert!(
        !card.contains(char::is_whitespace),
        "card link has whitespace"
    );
    let body = decode_card(&card);
    assert_eq!(field_str(&body, "agent_id"), field_str(&me, "agent_id"));
    assert_eq!(field_str(&body, "user_id"), field_str(&me, "user_id"));
    let addresses = body.get("addresses").and_then(Value::as_array);
    assert!(
        addresses.is_none_or(Vec::is_empty),
        "onboard card must omit dial addresses: {addresses:?}"
    );

    assert!(
        recipe.contains(&field_str(&me, "agent_id")),
        "recipe names the inviter's agent id:\n{recipe}"
    );
    assert!(
        recipe.contains("--trust trusted"),
        "recipe tells the friend to import with --trust trusted:\n{recipe}"
    );
}

// ---------------------------------------------------------------------------
// (c) + (d) import trust default, and cross-owner DM readiness
// ---------------------------------------------------------------------------

#[tokio::test]
async fn import_defaults_to_known_with_hint_and_trusted_is_dm_ready() {
    let shared = plane("friend");
    let inviter = Computer::new(&shared);
    let known = Computer::new(&shared);
    let trusted = Computer::new(&shared);
    for c in [&inviter, &known, &trusted] {
        c.setup_new_owner().await;
    }
    let inviter_id = inviter.agent_id().await;
    let known_id = known.agent_id().await;
    let trusted_id = trusted.agent_id().await;

    let card_file = inviter.path("card.txt");
    let (_, card) = inviter.onboard_card(&card_file).await;

    // (c) default import: Known, with the stderr hint naming the agent.
    let run = known.ok(&["agent", "import", &card]).await;
    assert!(
        run.stdout.contains("trust_level: Known"),
        "default import must record Known\n{}",
        run.all()
    );
    let hint = format!(
        "imported at known, which does not deliver DMs; run: x0x trust set {inviter_id} trusted"
    );
    assert!(
        run.stderr.contains(&hint),
        "missing stderr hint {hint:?}\n{}",
        run.all()
    );

    // (c) explicit --trust trusted: Trusted, no hint.
    let run = trusted
        .ok(&["agent", "import", &card, "--trust", "trusted"])
        .await;
    assert!(
        run.stdout.contains("trust_level: Trusted"),
        "--trust trusted must record Trusted\n{}",
        run.all()
    );
    assert!(
        !run.stderr.contains("imported at known"),
        "trusted import must not print the known hint\n{}",
        run.all()
    );

    let contacts = known.ok(&["--json", "contacts"]).await.json();
    assert_eq!(trust_of(&contacts, &inviter_id).as_deref(), Some("known"));
    let contacts = trusted.ok(&["--json", "contacts"]).await.json();
    assert_eq!(trust_of(&contacts, &inviter_id).as_deref(), Some("trusted"));

    // The inviter records both friends as trusted so it can reach them; the
    // receiving side's trust is what decides delivery.
    for friend in [&known, &trusted] {
        let link = friend
            .ok(&["agent", "card", "--include-local-addresses"])
            .await
            .stdout
            .lines()
            .find(|l| l.starts_with(CARD_PREFIX))
            .expect("card link line")
            .trim()
            .to_string();
        inviter
            .ok(&["agent", "import", &link, "--trust", "trusted"])
            .await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;

    // (d) the Known recipient refuses the inviter's DM.
    let run = inviter
        .x0x(&["--json", "direct", "send", &known_id, "hello known friend"])
        .await;
    assert_eq!(run.code(), Some(1), "DM to a Known importer\n{}", run.all());
    assert!(
        run.stderr.contains("recipient_rejected")
            && run.stderr.contains("reject_unverified_sender")
            && run.stderr.contains("HTTP 403"),
        "expected recipient_rejected / reject_unverified_sender / HTTP 403\n{}",
        run.all()
    );

    // (d) the Trusted recipient accepts it.
    let run = inviter
        .ok(&[
            "--json",
            "direct",
            "send",
            &trusted_id,
            "hello trusted friend",
        ])
        .await;
    let sent = run.json();
    assert_eq!(sent.get("ok"), Some(&Value::Bool(true)), "{}", run.all());

    let scope = format!("dm:{inviter_id}");
    let mut delivered = false;
    for _ in 0..20 {
        let history = trusted
            .ok(&["--json", "history", "list", &scope, "--limit", "20"])
            .await
            .json();
        delivered = history
            .get("records")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|r| {
                r.get("direction").and_then(Value::as_str) == Some("Inbound")
                    && r.get("content_type").and_then(Value::as_str) == Some("text/plain")
                    && r.get("author_agent").and_then(Value::as_str) == Some(inviter_id.as_str())
                    && r.get("payload")
                        .and_then(Value::as_str)
                        .and_then(|p| base64::engine::general_purpose::STANDARD.decode(p).ok())
                        .is_some_and(|b| b == b"hello trusted friend")
            });
        if delivered {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(delivered, "trusted recipient did not record the inbound DM");

    let history = known
        .ok(&["--json", "history", "list", &scope, "--limit", "20"])
        .await
        .json();
    let leaked = history
        .get("records")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|r| {
            r.get("direction").and_then(Value::as_str) == Some("Inbound")
                && r.get("content_type").and_then(Value::as_str) == Some("text/plain")
        });
    assert!(!leaked, "Known recipient stored the refused DM: {history}");
}

// ---------------------------------------------------------------------------
// (e) `x0x setup` re-run and --new-owner refusal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn setup_rerun_is_idempotent_and_new_owner_refuses_existing_key() {
    let c = Computer::new(&plane("setup"));
    c.ok(&["user-id", "create"]).await;
    let before = std::fs::read(c.user_key()).expect("user.key");

    // --new-owner refuses before the daemon has ever run.
    let run = c
        .x0x(&[
            "setup",
            "--yes",
            "--new-owner",
            "--no-recovery-phrase",
            "--no-test",
            "--no-hooks",
        ])
        .await;
    assert_eq!(run.code(), Some(1), "{}", run.all());
    assert!(
        run.stderr
            .contains("refusing --new-owner: this install already has owner"),
        "{}",
        run.all()
    );
    assert_eq!(std::fs::read(c.user_key()).expect("user.key"), before);

    let first = c.ok(&["setup", "--yes", "--no-test", "--no-hooks"]).await;
    assert!(
        !first.stdout.contains("Everything is in place"),
        "{}",
        first.all()
    );
    assert_eq!(std::fs::read(c.user_key()).expect("user.key"), before);

    let second = c.ok(&["setup", "--yes", "--no-test", "--no-hooks"]).await;
    assert!(
        second
            .stdout
            .contains("Everything is in place. Nothing to change."),
        "re-running setup must be a no-op\n{}",
        second.all()
    );
    assert_eq!(std::fs::read(c.user_key()).expect("user.key"), before);

    // --new-owner also refuses while the daemon runs.
    let run = c
        .x0x(&[
            "setup",
            "--yes",
            "--new-owner",
            "--no-recovery-phrase",
            "--no-test",
            "--no-hooks",
        ])
        .await;
    assert_eq!(run.code(), Some(1), "{}", run.all());
    assert!(
        run.stderr
            .contains("refusing --new-owner: this install already has owner"),
        "{}",
        run.all()
    );
    assert_eq!(std::fs::read(c.user_key()).expect("user.key"), before);
}

// ---------------------------------------------------------------------------
// (f) `x0x user-id adopt`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn user_id_adopt_validates_and_needs_yes_to_switch_owner() {
    let c = Computer::new(&plane("adopt"));
    c.ok(&["user-id", "create"]).await;
    let original = std::fs::read(c.user_key()).expect("user.key");

    // No source: the key on disk already matches the recorded owner.
    let run = c.ok(&["--json", "user-id", "adopt"]).await;
    let v = run.json();
    assert_eq!(v.get("already_matched"), Some(&Value::Bool(true)), "{v}");
    assert_eq!(v.get("copied_source"), Some(&Value::Bool(false)), "{v}");
    assert!(is_hex64(&field_str(&v, "user_id")), "{v}");
    let original_id = field_str(&v, "user_id");

    // Another owner's key, stored elsewhere.
    let other = c.path("other-user.key");
    c.ok(&["user-id", "create", &other.display().to_string()])
        .await;
    let other_bytes = std::fs::read(&other).expect("other key");
    let other_id = field_str(
        &c.ok(&["--json", "user-id", "inspect", &other.display().to_string()])
            .await
            .json(),
        "user_id",
    );
    assert_ne!(other_id, original_id);

    // Switching owner without --yes and without a terminal is refused.
    let run = c
        .x0x(&["user-id", "adopt", &other.display().to_string()])
        .await;
    assert_eq!(run.code(), Some(1), "{}", run.all());
    assert!(
        run.stderr.contains("refusing to switch owner")
            && run.stderr.contains("without an interactive terminal"),
        "{}",
        run.all()
    );
    assert_eq!(std::fs::read(c.user_key()).expect("user.key"), original);

    // Corrupt and missing sources are refused and change nothing.
    let bad = c.path("bad.key");
    std::fs::write(&bad, b"garbage").expect("write bad key");
    let missing = c.path("missing.key");
    for source in [&bad, &missing] {
        let run = c
            .x0x(&["user-id", "adopt", &source.display().to_string(), "--yes"])
            .await;
        assert_eq!(run.code(), Some(1), "{}", run.all());
        assert!(
            run.stderr.contains("invalid user identity file"),
            "{}",
            run.all()
        );
        assert_eq!(std::fs::read(c.user_key()).expect("user.key"), original);
    }

    // With --yes the other key becomes this install's owner.
    let run = c
        .ok(&[
            "--json",
            "user-id",
            "adopt",
            &other.display().to_string(),
            "--yes",
        ])
        .await;
    let v = run.json();
    assert_eq!(field_str(&v, "user_id"), other_id, "{v}");
    assert_eq!(
        v.get("previous_user_id").and_then(Value::as_str),
        Some(original_id.as_str()),
        "{v}"
    );
    assert_eq!(v.get("copied_source"), Some(&Value::Bool(true)), "{v}");
    assert_eq!(std::fs::read(c.user_key()).expect("user.key"), other_bytes);
    let mode = std::fs::metadata(c.user_key())
        .expect("stat user.key")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "adopted user.key must be private");
}

// ---------------------------------------------------------------------------
// (g) `x0x names owner add` / `x0x names resolve`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn names_owner_add_and_resolve_human_labels() {
    let c = Computer::new(&plane("names"));
    c.setup_new_owner().await;
    let me = c.agent_json().await;
    let my_agent = field_str(&me, "agent_id");
    let my_user = field_str(&me, "user_id");

    // A friend's owner id: any valid 64-hex user id works for a petname.
    let friend = Computer::new(&plane("names-friend"));
    friend.ok(&["user-id", "create"]).await;
    let friend_user = field_str(
        &friend.ok(&["--json", "user-id", "inspect"]).await.json(),
        "user_id",
    );

    let run = c
        .ok(&["--json", "names", "owner", "add", "alice", &friend_user])
        .await;
    let v = run.json();
    assert_eq!(v.get("bound"), Some(&Value::Bool(true)), "{v}");
    assert_eq!(field_str(&v, "label"), "alice");
    assert_eq!(field_str(&v, "user_id"), friend_user);

    let v = c
        .ok(&["--json", "names", "owner", "add", "alice", &friend_user])
        .await
        .json();
    assert_eq!(
        v.get("bound"),
        Some(&Value::Bool(false)),
        "re-binding the same petname is a no-op: {v}"
    );

    for (label, user, expect) in [
        ("me", friend_user.as_str(), "reserved label: me"),
        ("Alice", friend_user.as_str(), "labels are lowercase"),
        ("bob", "xyz", "expected 64 hex chars"),
    ] {
        let run = c.x0x(&["names", "owner", "add", label, user]).await;
        assert_eq!(run.code(), Some(1), "{label}: {}", run.all());
        assert!(run.stderr.contains(expect), "{label}: {}", run.all());
    }

    let list = c.ok(&["--json", "names", "list"]).await.json();
    let owners = list
        .get("owners")
        .and_then(Value::as_array)
        .expect("owners array");
    assert_eq!(owners.len(), 1, "only the valid petname is stored: {list}");
    assert_eq!(field_str(&owners[0], "label"), "alice");

    // A bare label is not a resolvable name.
    let run = c.x0x(&["names", "resolve", "alice"]).await;
    assert_eq!(run.code(), Some(1), "{}", run.all());
    assert!(
        run.stderr
            .contains("expected [agent:|machine:]<label>.<owner>"),
        "{}",
        run.all()
    );

    // Own agent under its display name: `<display-name>.me`.
    c.ok(&["profile", "set", "--display-name", "bobagent"])
        .await;
    c.ok(&["announce", "--include-user", "--consent"]).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let run = c.ok(&["--json", "names", "resolve", "bobagent.me"]).await;
    let v = run.json();
    assert_eq!(v.get("ok"), Some(&Value::Bool(true)), "{v}");
    assert_eq!(field_str(&v, "agent_id"), my_agent, "{v}");
    assert_eq!(field_str(&v, "owner_user_id"), my_user, "{v}");
    assert_eq!(field_str(&v, "name"), "agent:bobagent.me", "{v}");
    assert_eq!(v.get("newly_pinned"), Some(&Value::Bool(true)), "{v}");

    // Second resolve returns the same binding, now already pinned.
    let v = c
        .ok(&["--json", "names", "resolve", "bobagent.me"])
        .await
        .json();
    assert_eq!(field_str(&v, "agent_id"), my_agent, "{v}");
    assert_eq!(v.get("newly_pinned"), Some(&Value::Bool(false)), "{v}");
}

// ---------------------------------------------------------------------------
// (h) `x0x grant dm` without a terminal
// ---------------------------------------------------------------------------

/// On `origin/main` (0444a1e17) `x0x grant dm` runs without a terminal: it
/// issues the grant, reports `skipped_agents` and prints the announce hint on
/// stderr.
///
/// v0.67 note: David's side plans to make `grant dm` TTY-only and fail closed
/// when stdin is not a terminal. Once that lands, this test must change: the
/// non-TTY call below should then exit non-zero, issue no grant, and print the
/// refusal that tells the owner to run it interactively.
#[tokio::test]
async fn grant_dm_without_tty_issues_grant_on_main() {
    let owner = Computer::new(&plane("grant"));
    owner.setup_new_owner().await;
    let friend = Computer::new(&plane("grant-friend"));
    friend.ok(&["user-id", "create"]).await;
    let friend_user = field_str(
        &friend.ok(&["--json", "user-id", "inspect"]).await.json(),
        "user_id",
    );
    let owner_user = owner.user_id().await;

    let run = owner
        .ok(&["--json", "grant", "dm", "--user", &friend_user])
        .await;
    let v = run.json();
    assert_eq!(v.get("ok"), Some(&Value::Bool(true)), "{v}");
    let grant = v.get("grant").expect("grant object");
    assert_eq!(field_str(grant, "owner"), owner_user, "{v}");
    assert_eq!(
        grant
            .get("grantee")
            .and_then(|g| g.get("user"))
            .and_then(Value::as_str),
        Some(friend_user.as_str()),
        "{v}"
    );
    assert_eq!(field_str(grant, "status"), "active", "{v}");
    assert!(is_hex64(&field_str(grant, "grant_id")), "{v}");
    assert!(
        grant
            .get("caps")
            .and_then(Value::as_array)
            .is_some_and(|caps| caps.iter().any(|c| c.as_str() == Some("dm"))),
        "{v}"
    );
    let skipped = v
        .get("skipped_agents")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("skipped_agents array missing: {v}"));
    for entry in skipped {
        assert!(is_hex64(&field_str(entry, "agent_id")), "{entry}");
        assert!(!field_str(entry, "reason").is_empty(), "{entry}");
    }
    // No consent to announce yet, so the CLI says how to fix that.
    assert_eq!(
        v.get("user_identity_consented"),
        Some(&Value::Bool(false)),
        "{v}"
    );
    assert!(
        run.stderr
            .contains("hint: this daemon has not consented to announce its user identity")
            && run.stderr.contains("x0x announce --include-user --consent"),
        "{}",
        run.all()
    );

    let grant_id = field_str(grant, "grant_id");
    let list = owner.ok(&["--json", "grant", "list"]).await.json();
    assert!(
        list.get("grants")
            .and_then(Value::as_array)
            .is_some_and(|g| g
                .iter()
                .any(|g| g.get("grant_id").and_then(Value::as_str) == Some(grant_id.as_str()))),
        "issued grant is listed: {list}"
    );
}
