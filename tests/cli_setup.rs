//! `x0x setup` end to end (#2424): the real `x0x` and `x0xd` binaries on a
//! computer that exists only inside a temp directory.
//!
//! Two stub programs stand in for the agent CLIs. `HOME` and `PATH` point
//! into the temp directory, so a run reads and changes no agent settings of
//! the person who runs the test. Every child process starts from an empty
//! environment.
//!
//! `#[ignore]`d like every daemon-backed test. Run it in the loopback-only
//! namespace:
//! `python3 scripts/dev/test-isolated.py nextest --all-features --test cli_setup -- --run-ignored all`.

#![cfg(unix)]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

#[path = "harness/src/daemon.rs"]
mod daemon;

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use daemon::DaemonFixture;

/// Hang guard for one CLI run. A first run restarts the daemon, which can
/// take most of a minute on a loaded machine.
const CLI_TIMEOUT: Duration = Duration::from_secs(240);

const CLAUDE_HOOK: &str = "x0x harness inbox --as claude --mode claude";
const GEMINI_HOOK: &str = "x0x harness inbox --as gemini --mode gemini";

struct Run {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

impl Run {
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }

    fn expect_success(self, what: &str) -> Self {
        assert!(
            self.status.success(),
            "{what} exited {:?}\nstdout:\n{}\nstderr:\n{}",
            self.status,
            self.stdout,
            self.stderr
        );
        self
    }
}

async fn run_x0x(env: &[(&str, OsString)], args: &[&str]) -> Run {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_x0x"));
    command
        .env_clear()
        .envs(env.iter().map(|(key, value)| (key, value)))
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = command
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {}: {e}", env!("CARGO_BIN_EXE_x0x")));
    let output = tokio::time::timeout(CLI_TIMEOUT, child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("`x0x {}` did not finish in {CLI_TIMEOUT:?}", args.join(" ")))
        .expect("wait for x0x");
    Run {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// A program that stands in for an agent CLI. Setup only needs it to exist.
fn stub_cli(dir: &Path, name: &str) {
    let path = dir.join(name);
    std::fs::write(&path, "#!/bin/sh\nexit 0\n").expect("write stub");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod stub");
}

/// `PATH` with the stub CLIs first, then the directory of the `x0x` under
/// test, so that the hook command `x0x` resolves as it does after an install.
fn path_with(bin: &Path) -> OsString {
    let x0x_dir = Path::new(env!("CARGO_BIN_EXE_x0x"))
        .parent()
        .expect("x0x has a directory");
    std::env::join_paths([bin, x0x_dir]).expect("join PATH")
}

fn args<'a>(parts: &[&[&'a str]]) -> Vec<&'a str> {
    parts.concat()
}

fn old_install_domain() -> String {
    ["x0x", "md"].join(".")
}

/// The files a second run must leave byte for byte as they are.
fn snapshot(files: &[PathBuf]) -> Vec<Vec<u8>> {
    files
        .iter()
        .map(|file| std::fs::read(file).unwrap_or_else(|e| panic!("read {}: {e}", file.display())))
        .collect()
}

/// A daemon that setup did not start is named with `--api`. Setup must not
/// restart it, must enrol and test on it once it has an owner, and must add
/// no hooks, because a hook talks to the default daemon.
#[tokio::test]
#[ignore = "starts x0xd"]
async fn setup_on_a_daemon_named_with_api_enrols_and_tests_but_never_restarts_it() {
    let mut fixture = DaemonFixture::start("cli-setup").await;
    let computer = tempfile::tempdir().expect("temp dir");
    let bin = computer.path().join("bin");
    let home = computer.path().join("home");
    std::fs::create_dir_all(&bin).expect("mkdir bin");
    std::fs::create_dir_all(&home).expect("mkdir home");
    stub_cli(&bin, "claude");
    stub_cli(&bin, "gemini");
    let identity = fixture.data_dir().join("identity");
    let env = [
        ("X0X_API_TOKEN", OsString::from(fixture.api_token())),
        ("X0X_HOME", identity.clone().into_os_string()),
        ("HOME", home.clone().into_os_string()),
        ("PATH", path_with(&bin)),
    ];
    let agents = ["--agent", "claude", "--agent", "gemini"];

    let api = fixture.api_addr().to_string();
    let refused = run_x0x(&env, &args(&[&["--api", &api, "setup", "--yes"], &agents])).await;
    assert!(
        !refused.status.success(),
        "an ownerless daemon must stop setup"
    );
    assert!(refused.stderr.contains("--api"), "{}", refused.stderr);
    assert!(
        refused.stderr.contains("x0x user-id create"),
        "{}",
        refused.stderr
    );
    assert!(!identity.join("user.key").exists());
    assert!(!identity.join("harnesses").exists());

    run_x0x(&env, &["user-id", "create"])
        .await
        .expect_success("x0x user-id create");
    fixture.restart().await;
    let api = fixture.api_addr().to_string();
    let setup = args(&[&["--api", &api, "setup"], &agents]);

    let first = run_x0x(&env, &args(&[&setup, &["--yes"]]))
        .await
        .expect_success("first x0x setup");
    for line in [
        "claude enrolled.",
        "gemini enrolled.",
        "Test message delivered: claude → gemini.",
        "Done. claude and gemini can message each other.",
        "No hooks were added",
    ] {
        assert!(
            first.stdout.contains(line),
            "missing {line:?} in:\n{}",
            first.stdout
        );
    }
    assert!(!first.stdout.contains("Owner key created"));
    assert!(!home.join(".claude").exists(), "no hook file under --api");
    assert!(!first.all().contains(&old_install_domain()));

    let registry: serde_json::Value = fixture
        .authed_client(Duration::from_secs(10))
        .get(fixture.url("/owner/harnesses"))
        .send()
        .await
        .expect("GET /owner/harnesses")
        .json()
        .await
        .expect("registry json");
    let entries = registry["harnesses"].as_array().expect("harnesses");
    for (label, cli, allow_foreign, foreign_profile) in [
        ("claude", bin.join("claude"), true, "text_only"),
        ("gemini", bin.join("gemini"), false, "off"),
    ] {
        let entry = entries
            .iter()
            .find(|entry| entry["label"] == label)
            .unwrap_or_else(|| panic!("{label} is not registered: {registry}"));
        assert_eq!(entry["auto_wake"], true);
        assert_eq!(entry["allow_foreign_wake"], allow_foreign);
        assert_eq!(entry["foreign_wake_profile"], foreign_profile);
        assert_eq!(entry["bin_path"].as_str(), cli.to_str());
    }

    let kept = [
        identity.join("harnesses/claude/state.json"),
        identity.join("harnesses/claude/rider.token"),
        identity.join("harnesses/gemini/state.json"),
        identity.join("user.key"),
    ];
    let before = snapshot(&kept);
    let second = run_x0x(&env, &setup)
        .await
        .expect_success("second x0x setup");
    assert!(second.stdout.contains(
        "Everything is in place. Setup will send one test message from claude to gemini."
    ));
    assert!(second.stdout.contains("claude is already enrolled."));
    assert!(second
        .stdout
        .contains("Test message delivered: claude → gemini."));
    assert_eq!(snapshot(&kept), before, "a second run rewrote a file");

    let json = run_x0x(&env, &args(&[&["--json"], &setup]))
        .await
        .expect_success("x0x --json setup");
    let report: serde_json::Value = serde_json::from_str(&json.stdout)
        .unwrap_or_else(|e| panic!("stdout is not one JSON value ({e}):\n{}", json.stdout));
    assert_eq!(report["ready"], true);
    assert_eq!(report["agents"].as_array().map(Vec::len), Some(2));
    assert_eq!(report["test_message"]["delivered"], true);
    assert!(json.stderr.contains("Everything is in place."));
}

/// A computer whose home directory is a temp directory: the default daemon,
/// its keys, its data and the agents' config files all live under it.
struct Computer {
    root: tempfile::TempDir,
    env: Vec<(&'static str, OsString)>,
}

impl Computer {
    fn new(agent_clis: &[&str]) -> Self {
        let root = tempfile::tempdir().expect("temp dir");
        let bin = root.path().join("bin");
        let home = root.path().join("home");
        std::fs::create_dir_all(&bin).expect("mkdir bin");
        for name in agent_clis {
            stub_cli(&bin, name);
        }
        // `x0x start` gives x0xd no flags, so the daemon is kept off every
        // network by its default config file alone: no seeds, no mDNS, a
        // private plane, no update check. Both paths are written because the
        // default config directory differs between Linux and macOS.
        let config = format!(
            "bind_address = \"127.0.0.1:0\"\napi_address = \"127.0.0.1:0\"\n\
             bootstrap_peers = []\nnetwork_id = \"x0x-test-{}\"\nmdns_enabled = false\n\
             log_level = \"warn\"\n\n[update]\nenabled = false\n",
            rand::random::<u32>()
        );
        for dir in [".config/x0x", "Library/Application Support/x0x"] {
            let dir = home.join(dir);
            std::fs::create_dir_all(&dir).expect("mkdir config dir");
            std::fs::write(dir.join("config.toml"), &config).expect("write config");
        }
        let env = vec![
            ("HOME", home.into_os_string()),
            ("PATH", path_with(&bin)),
            // An `--all-features` x0xd writes a heap profile where this
            // points when it exits; the default is the current directory.
            ("DHAT_OUT_DIR", root.path().as_os_str().to_os_string()),
        ];
        Self { root, env }
    }

    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    async fn x0x(&self, args: &[&str]) -> Run {
        run_x0x(&self.env, args).await
    }

    // `x0x start` returns after 5 seconds whether or not the daemon answers.
    // Without a port file the CLI asks the default port, which belongs to
    // another daemon if one runs on this machine.
    async fn wait_for_health(&self) {
        for _ in 0..120 {
            if self.data_dir().join("api.port").exists()
                && self.x0x(&["health"]).await.status.success()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("the daemon never answered /health");
    }

    fn data_dir(&self) -> PathBuf {
        let linux = self.home().join(".local/share/x0x");
        if linux.exists() {
            linux
        } else {
            self.home().join("Library/Application Support/x0x")
        }
    }

    fn daemon_pid(&self) -> Option<String> {
        let pid = std::fs::read_to_string(self.data_dir().join("instance.lock")).ok()?;
        pid.trim().parse::<u32>().ok().map(|pid| pid.to_string())
    }
}

// An exited daemon that nobody reaped still answers `kill -0`. Its state in
// `/proc` is `Z`; where there is no `/proc`, the exit is reaped by launchd.
fn process_is_alive(pid: &str) -> bool {
    let zombie = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| stat.rsplit(") ").next().map(|rest| rest.starts_with('Z')))
        .unwrap_or(false);
    !zombie
        && std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
}

impl Drop for Computer {
    // The CLI started this daemon, so no child handle owns it. Stop it
    // through the CLI, then kill whatever still holds the data directory.
    fn drop(&mut self) {
        let pid = self.daemon_pid();
        let _ = std::process::Command::new(env!("CARGO_BIN_EXE_x0x"))
            .env_clear()
            .envs(self.env.iter().map(|(key, value)| (key, value)))
            .arg("stop")
            .output();
        let Some(pid) = pid.or_else(|| self.daemon_pid()) else {
            return;
        };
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

/// The newcomer path: the installer has started the daemon, there is no
/// owner key, and two agent CLIs are installed. One `x0x setup --yes` must
/// end with two enrolled, hooked agents that exchanged a message — through a
/// real stop and start of `x0xd`.
#[tokio::test]
#[ignore = "starts and restarts x0xd"]
async fn setup_takes_a_fresh_install_to_two_agents_that_exchanged_a_message() {
    let computer = Computer::new(&["claude", "gemini"]);
    let agents = ["--agent", "claude", "--agent", "gemini"];
    computer.x0x(&["start"]).await.expect_success("x0x start");
    computer.wait_for_health().await;
    let first_pid = computer.daemon_pid().expect("the daemon recorded its pid");

    let setup = computer
        .x0x(&args(&[&["setup", "--yes"], &agents]))
        .await
        .expect_success("x0x setup --yes");
    for line in [
        "Create your owner key at",
        "Restart the x0x daemon, so that it loads the owner key.",
        "Owner key created:",
        "Back up this file now. It is your owner key",
        "Daemon restarted. It holds your owner key.",
        "claude enrolled.",
        "gemini enrolled.",
        "Hook added:",
        "Test message delivered: claude → gemini.",
        "Done. claude and gemini can message each other.",
        "Restart Claude Code and Gemini CLI. They load the hook at start.",
    ] {
        assert!(
            setup.stdout.contains(line),
            "missing {line:?} in:\n{}",
            setup.all()
        );
    }
    assert!(!setup.all().contains(&old_install_domain()));
    assert!(
        !setup.stdout.contains("your PATH does not have it"),
        "x0x is on PATH here:\n{}",
        setup.stdout
    );

    let home = computer.home();
    let claude_settings = home.join(".claude/settings.json");
    let gemini_settings = home.join(".gemini/settings.json");
    let claude: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&claude_settings).expect("claude settings"))
            .expect("claude settings are JSON");
    assert!(claude["hooks"]["SessionStart"]
        .to_string()
        .contains(CLAUDE_HOOK));
    assert!(claude["hooks"]["UserPromptSubmit"]
        .to_string()
        .contains(CLAUDE_HOOK));
    assert!(std::fs::read_to_string(&gemini_settings)
        .expect("gemini settings")
        .contains(GEMINI_HOOK));

    let second_pid = computer
        .daemon_pid()
        .expect("the new daemon recorded its pid");
    assert_ne!(
        first_pid, second_pid,
        "setup must have replaced the daemon process"
    );
    assert!(!process_is_alive(&first_pid), "the first daemon still runs");
    assert!(process_is_alive(&second_pid), "the new daemon does not run");
    let key: serde_json::Value = serde_json::from_str(
        &computer
            .x0x(&["--json", "user-id", "inspect"])
            .await
            .expect_success("x0x user-id inspect")
            .stdout,
    )
    .expect("inspect json");
    let loaded: serde_json::Value = serde_json::from_str(
        &computer
            .x0x(&["--json", "agent", "user-id"])
            .await
            .expect_success("x0x agent user-id")
            .stdout,
    )
    .expect("user-id json");
    assert_eq!(
        loaded["user_id"], key["user_id"],
        "the daemon holds another key"
    );

    // Hooks run this command. It must work with the environment an agent
    // has, and the acknowledged test message must not show up in it.
    let inbox = computer
        .x0x(&["harness", "inbox", "--as", "gemini", "--mode", "gemini"])
        .await
        .expect_success("the gemini hook command");
    assert!(
        !inbox.stdout.contains("x0x setup test"),
        "the test message reached the agent:\n{}",
        inbox.stdout
    );

    let kept = [
        claude_settings,
        gemini_settings,
        home.join(".x0x/user.key"),
        computer.data_dir().join("harnesses/claude/state.json"),
        computer.data_dir().join("harnesses/gemini/rider.token"),
    ];
    let before = snapshot(&kept);

    // Setup has no hook format of its own: `x0x harness setup` finds each
    // hook in place and adds nothing.
    for tool in ["claude", "gemini"] {
        computer
            .x0x(&["harness", "setup", tool])
            .await
            .expect_success("x0x harness setup");
    }
    assert_eq!(
        snapshot(&kept),
        before,
        "`x0x harness setup` changed a hook that setup wrote"
    );

    let again = computer
        .x0x(&args(&[&["setup"], &agents]))
        .await
        .expect_success("second x0x setup, with no terminal and no --yes");
    assert!(again.stdout.contains(
        "Everything is in place. Setup will send one test message from claude to gemini."
    ));
    assert!(again
        .stdout
        .contains("Test message delivered: claude → gemini."));
    assert_eq!(snapshot(&kept), before, "a second run rewrote a file");
    assert_eq!(
        computer.daemon_pid().as_deref(),
        Some(second_pid.as_str()),
        "a second run must not restart the daemon"
    );
}

/// Stands in for a service manager with a restart policy, such as the
/// systemd unit that `x0x autostart` writes. It runs `x0xd` with the marker
/// of a supervised daemon and starts it again one second after each exit.
#[cfg(target_os = "linux")]
struct Supervisor {
    stop: tokio::sync::oneshot::Sender<()>,
    started: tokio::task::JoinHandle<Vec<u32>>,
}

#[cfg(target_os = "linux")]
impl Supervisor {
    fn start(computer: &Computer) -> Self {
        let env = computer.env.clone();
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let started = tokio::spawn(async move {
            let mut pids = Vec::new();
            loop {
                let mut x0xd = tokio::process::Command::new(env!("CARGO_BIN_EXE_x0xd"))
                    .env_clear()
                    .envs(env.iter().map(|(key, value)| (key, value)))
                    .env("X0X_SUPERVISED", "1")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                    .expect("spawn x0xd");
                pids.push(x0xd.id().expect("x0xd has a pid"));
                tokio::select! {
                    _ = x0xd.wait() => {}
                    _ = &mut stopped => {
                        let _ = x0xd.kill().await;
                        return pids;
                    }
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(1)) => {}
                    _ = &mut stopped => return pids,
                }
            }
        });
        Self { stop, started }
    }

    /// Stop the daemon. Returns the process id of each `x0xd` that this
    /// supervisor started, in order.
    async fn stop(self) -> Vec<u32> {
        let _ = self.stop.send(());
        self.started.await.expect("supervisor task")
    }
}

/// A daemon under a service manager comes back by itself after setup stops
/// it. Setup must wait for that daemon and start none of its own: a second
/// `x0xd` would take the data directory from the supervised one.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "starts and restarts x0xd"]
async fn setup_waits_for_a_service_manager_to_bring_the_daemon_back() {
    let computer = Computer::new(&["claude", "gemini"]);
    let supervisor = Supervisor::start(&computer);
    computer.wait_for_health().await;

    let setup = computer
        .x0x(&["setup", "--yes", "--agent", "claude", "--agent", "gemini"])
        .await
        .expect_success("x0x setup --yes");
    for line in [
        "Daemon restarted. It holds your owner key.",
        "Test message delivered: claude → gemini.",
    ] {
        assert!(
            setup.stdout.contains(line),
            "missing {line:?} in:\n{}",
            setup.all()
        );
    }
    assert!(!setup.all().contains(&old_install_domain()));

    let running = computer.daemon_pid().expect("the daemon recorded its pid");
    let started = supervisor.stop().await;
    assert_eq!(
        started.len(),
        2,
        "the supervisor must start x0xd again once, and only once: {started:?}"
    );
    assert_eq!(
        running,
        started[1].to_string(),
        "the daemon that runs after setup is not the supervisor's"
    );
}
