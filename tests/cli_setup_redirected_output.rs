//! #2666: `x0x setup --yes` prints its summary when stdin, stdout and
//! stderr are redirected, as they are over SSH or in a capturing caller, and
//! the caller sees end-of-file when setup exits even though the daemon that
//! setup started keeps running.
//!
//! On Windows a background child inherits every inheritable handle of its
//! parent, so a daemon started by setup used to hold the caller's output
//! pipes open. A caller that reads until end-of-file then waited for as long
//! as the daemon ran, and the output never arrived.
//!
//! Ignored like every daemon-backed test. Run it with
//! `cargo test --test cli_setup_redirected_output -- --ignored`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long a redirected `x0x setup` may take to reach end-of-file.
const EOF_TIMEOUT: Duration = Duration::from_secs(180);

struct Output {
    status: Option<std::process::ExitStatus>,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

fn isolated_command(root: &Path, args: &[&str]) -> Command {
    let home = root.join("home");
    let x0x_home = root.join("x0x-home");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_x0x"));
    cmd.args(args)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("X0X_HOME", &x0x_home)
        .env("APPDATA", home.join("AppData").join("Roaming"))
        .env("LOCALAPPDATA", home.join("AppData").join("Local"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local").join("share"))
        .env("DHAT_OUT_DIR", root);
    cmd
}

/// Runs `x0x` with stdin, stdout and stderr redirected to pipes, and
/// waits for end-of-file on both output pipes and for the process to exit,
/// up to the time limit.
fn run_redirected(root: &Path, args: &[&str]) -> Output {
    let mut child = isolated_command(root, args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn x0x");
    let mut out_pipe = child.stdout.take().expect("stdout pipe");
    let mut err_pipe = child.stderr.take().expect("stderr pipe");
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + EOF_TIMEOUT;
    let mut status = None;
    let mut timed_out = false;
    loop {
        if status.is_none() {
            status = child.try_wait().expect("wait for x0x");
        }
        if status.is_some() && out_reader.is_finished() && err_reader.is_finished() {
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if timed_out {
        let _ = child.kill();
        let _ = child.wait();
    }
    // Reap the child on every path.
    let _ = child.wait();
    // Keep whatever arrived, also on the timeout path. A reader thread ends
    // once every write end of its pipe is closed; the daemon that setup
    // started is stopped by the test's cleanup.
    let stdout = if out_reader.is_finished() {
        String::from_utf8_lossy(&out_reader.join().expect("stdout reader")).into_owned()
    } else {
        String::new()
    };
    let stderr = if err_reader.is_finished() {
        String::from_utf8_lossy(&err_reader.join().expect("stderr reader")).into_owned()
    } else {
        String::new()
    };
    Output {
        status,
        stdout,
        stderr,
        timed_out,
    }
}

fn write_offline_config(root: &Path) {
    let home = root.join("home");
    let config = format!(
        "bind_address = \"127.0.0.1:0\"\napi_address = \"127.0.0.1:0\"\n\
         bootstrap_peers = []\nnetwork_id = \"x0x-2666-{}\"\nmdns_enabled = false\n\
         log_level = \"warn\"\n\n[update]\nenabled = false\n",
        std::process::id()
    );
    for dir in [
        home.join(".config").join("x0x"),
        home.join("Library").join("Application Support").join("x0x"),
        home.join("AppData").join("Roaming").join("x0x"),
    ] {
        std::fs::create_dir_all(&dir).expect("mkdir config dir");
        std::fs::write(dir.join("config.toml"), &config).expect("write config");
    }
    std::fs::create_dir_all(root.join("x0x-home")).expect("mkdir x0x home");
}

/// Whether a daemon recorded itself somewhere under the test root.
fn holds_daemon_record(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if holds_daemon_record(&path) {
                return true;
            }
        } else if matches!(
            path.file_name().and_then(|n| n.to_str()),
            Some("instance.lock" | "api.port")
        ) {
            return true;
        }
    }
    false
}

struct StopDaemon<'a>(&'a Path);

impl Drop for StopDaemon<'_> {
    fn drop(&mut self) {
        let _ = isolated_command(self.0, &["stop"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[test]
#[ignore = "starts x0xd"]
fn setup_yes_with_redirected_stdio_prints_its_summary_and_reaches_eof() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    write_offline_config(root);
    let _stop = StopDaemon(root);

    let dry = run_redirected(root, &["setup", "--yes", "--dry-run", "--no-test"]);
    assert!(
        !dry.timed_out,
        "setup --yes --dry-run did not reach end-of-file"
    );
    assert!(
        dry.status.is_some_and(|s| s.success()),
        "dry run failed: {:?}\n{}\n{}",
        dry.status,
        dry.stdout,
        dry.stderr
    );
    assert!(
        dry.stdout.contains("Dry run: nothing was changed."),
        "dry run printed no summary:\n{}\n{}",
        dry.stdout,
        dry.stderr
    );

    // This run starts the daemon in the background. The caller must still
    // see end-of-file once setup exits.
    let setup = run_redirected(root, &["setup", "--yes", "--no-test"]);
    assert!(
        !setup.timed_out,
        "setup --yes did not reach end-of-file while the daemon it started kept running (#2666)"
    );
    assert!(
        setup.status.is_some_and(|s| s.success()),
        "setup failed: {:?}\n{}\n{}",
        setup.status,
        setup.stdout,
        setup.stderr
    );
    assert!(
        !setup.stdout.trim().is_empty(),
        "setup --yes printed nothing"
    );
    // The hang needs a daemon that setup started and that keeps running.
    assert!(
        holds_daemon_record(root),
        "setup did not leave a running daemon behind, so the test cannot show #2666 is fixed"
    );
    for line in ["x0x setup connects the AI agents", "Next steps:"] {
        assert!(
            setup.stdout.contains(line),
            "missing {line:?} in:\n{}\n{}",
            setup.stdout,
            setup.stderr
        );
    }

    // A second run changes nothing and must print its summary too.
    let again = run_redirected(root, &["setup", "--yes", "--no-test"]);
    assert!(
        !again.timed_out,
        "second setup --yes did not reach end-of-file"
    );
    assert!(
        again.status.is_some_and(|s| s.success()),
        "second setup failed: {:?}\n{}\n{}",
        again.status,
        again.stdout,
        again.stderr
    );
    assert!(
        again.stdout.contains("Next steps:"),
        "second run printed no summary:\n{}\n{}",
        again.stdout,
        again.stderr
    );
}
