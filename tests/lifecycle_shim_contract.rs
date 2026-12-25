//! The `x0x` side of the lifecycle contract (docs/x0xd-service-contract.md),
//! run against a fake `x0xd` shell script next to a link of the real `x0x`.
//! The fake records its argv and exits with a chosen code; no real `x0xd`
//! runs and no daemon starts.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

const FAKE_X0XD: &str = r#"#!/bin/sh
if [ "$#" -eq 2 ] && [ "$1" = service ] && [ "$2" = --version ]; then
  if [ -n "$FAKE_PROBE_EXIT" ]; then
    exit "$FAKE_PROBE_EXIT"
  fi
  printf '%s\n' "$FAKE_PROBE_LINE"
  exit 0
fi
for arg in "$@"; do
  printf '%s\n' "$arg" >> "$FAKE_ARGV"
done
printf 'fake stdout\n'
printf 'fake stderr\n' >&2
exit "${FAKE_EXIT:-0}"
"#;

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    x0x: PathBuf,
    argv: PathBuf,
}

impl Fixture {
    fn new(with_x0xd: bool) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("lifecycle-shim")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("fixture dir");
        let root = dir.path().canonicalize().expect("canonical fixture dir");
        let x0x = root.join("x0x");
        if std::fs::hard_link(env!("CARGO_BIN_EXE_x0x"), &x0x).is_err() {
            std::fs::copy(env!("CARGO_BIN_EXE_x0x"), &x0x).expect("copy x0x");
        }
        if with_x0xd {
            let fake = root.join("x0xd");
            std::fs::write(&fake, FAKE_X0XD).expect("write fake x0xd");
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake x0xd");
        }
        std::fs::create_dir(root.join("empty-path")).expect("empty PATH dir");
        std::fs::create_dir(root.join("home")).expect("scratch home");
        let argv = root.join("argv");
        Self {
            _dir: dir,
            root,
            x0x,
            argv,
        }
    }

    fn run(&self, args: &[&str], probe_line: &str, envs: &[(&str, &str)]) -> Output {
        let mut command = Command::new(&self.x0x);
        command
            .args(args)
            .env_clear()
            .env("HOME", self.root.join("home"))
            .env("X0X_HOME", self.root.join("home/.x0x"))
            .env("PATH", self.root.join("empty-path"))
            .env("FAKE_ARGV", &self.argv)
            .env("FAKE_PROBE_LINE", probe_line)
            .stdin(std::process::Stdio::null());
        for (key, value) in envs {
            command.env(key, value);
        }
        command.output().expect("run x0x")
    }

    fn recorded_argv(&self) -> Option<Vec<String>> {
        let text = std::fs::read_to_string(&self.argv).ok()?;
        std::fs::remove_file(&self.argv).expect("reset argv record");
        Some(text.lines().map(str::to_string).collect())
    }
}

fn current_probe_line() -> String {
    x0x_api::service_contract::version_line(env!("CARGO_PKG_VERSION"))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn stop_for_good_with_api_is_refused_before_anything_runs() {
    let fixture = Fixture::new(true);
    let out = fixture.run(
        &["--api", "127.0.0.1:9", "stop", "--for-good"],
        &current_probe_line(),
        &[],
    );
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("--for-good does not manage a daemon specified with --api"),
        "{stderr}"
    );
    assert_eq!(fixture.recorded_argv(), None);
}

#[test]
fn every_shimmed_command_maps_to_its_x0xd_argv() {
    let fixture = Fixture::new(true);
    let cli = format!("--cli={}", fixture.x0x.display());
    let probe = current_probe_line();
    let cases: Vec<(Vec<&str>, Vec<&str>)> = vec![
        (vec!["start"], vec!["service", "start"]),
        (vec!["stop"], vec!["service", "stop"]),
        (
            vec!["--name", "alice", "--json", "stop", "--for-good"],
            vec!["service", "stop", "--name=alice", "--for-good", "--json"],
        ),
        (vec!["restart"], vec!["service", "restart"]),
        (
            vec!["--name", "alice", "restart"],
            vec!["service", "restart", "--name=alice"],
        ),
        (
            vec![
                "--name",
                "alice",
                "start",
                "--config",
                "/etc/x0x/a b.toml",
                "--foreground",
            ],
            vec![
                "service",
                "start",
                "--name=alice",
                "--config=/etc/x0x/a b.toml",
                "--foreground",
            ],
        ),
        (
            vec!["--name", "alice", "autostart", "--launcher"],
            vec![
                "service",
                "autostart",
                "--name=alice",
                "--launcher",
                cli.as_str(),
            ],
        ),
        (
            vec!["autostart", "--repair", "--launcher", "--dry-run"],
            vec![
                "service",
                "autostart-repair",
                "--launcher",
                "--dry-run",
                cli.as_str(),
            ],
        ),
        (
            vec!["autostart", "--remove"],
            vec!["service", "autostart-remove"],
        ),
        (vec!["instances"], vec!["service", "instances"]),
        (vec!["doctor"], vec!["service", "doctor"]),
        (
            vec!["--json", "--api", "127.0.0.1:9", "doctor", "--bundle"],
            vec![
                "service",
                "doctor",
                "--api=127.0.0.1:9",
                "--json",
                "--bundle",
            ],
        ),
        (
            vec![
                "--name",
                "alice",
                "--format",
                "json",
                "--dump-request",
                "doctor",
                "--bundle",
                "out.json",
            ],
            vec![
                "service",
                "doctor",
                "--name=alice",
                "--json",
                "--dump-request",
                "--bundle=out.json",
            ],
        ),
        (
            vec![
                "--name",
                "alice",
                "identity",
                "rebuild-revocation-store",
                "--carrier",
                "v3",
                "--from",
                "/tmp/r.bin",
            ],
            vec![
                "admin",
                "identity",
                "install-revocation-store",
                "--name=alice",
                "--carrier=v3",
                "--from=/tmp/r.bin",
            ],
        ),
        (
            vec![
                "identity",
                "rebuild-revocation-store",
                "--carrier",
                "v1",
                "--empty",
                "--confirm-empty",
            ],
            vec![
                "admin",
                "identity",
                "install-revocation-store",
                "--carrier=v1",
                "--empty",
                "--confirm-empty",
            ],
        ),
    ];
    for (args, expected) in cases {
        let output = fixture.run(&args, &probe, &[]);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
        assert_eq!(text(&output.stdout), "fake stdout\n", "{args:?}");
        assert_eq!(text(&output.stderr), "fake stderr\n", "{args:?}");
        assert_eq!(
            fixture.recorded_argv().expect("fake x0xd ran"),
            expected,
            "{args:?}"
        );
    }
}

#[test]
fn x0xd_exit_code_reaches_the_caller_unchanged() {
    let fixture = Fixture::new(true);
    let probe = current_probe_line();
    for code in ["0", "1", "2", "3", "75", "100"] {
        for args in [
            &["start", "--foreground"][..],
            &["instances"],
            &["doctor", "--json"],
        ] {
            let output = fixture.run(args, &probe, &[("FAKE_EXIT", code)]);
            assert_eq!(
                output.status.code(),
                Some(code.parse().unwrap()),
                "{args:?} exit {code}"
            );
            assert_eq!(text(&output.stdout), "fake stdout\n");
            assert_eq!(text(&output.stderr), "fake stderr\n");
            fixture.recorded_argv().expect("fake x0xd ran");
        }
    }
}

#[test]
fn old_x0xd_without_service_is_refused_before_any_lifecycle_argv() {
    let fixture = Fixture::new(true);
    for args in [
        &["start"][..],
        &["start", "--foreground"],
        &["autostart"],
        &["autostart", "--repair", "--dry-run"],
    ] {
        let output = fixture.run(args, "x0xd 0.62.1", &[]);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(text(&output.stdout), "", "{args:?}");
        let stderr = text(&output.stderr);
        assert!(
            stderr.starts_with(&format!(
                "error: x0xd 0.62.1 at {} is too old for this x0x ",
                fixture.root.join("x0xd").display()
            )),
            "{args:?}: {stderr}"
        );
        assert!(stderr.contains("no `service` subcommand"), "{stderr}");
        assert!(
            fixture.recorded_argv().is_none(),
            "{args:?}: old x0xd got lifecycle argv"
        );
    }
}

#[test]
fn unusable_x0xd_sends_the_fallback_commands_to_the_built_in_code() {
    let fixture = Fixture::new(true);
    let x0xd = fixture.root.join("x0xd");
    let x0xd = x0xd.display();
    let cli = env!("CARGO_PKG_VERSION");
    for (probe, envs, reason) in [
        (
            "x0xd 0.62.1",
            &[][..],
            format!("x0xd 0.62.1 at {x0xd} is too old for this x0x {cli}: it has no `service` subcommand, which x0x start and autostart need. Install x0x and x0xd from the same release"),
        ),
        (
            "x0xd 9.9.9 service-contract 2",
            &[],
            format!("x0xd 9.9.9 at {x0xd} speaks service contract 2; this x0x {cli} needs contract 1. Install x0x and x0xd from the same release"),
        ),
        (
            "not a version line",
            &[],
            format!("x0xd at {x0xd} gave an unrecognised answer to `x0xd service --version`"),
        ),
        (
            "",
            &[("FAKE_PROBE_EXIT", "3")],
            format!("x0xd at {x0xd} failed `x0xd service --version` (exit status: 3)"),
        ),
    ] {
        let output = fixture.run(&["instances"], probe, envs);
        assert_eq!(output.status.code(), Some(0), "{probe:?}");
        assert_eq!(text(&output.stdout), "No running instances found.\n");
        assert_eq!(text(&output.stderr), fallback_note("instances", &reason));
        assert!(fixture.recorded_argv().is_none(), "{probe:?}");
    }
}

#[test]
fn older_x0xd_with_the_contract_warns_and_runs() {
    let fixture = Fixture::new(true);
    let output = fixture.run(&["instances"], "x0xd 0.0.1 service-contract 1", &[]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stdout), "fake stdout\n");
    assert_eq!(
        text(&output.stderr),
        format!(
            "warning: x0xd 0.0.1 at {} is older than x0x {}. Install x0x and x0xd from the same release\nfake stderr\n",
            fixture.root.join("x0xd").display(),
            env!("CARGO_PKG_VERSION")
        )
    );
    assert_eq!(
        fixture.recorded_argv().expect("fake x0xd ran"),
        ["service", "instances"]
    );
}

#[test]
fn other_contract_revision_is_refused() {
    let fixture = Fixture::new(true);
    let output = fixture.run(&["start"], "x0xd 9.9.9 service-contract 2", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("speaks service contract 2"));
    assert!(fixture.recorded_argv().is_none());
}

#[test]
fn missing_x0xd_fails_start() {
    let fixture = Fixture::new(false);
    let output = fixture.run(&["start"], "", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(text(&output.stdout), "");
    assert_eq!(
        text(&output.stderr),
        "error: x0xd not found. Install it or ensure it's in the same directory as x0x.\n"
    );
}

#[test]
fn broken_x0xd_is_refused_for_start() {
    let fixture = Fixture::new(true);
    let output = fixture.run(&["start"], "", &[("FAKE_PROBE_EXIT", "3")]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains(&format!(
            "x0xd at {} failed `x0xd service --version`",
            fixture.root.join("x0xd").display()
        )),
        "{output:?}"
    );

    let output = fixture.run(&["start"], "not a version line", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("gave an unrecognised answer"));
    assert!(fixture.recorded_argv().is_none());
}

const NOT_FOUND: &str = "x0xd not found. Install it or ensure it's in the same directory as x0x.";

fn fallback_note(command: &str, reason: &str) -> String {
    format!(
        "warning: no usable x0xd found ({reason}); using the built-in x0x {command} fallback. This fallback will be removed in the next release.\n"
    )
}

#[cfg(target_os = "macos")]
const DATA_DIR: &str = "Library/Application Support";
#[cfg(target_os = "linux")]
const DATA_DIR: &str = ".local/share";

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn instances_fallback_without_x0xd() {
    let fixture = Fixture::new(false);
    let output = fixture.run(&["instances"], "", &[]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stdout), "No running instances found.\n");
    assert_eq!(text(&output.stderr), fallback_note("instances", NOT_FOUND));

    let ghost = fixture.root.join("home").join(DATA_DIR).join("x0x-ghost");
    std::fs::create_dir_all(&ghost).expect("instance dir");
    std::fs::write(ghost.join("api.port"), "").expect("empty api.port");
    let output = fixture.run(&["instances"], "", &[]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        text(&output.stdout),
        "NAME   API                    STATUS    \nghost                         stale     \n"
    );
    assert_eq!(text(&output.stderr), fallback_note("instances", NOT_FOUND));
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn autostart_remove_fallback_without_x0xd() {
    let fixture = Fixture::new(false);
    #[cfg(target_os = "linux")]
    {
        let fake = fixture.root.join("empty-path/systemctl");
        std::fs::write(&fake, "#!/bin/sh\nexit 0\n").expect("write fake systemctl");
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake systemctl");
    }
    let output = fixture.run(&["autostart", "--remove"], "", &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    #[cfg(target_os = "macos")]
    assert_eq!(text(&output.stdout), "Autostart removed (launchd)\n");
    #[cfg(target_os = "linux")]
    assert_eq!(text(&output.stdout), "Autostart removed (systemd)\n");
    assert_eq!(
        text(&output.stderr),
        fallback_note("autostart --remove", NOT_FOUND)
    );
}

#[test]
fn rebuild_revocation_store_fallback_without_x0xd() {
    let fixture = Fixture::new(false);
    let note = fallback_note("identity rebuild-revocation-store", NOT_FOUND);
    let rebuild = [
        "identity",
        "rebuild-revocation-store",
        "--carrier",
        "v3",
        "--empty",
        "--confirm-empty",
    ];

    let output = fixture.run(&rebuild[..5], "", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(text(&output.stdout), "");
    assert_eq!(
        text(&output.stderr),
        format!("{note}error: --empty needs --confirm-empty. That flag is the operator's evidence that the set is complete\n")
    );

    let home = fixture.root.join("home/.x0x");
    let output = fixture.run(&rebuild, "", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(text(&output.stdout), "");
    assert_eq!(
        text(&output.stderr),
        format!(
            "{note}error: identity directory {} does not exist\n",
            home.display()
        )
    );

    std::fs::create_dir(&home).expect("identity dir");
    let output = fixture.run(&rebuild, "", &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        text(&output.stdout),
        format!(
            "Validated and installed an empty revocations-v3.bin in {}.\nThe operator confirmed that this empty set is complete.\nThe quarantine file was left in place. Start x0xd again.\n",
            home.display()
        )
    );
    assert_eq!(text(&output.stderr), note);
    assert!(home.join("revocations-v3.bin").is_file());
}

#[test]
fn doctor_fallback_without_x0xd() {
    let fixture = Fixture::new(false);
    let note = fallback_note("doctor", NOT_FOUND);
    let data_dir = if cfg!(target_os = "macos") {
        fixture.root.join("home/Library/Application Support")
    } else {
        fixture.root.join("home/.local/share")
    };
    let port_file = data_dir.join("x0x-nobody/api.port");
    let unreachable = format!(
        "daemon not reachable: Named instance 'nobody' is not running (missing {}). Start it with: x0x --name nobody start",
        port_file.display()
    );

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn assert_supervisor_json(supervisor: &serde_json::Value) {
        assert_eq!(
            supervisor,
            &serde_json::json!({
                "detail": "not checked on this platform",
                "evidence": { "checked": false, "platform": std::env::consts::OS },
                "status": "ok",
            })
        );
    }

    #[cfg(target_os = "linux")]
    fn assert_supervisor_json(supervisor: &serde_json::Value) {
        let status = supervisor["status"].as_str();
        assert!(
            matches!(status, Some("ok" | "warn")),
            "supervisor status must be ok or warn, got: {supervisor}"
        );
        let detail = supervisor["detail"].as_str().unwrap_or("");
        assert!(
            !detail.is_empty(),
            "supervisor detail must be non-empty: {supervisor}"
        );
        assert!(
            supervisor["evidence"].is_object(),
            "supervisor evidence must be an object: {supervisor}"
        );
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn assert_supervisor_text_line(line: &str) {
        assert!(
            !line.contains('\n'),
            "unexpected multiline supervisor: {line:?}"
        );
        assert_eq!(line, "Supervisor: OK — not checked on this platform");
    }

    #[cfg(target_os = "linux")]
    fn assert_supervisor_text_line(line: &str) {
        assert!(
            !line.contains('\n'),
            "unexpected multiline supervisor: {line:?}"
        );
        let suffix = line
            .strip_prefix("Supervisor: OK — ")
            .or_else(|| line.strip_prefix("Supervisor: WARN — "))
            .unwrap_or_else(|| panic!("supervisor line must be OK or WARN, got: {line:?}"));
        assert!(
            !suffix.is_empty(),
            "supervisor detail must be non-empty: {line:?}"
        );
    }

    #[cfg(target_os = "macos")]
    fn assert_supervisor_json(supervisor: &serde_json::Value) {
        assert_eq!(supervisor["status"], "ok", "{supervisor}");
        let detail = supervisor["detail"].as_str().unwrap_or("");
        assert!(
            detail == "no x0xd LaunchAgent installed"
                || detail.starts_with("no x0xd LaunchAgent installed;")
                || detail.starts_with("skipped:"),
            "unexpected macOS supervisor detail: {supervisor}"
        );
        assert!(supervisor["evidence"].is_object() || supervisor["evidence"].is_null());
    }

    #[cfg(target_os = "macos")]
    fn assert_supervisor_text_line(line: &str) {
        assert!(
            !line.contains('\n'),
            "unexpected multiline supervisor: {line:?}"
        );
        assert!(
            line == "Supervisor: OK — no x0xd LaunchAgent installed"
                || line.starts_with("Supervisor: OK — no x0xd LaunchAgent installed;")
                || line.starts_with("Supervisor: OK — skipped:"),
            "unexpected macOS supervisor line: {line:?}"
        );
    }

    let output = fixture.run(&["--name", "nobody", "--json", "doctor"], "", &[]);
    assert_eq!(output.status.code(), Some(1));
    let mut report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON value");
    let skipped = serde_json::json!({"detail": "skipped: daemon unreachable", "status": "fail"});
    let supervisor = report
        .as_object_mut()
        .expect("JSON object")
        .remove("supervisor")
        .expect("supervisor field");
    assert_supervisor_json(&supervisor);
    assert_eq!(
        report,
        serde_json::json!({
            "connectivity": {"detail": unreachable, "status": "fail"},
            "key_health": skipped,
            "ok": false,
            "secret_files": {"detail": "not created yet, the daemon has not run once", "status": "ok"},
            "store_integrity": skipped,
            "upgrade": skipped,
        })
    );
    assert_eq!(
        text(&output.stderr),
        format!("{note}error: doctor detected failures\n")
    );

    let output = fixture.run(&["--name", "nobody", "doctor"], "", &[]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = text(&output.stdout);
    let prefix = format!(
        "Running diagnostics...\n\nConnectivity: FAIL — {unreachable}\nKey health: FAIL — skipped: daemon unreachable\nStore integrity: FAIL — skipped: daemon unreachable\nUpgrade: FAIL — skipped: daemon unreachable\n"
    );
    let suffix = "\nSecret files: OK — not created yet, the daemon has not run once\n\nDiagnostics complete with failures.\n";
    let supervisor_line = stdout
        .strip_prefix(&prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .unwrap_or_else(|| panic!("unexpected doctor output: {stdout:?}"));
    assert_supervisor_text_line(supervisor_line);
    assert_eq!(
        text(&output.stderr),
        format!("{note}error: doctor detected failures\n")
    );

    let default_port_file = data_dir.join("x0x/api.port");
    let default_unreachable = format!(
        "daemon not reachable: Default instance 'x0x' is not running (missing {}). Start it with: x0x start",
        default_port_file.display()
    );
    let output = fixture.run(&["--json", "doctor"], "", &[]);
    assert_eq!(output.status.code(), Some(1));
    let mut report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON value");
    let supervisor = report
        .as_object_mut()
        .expect("JSON object")
        .remove("supervisor")
        .expect("supervisor field");
    assert_supervisor_json(&supervisor);
    assert_eq!(
        report,
        serde_json::json!({
            "connectivity": {"detail": default_unreachable, "status": "fail"},
            "key_health": skipped,
            "ok": false,
            "secret_files": {"detail": "not created yet, the daemon has not run once", "status": "ok"},
            "store_integrity": skipped,
            "upgrade": skipped,
        })
    );
    assert_eq!(
        text(&output.stderr),
        format!("{note}error: doctor detected failures\n")
    );

    let output = fixture.run(&["--dump-request", "doctor"], "", &[]);
    let dump_out = text(&output.stdout);
    assert!(
        dump_out.contains("\"method\":\"GET\"") && dump_out.contains("/health?detail=redacted"),
        "expected dumped /health request on stdout, got: {dump_out}"
    );
    assert!(
        text(&output.stderr).starts_with(&note),
        "expected fallback warning, got: {}",
        text(&output.stderr)
    );
}

#[test]
fn stop_stays_in_the_cli() {
    let fixture = Fixture::new(true);
    let output = fixture.run(
        &["--api", "127.0.0.1:9", "--dump-request", "stop"],
        &current_probe_line(),
        &[("X0X_API_TOKEN", "unused")],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(text(&output.stdout).contains("/shutdown"), "{output:?}");
    assert!(fixture.recorded_argv().is_none(), "stop ran x0xd");
}
