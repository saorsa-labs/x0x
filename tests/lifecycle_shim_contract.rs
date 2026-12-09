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
fn every_shimmed_command_maps_to_its_x0xd_argv() {
    let fixture = Fixture::new(true);
    let cli = format!("--cli={}", fixture.x0x.display());
    let probe = current_probe_line();
    let cases: Vec<(Vec<&str>, Vec<&str>)> = vec![
        (vec!["start"], vec!["service", "start"]),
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
        &["autostart", "--remove"],
        &["instances"],
        &[
            "identity",
            "rebuild-revocation-store",
            "--carrier",
            "v3",
            "--empty",
            "--confirm-empty",
        ],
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
fn old_x0xd_doctor_prints_the_minimal_summary() {
    let fixture = Fixture::new(true);
    let output = fixture.run(&["doctor", "--json"], "x0xd 0.62.1", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(text(&output.stderr), "error: doctor detected failures\n");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("one JSON value");
    assert_eq!(report["ok"], false);
    assert_eq!(report["x0xd"]["status"], "fail");
    assert!(report["x0xd"]["detail"]
        .as_str()
        .unwrap()
        .contains("is too old for this x0x"));
    assert!(fixture.recorded_argv().is_none());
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
    let output = fixture.run(&["instances"], "x0xd 9.9.9 service-contract 2", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("speaks service contract 2"));
    assert!(fixture.recorded_argv().is_none());
}

#[test]
fn missing_x0xd_fails_and_doctor_prints_the_minimal_summary() {
    let fixture = Fixture::new(false);
    let not_found = "x0xd not found. Install it or ensure it's in the same directory as x0x.";

    let output = fixture.run(&["start"], "", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(text(&output.stdout), "");
    assert_eq!(text(&output.stderr), format!("error: {not_found}\n"));

    let output = fixture.run(&["doctor"], "", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        text(&output.stdout),
        format!(
            "Running diagnostics...\n\nx0xd: FAIL — {not_found}\n\nDiagnostics complete with failures.\n"
        )
    );
    assert_eq!(text(&output.stderr), "error: doctor detected failures\n");

    let output = fixture.run(&["--json", "doctor", "--bundle"], "", &[]);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("one JSON value");
    assert_eq!(
        report,
        serde_json::json!({"ok": false, "x0xd": {"status": "fail", "detail": not_found}})
    );
    assert_eq!(
        text(&output.stderr),
        "--bundle: no usable x0xd, so no bundle was written\nerror: doctor detected failures\n"
    );
}

#[test]
fn broken_x0xd_is_diagnosed() {
    let fixture = Fixture::new(true);
    let output = fixture.run(&["doctor"], "", &[("FAKE_PROBE_EXIT", "3")]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains(&format!(
            "x0xd: FAIL — x0xd at {} failed `x0xd service --version`",
            fixture.root.join("x0xd").display()
        )),
        "{stdout}"
    );

    let output = fixture.run(&["instances"], "not a version line", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("gave an unrecognised answer"));
    assert!(fixture.recorded_argv().is_none());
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
