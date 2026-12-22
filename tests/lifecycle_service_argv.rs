//! The real `x0xd service` / `x0xd admin` side of the lifecycle contract
//! (docs/x0xd-service-contract.md), and the `--help` goldens of the shimmed
//! `x0x` commands. No daemon starts and nothing is installed: every run uses
//! a scratch HOME and only commands that read local files or fail early.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const X0X: &str = env!("CARGO_BIN_EXE_x0x");
const X0XD: &str = env!("CARGO_BIN_EXE_x0xd");

fn golden(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/lifecycle")
        .join(format!("{name}.txt"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn run_in(home: &Path, bin: &str, args: &[&str]) -> Output {
    let mut command = Command::new(bin);
    command
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("X0X_HOME", home.join(".x0x"))
        .stdin(std::process::Stdio::null());
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    for key in [
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
        .output()
        .unwrap_or_else(|e| panic!("run {bin} {args:?}: {e}"))
}

fn scratch_home() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("scratch home");
    let home = dir.path().to_path_buf();
    (dir, home)
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn x0x_help_of_every_shimmed_command_is_unchanged() {
    let (_dir, home) = scratch_home();
    for (golden_name, args) in [
        ("x0x_start", &["start", "--help"][..]),
        ("x0x_stop", &["stop", "--help"]),
        ("x0x_restart", &["restart", "--help"]),
        ("x0x_instances", &["instances", "--help"]),
        ("x0x_doctor", &["doctor", "--help"]),
        ("x0x_autostart", &["autostart", "--help"]),
        (
            "x0x_identity_rebuild-revocation-store",
            &["identity", "rebuild-revocation-store", "--help"],
        ),
    ] {
        let output = run_in(&home, X0X, args);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        assert_eq!(stdout(&output), golden(golden_name), "x0x {args:?} --help");
    }
}

#[test]
fn x0xd_lifecycle_help_matches_the_goldens() {
    let (_dir, home) = scratch_home();
    for (golden_name, args) in [
        ("x0xd_service", &["service", "--help"][..]),
        ("x0xd_service_start", &["service", "start", "--help"]),
        ("x0xd_service_stop", &["service", "stop", "--help"]),
        ("x0xd_service_restart", &["service", "restart", "--help"]),
        (
            "x0xd_service_autostart",
            &["service", "autostart", "--help"],
        ),
        (
            "x0xd_service_autostart-repair",
            &["service", "autostart-repair", "--help"],
        ),
        (
            "x0xd_service_autostart-remove",
            &["service", "autostart-remove", "--help"],
        ),
        (
            "x0xd_service_instances",
            &["service", "instances", "--help"],
        ),
        ("x0xd_service_doctor", &["service", "doctor", "--help"]),
        ("x0xd_admin", &["admin", "--help"]),
        (
            "x0xd_admin_identity_install-revocation-store",
            &["admin", "identity", "install-revocation-store", "--help"],
        ),
    ] {
        let output = run_in(&home, X0XD, args);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        assert_eq!(stdout(&output), golden(golden_name), "x0xd {args:?}");
    }
}

#[test]
fn x0xd_service_version_prints_the_probe_line() {
    let (_dir, home) = scratch_home();
    let output = run_in(&home, X0XD, &["service", "--version"]);
    assert!(output.status.success());
    assert_eq!(
        stdout(&output),
        format!(
            "{}\n",
            x0x_api::service_contract::version_line(env!("CARGO_PKG_VERSION"))
        )
    );
    assert_eq!(
        x0x_api::service_contract::parse_version_line(&stdout(&output)),
        x0x_api::service_contract::ProbeLine::Contract {
            x0xd_version: env!("CARGO_PKG_VERSION"),
            contract: x0x_api::service_contract::CONTRACT_VERSION,
        }
    );
}

#[test]
fn x0xd_plain_version_line_is_unchanged() {
    let (_dir, home) = scratch_home();
    let output = run_in(&home, X0XD, &["--version"]);
    assert!(output.status.success());
    assert_eq!(
        stdout(&output),
        format!("x0xd {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn x0xd_usage_errors_exit_two_with_nothing_on_stdout() {
    let (_dir, home) = scratch_home();
    for args in [
        &["service", "bogus"][..],
        &["service"],
        &["admin", "identity", "install-revocation-store"],
    ] {
        let output = run_in(&home, X0XD, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(stdout(&output), "", "{args:?}");
        assert!(!stderr(&output).is_empty(), "{args:?}");
    }
}

#[test]
fn x0xd_command_errors_exit_one_with_the_cli_error_line() {
    let (_dir, home) = scratch_home();
    let output = run_in(
        &home,
        X0XD,
        &[
            "admin",
            "identity",
            "install-revocation-store",
            "--carrier=v3",
            "--empty",
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "");
    assert_eq!(
        stderr(&output),
        "error: --empty needs --confirm-empty. That flag is the operator's evidence that the set is complete\n"
    );
}

#[test]
fn x0x_and_x0xd_print_the_same_bytes_for_a_shimmed_command() {
    let (_dir, home) = scratch_home();
    let via_cli = run_in(&home, X0X, &["instances"]);
    let direct = run_in(&home, X0XD, &["service", "instances"]);
    assert_eq!(via_cli.status.code(), Some(0), "{}", stderr(&via_cli));
    assert_eq!(direct.status.code(), Some(0));
    assert_eq!(stdout(&via_cli), "No running instances found.\n");
    assert_eq!(via_cli.stdout, direct.stdout);
    assert_eq!(via_cli.stderr, direct.stderr);

    let args = [
        "identity",
        "rebuild-revocation-store",
        "--carrier",
        "v3",
        "--empty",
    ];
    let via_cli = run_in(&home, X0X, &args);
    let direct = run_in(
        &home,
        X0XD,
        &[
            "admin",
            "identity",
            "install-revocation-store",
            "--carrier=v3",
            "--empty",
        ],
    );
    assert_eq!(via_cli.status.code(), Some(1));
    assert_eq!(via_cli.status.code(), direct.status.code());
    assert_eq!(via_cli.stdout, direct.stdout);
    assert_eq!(via_cli.stderr, direct.stderr);
}

#[test]
fn x0xd_service_doctor_handles_stopped_default_instance_and_dump_request() {
    let (_dir, home) = scratch_home();
    let via_cli = run_in(&home, X0X, &["--json", "doctor"]);
    let direct = run_in(&home, X0XD, &["service", "doctor", "--json"]);
    assert_eq!(via_cli.status.code(), Some(1));
    assert_eq!(via_cli.status.code(), direct.status.code());
    assert_eq!(via_cli.stdout, direct.stdout);
    assert_eq!(via_cli.stderr, direct.stderr);
    let report: serde_json::Value =
        serde_json::from_slice(&direct.stdout).expect("doctor --json must emit JSON");
    assert_eq!(report["ok"], false);
    assert_eq!(report["connectivity"]["status"], "fail");
    assert!(
        report["connectivity"]["detail"]
            .as_str()
            .is_some_and(|d| d.contains("Default instance 'x0x' is not running")),
        "unexpected connectivity detail: {report}"
    );

    let via_cli = run_in(&home, X0X, &["--dump-request", "doctor"]);
    let direct = run_in(&home, X0XD, &["service", "doctor", "--dump-request"]);
    assert_eq!(via_cli.status.code(), direct.status.code());
    assert_eq!(via_cli.stdout, direct.stdout);
    assert_eq!(via_cli.stderr, direct.stderr);
    let dump_out = stdout(&direct);
    assert!(
        dump_out.contains("\"method\":\"GET\"") && dump_out.contains("/health?detail=redacted"),
        "expected dumped /health request on stdout, got: {dump_out}"
    );
}

/// #2668: on Windows "x0x autostart" registers a per-user logon scheduled
/// task, so no autostart help text may name only systemd and launchd.
#[test]
fn issue2668_autostart_help_names_the_windows_scheduled_task() {
    let (_dir, home) = scratch_home();
    const STALE: &str = "(systemd/launchd)";
    const EXPECTED: &str = "(systemd, launchd or a Windows scheduled task)";
    for (bin, label, args) in [
        (X0X, "x0x", &["--help"][..]),
        (X0X, "x0x", &["help", "--all"][..]),
        (X0X, "x0x", &["autostart", "--help"][..]),
        (X0X, "x0x", &["help", "autostart"][..]),
        (X0XD, "x0xd", &["service", "--help"][..]),
        (X0XD, "x0xd", &["service", "autostart", "--help"][..]),
    ] {
        let output = run_in(&home, bin, args);
        assert!(
            output.status.success(),
            "{label} {args:?}: {}",
            stderr(&output)
        );
        // Collapse whitespace so a help renderer that wraps long lines
        // (for example at a narrow terminal width) cannot split the
        // description and fail, or hide the stale wording, across lines.
        let text = stdout(&output)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            !text.contains(STALE),
            "{label} {args:?} still says {STALE}:\n{text}"
        );
        assert!(
            text.contains("Configure daemon to start on boot"),
            "{label} {args:?} has no autostart description:\n{text}"
        );
        assert!(
            text.contains(EXPECTED),
            "{label} {args:?} autostart description lacks {EXPECTED}:\n{text}"
        );
    }
}
