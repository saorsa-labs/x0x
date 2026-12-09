//! Daemon lifecycle CLI commands.
//!
//! `x0x stop` talks to the daemon over HTTP. The other lifecycle commands
//! run in the sibling `x0xd` (`x0xd service ...`, `x0xd admin ...`) through
//! the argv, stdout, stderr and exit-code contract in
//! `docs/x0xd-service-contract.md`.

use anyhow::{Context, Result};
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use x0x_api::service_contract::{self, ProbeLine};

use crate::cli::{DaemonClient, OutputFormat};

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// `x0x stop` — POST /shutdown
pub async fn stop(client: &DaemonClient) -> Result<()> {
    client.ensure_running().await?;
    request_shutdown(client).await?;
    println!("Daemon shutting down.");
    Ok(())
}

/// Ask the daemon to shut down. Prints nothing.
pub(crate) async fn request_shutdown(client: &DaemonClient) -> Result<()> {
    match client.post_empty("/shutdown").await {
        Ok(_) => Ok(()),
        Err(e) => {
            // Connection reset is expected when the server shuts down.
            let msg = format!("{e:#}");
            if msg.contains("connection") || msg.contains("reset") || msg.contains("closed") {
                Ok(())
            } else {
                Err(e)
            }
        }
    }
}

/// `x0x start` — `x0xd service start`.
pub async fn start(name: Option<&str>, config: Option<&Path>, foreground: bool) -> Result<()> {
    run_x0xd(start_args(name, config, foreground)).await
}

/// `x0x autostart` — `x0xd service autostart`.
pub async fn autostart(name: Option<&str>, launcher: bool) -> Result<()> {
    run_x0xd(autostart_args(name, launcher, current_cli().as_deref())).await
}

/// `x0x autostart --repair` — `x0xd service autostart-repair`.
pub async fn autostart_repair(launcher: bool, dry_run: bool) -> Result<()> {
    run_x0xd(autostart_repair_args(
        launcher,
        dry_run,
        current_cli().as_deref(),
    ))
    .await
}

/// `x0x autostart --remove` — `x0xd service autostart-remove`.
pub async fn autostart_remove() -> Result<()> {
    run_x0xd(service_args("autostart-remove", None)).await
}

/// `x0x instances` — `x0xd service instances`.
pub async fn instances() -> Result<()> {
    run_x0xd(service_args("instances", None)).await
}

/// `x0x identity rebuild-revocation-store` —
/// `x0xd admin identity install-revocation-store`.
pub async fn rebuild_revocation_store(
    instance: Option<&str>,
    carrier: &str,
    from: Option<&Path>,
    empty: bool,
    confirm_empty: bool,
) -> Result<()> {
    run_x0xd(install_revocation_store_args(
        instance,
        carrier,
        from,
        empty,
        confirm_empty,
    ))
    .await
}

/// `x0x doctor` — `x0xd service doctor`.
///
/// When no usable `x0xd` is found, prints a one-check summary (`x0xd`) in
/// the same text or JSON form as the full report and fails.
pub async fn doctor(
    name: Option<&str>,
    api: Option<&str>,
    format: OutputFormat,
    dump_request: bool,
    bundle: Option<Option<&Path>>,
) -> Result<()> {
    let x0xd = match locate_x0xd().await {
        Ok(x0xd) => x0xd,
        Err(err) => {
            if bundle.is_some() {
                eprintln!("--bundle: no usable x0xd, so no bundle was written");
            }
            return x0xd_doctor_failure(format, &format!("{err:#}"), &mut std::io::stdout());
        }
    };
    exec_x0xd(&x0xd, doctor_args(name, api, format, dump_request, bundle))
}

fn x0xd_doctor_failure(format: OutputFormat, detail: &str, out: &mut dyn Write) -> Result<()> {
    match format {
        OutputFormat::Json => {
            let value = serde_json::json!({
                "ok": false,
                "x0xd": { "status": "fail", "detail": detail },
            });
            let text = serde_json::to_string_pretty(&value).context("serialize doctor JSON")?;
            writeln!(out, "{text}")?;
        }
        OutputFormat::Text => {
            writeln!(out, "Running diagnostics...\n")?;
            writeln!(out, "x0xd: FAIL — {detail}")?;
            writeln!(out)?;
            writeln!(out, "Diagnostics complete with failures.")?;
        }
    }
    anyhow::bail!("doctor detected failures")
}

fn current_cli() -> Option<PathBuf> {
    std::env::current_exe().ok()
}

fn flag_value(flag: &str, value: impl AsRef<OsStr>) -> OsString {
    let mut arg = OsString::from(format!("--{flag}="));
    arg.push(value);
    arg
}

fn service_args(command: &str, name: Option<&str>) -> Vec<OsString> {
    let mut args = vec![OsString::from("service"), OsString::from(command)];
    if let Some(name) = name {
        args.push(flag_value("name", name));
    }
    args
}

fn start_args(name: Option<&str>, config: Option<&Path>, foreground: bool) -> Vec<OsString> {
    let mut args = service_args("start", name);
    if let Some(config) = config {
        args.push(flag_value("config", config));
    }
    if foreground {
        args.push("--foreground".into());
    }
    args
}

fn autostart_args(name: Option<&str>, launcher: bool, cli: Option<&Path>) -> Vec<OsString> {
    let mut args = service_args("autostart", name);
    if launcher {
        args.push("--launcher".into());
    }
    if let Some(cli) = cli {
        args.push(flag_value("cli", cli));
    }
    args
}

fn autostart_repair_args(launcher: bool, dry_run: bool, cli: Option<&Path>) -> Vec<OsString> {
    let mut args = service_args("autostart-repair", None);
    if launcher {
        args.push("--launcher".into());
    }
    if dry_run {
        args.push("--dry-run".into());
    }
    if let Some(cli) = cli {
        args.push(flag_value("cli", cli));
    }
    args
}

fn doctor_args(
    name: Option<&str>,
    api: Option<&str>,
    format: OutputFormat,
    dump_request: bool,
    bundle: Option<Option<&Path>>,
) -> Vec<OsString> {
    let mut args = service_args("doctor", name);
    if let Some(api) = api {
        args.push(flag_value("api", api));
    }
    if matches!(format, OutputFormat::Json) {
        args.push("--json".into());
    }
    if dump_request {
        args.push("--dump-request".into());
    }
    match bundle {
        None => {}
        Some(None) => args.push("--bundle".into()),
        Some(Some(path)) => args.push(flag_value("bundle", path)),
    }
    args
}

fn install_revocation_store_args(
    instance: Option<&str>,
    carrier: &str,
    from: Option<&Path>,
    empty: bool,
    confirm_empty: bool,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("admin"),
        OsString::from("identity"),
        OsString::from("install-revocation-store"),
    ];
    if let Some(name) = instance {
        args.push(flag_value("name", name));
    }
    args.push(flag_value("carrier", carrier));
    if let Some(from) = from {
        args.push(flag_value("from", from));
    }
    if empty {
        args.push("--empty".into());
    }
    if confirm_empty {
        args.push("--confirm-empty".into());
    }
    args
}

async fn run_x0xd(args: Vec<OsString>) -> Result<()> {
    let x0xd = locate_x0xd().await?;
    exec_x0xd(&x0xd, args)
}

/// Find the sibling `x0xd` and check that it has the service contract.
async fn locate_x0xd() -> Result<PathBuf> {
    let x0xd = find_x0xd()?;
    let x0xd_version = probe_x0xd(&x0xd).await?;
    if let Some(warning) = older_x0xd_warning(&x0xd, &x0xd_version) {
        eprintln!("{warning}");
    }
    Ok(x0xd)
}

async fn probe_x0xd(x0xd: &Path) -> Result<String> {
    let mut command = tokio::process::Command::new(x0xd);
    command
        .args(["service", "--version"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(PROBE_TIMEOUT, command.output())
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "x0xd at {} did not answer `x0xd service --version` within {}s",
                x0xd.display(),
                PROBE_TIMEOUT.as_secs()
            )
        })?
        .with_context(|| format!("x0xd at {} could not be run", x0xd.display()))?;
    if !output.status.success() {
        anyhow::bail!(
            "x0xd at {} failed `x0xd service --version` ({})",
            x0xd.display(),
            output.status
        );
    }
    probe_verdict(x0xd, &String::from_utf8_lossy(&output.stdout))
}

fn probe_verdict(x0xd: &Path, stdout: &str) -> Result<String> {
    match service_contract::parse_version_line(stdout) {
        ProbeLine::Contract {
            x0xd_version,
            contract,
        } if contract == service_contract::CONTRACT_VERSION => Ok(x0xd_version.to_string()),
        ProbeLine::Contract {
            x0xd_version,
            contract,
        } => anyhow::bail!(
            "x0xd {x0xd_version} at {} speaks service contract {contract}; this x0x {CLI_VERSION} needs contract {}. Install x0x and x0xd from the same release",
            x0xd.display(),
            service_contract::CONTRACT_VERSION
        ),
        ProbeLine::Legacy { x0xd_version } => anyhow::bail!(
            "x0xd {x0xd_version} at {} is too old for this x0x {CLI_VERSION}: it has no `service` subcommand, which x0x start, autostart, instances, doctor and identity rebuild-revocation-store need. Install x0x and x0xd from the same release",
            x0xd.display()
        ),
        ProbeLine::Unrecognised => anyhow::bail!(
            "x0xd at {} gave an unrecognised answer to `x0xd service --version`",
            x0xd.display()
        ),
    }
}

fn older_x0xd_warning(x0xd: &Path, x0xd_version: &str) -> Option<String> {
    let daemon = semver::Version::parse(x0xd_version).ok()?;
    let cli = semver::Version::parse(CLI_VERSION).ok()?;
    (daemon < cli).then(|| {
        format!(
            "warning: x0xd {x0xd_version} at {} is older than x0x {CLI_VERSION}. Install x0x and x0xd from the same release",
            x0xd.display()
        )
    })
}

#[cfg(unix)]
fn exec_x0xd(x0xd: &Path, args: Vec<OsString>) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let err = std::process::Command::new(x0xd).args(args).exec();
    anyhow::bail!("failed to exec {}: {err}", x0xd.display())
}

#[cfg(not(unix))]
fn exec_x0xd(x0xd: &Path, args: Vec<OsString>) -> Result<()> {
    #[cfg(windows)]
    let _ctrl_c = tokio::signal::windows::ctrl_c();
    let code = wait_for_x0xd(x0xd, args)?;
    std::process::exit(code)
}

#[cfg(not(unix))]
fn wait_for_x0xd(x0xd: &Path, args: Vec<OsString>) -> Result<i32> {
    let status = std::process::Command::new(x0xd)
        .args(args)
        .status()
        .with_context(|| format!("failed to run {}", x0xd.display()))?;
    Ok(status.code().unwrap_or(1))
}

/// Candidate file names for the daemon binary: `x0xd.exe` on Windows
/// (releases ship `x0xd.exe`), bare `x0xd` everywhere else.
fn x0xd_binary_names() -> &'static [&'static str] {
    if cfg!(windows) {
        &["x0xd.exe", "x0xd"]
    } else {
        &["x0xd"]
    }
}

/// Find the x0xd binary.
fn find_x0xd() -> Result<std::path::PathBuf> {
    // Same directory as x0x binary.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in x0xd_binary_names() {
                let candidate = dir.join(name);
                if candidate.exists() {
                    return Ok(candidate);
                }
            }
        }
    }

    // Search PATH.
    for name in x0xd_binary_names() {
        if let Ok(path) = which::which(name) {
            return Ok(path);
        }
    }

    anyhow::bail!("x0xd not found. Install it or ensure it's in the same directory as x0x.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(args: Vec<OsString>) -> Vec<String> {
        args.into_iter()
            .map(|arg| arg.into_string().unwrap())
            .collect()
    }

    #[test]
    fn start_maps_to_service_start() {
        assert_eq!(strings(start_args(None, None, false)), ["service", "start"]);
        assert_eq!(
            strings(start_args(
                Some("alice"),
                Some(Path::new("/etc/x0x/a b.toml")),
                true
            )),
            [
                "service",
                "start",
                "--name=alice",
                "--config=/etc/x0x/a b.toml",
                "--foreground"
            ]
        );
    }

    #[test]
    fn autostart_passes_the_cli_path() {
        assert_eq!(
            strings(autostart_args(
                Some("alice"),
                true,
                Some(Path::new("/opt/x0x/bin/x0x"))
            )),
            [
                "service",
                "autostart",
                "--name=alice",
                "--launcher",
                "--cli=/opt/x0x/bin/x0x"
            ]
        );
        assert_eq!(
            strings(autostart_args(None, false, None)),
            ["service", "autostart"]
        );
        assert_eq!(
            strings(autostart_repair_args(
                true,
                true,
                Some(Path::new("/opt/x0x/bin/x0x"))
            )),
            [
                "service",
                "autostart-repair",
                "--launcher",
                "--dry-run",
                "--cli=/opt/x0x/bin/x0x"
            ]
        );
    }

    #[test]
    fn doctor_maps_the_global_flags_and_bundle_forms() {
        assert_eq!(
            strings(doctor_args(None, None, OutputFormat::Text, false, None)),
            ["service", "doctor"]
        );
        assert_eq!(
            strings(doctor_args(
                Some("alice"),
                Some("127.0.0.1:12700"),
                OutputFormat::Json,
                true,
                Some(None)
            )),
            [
                "service",
                "doctor",
                "--name=alice",
                "--api=127.0.0.1:12700",
                "--json",
                "--dump-request",
                "--bundle"
            ]
        );
        assert_eq!(
            strings(doctor_args(
                None,
                None,
                OutputFormat::Text,
                false,
                Some(Some(Path::new("-b.json")))
            )),
            ["service", "doctor", "--bundle=-b.json"]
        );
    }

    #[test]
    fn rebuild_revocation_store_maps_to_admin_install() {
        assert_eq!(
            strings(install_revocation_store_args(
                Some("alice"),
                "v3",
                Some(Path::new("/tmp/r.bin")),
                false,
                false
            )),
            [
                "admin",
                "identity",
                "install-revocation-store",
                "--name=alice",
                "--carrier=v3",
                "--from=/tmp/r.bin"
            ]
        );
        assert_eq!(
            strings(install_revocation_store_args(None, "v1", None, true, true)),
            [
                "admin",
                "identity",
                "install-revocation-store",
                "--carrier=v1",
                "--empty",
                "--confirm-empty"
            ]
        );
    }

    #[test]
    fn probe_verdict_accepts_only_the_current_contract() {
        let x0xd = Path::new("/opt/x0x/x0xd");
        assert_eq!(
            probe_verdict(x0xd, "x0xd 9.9.9 service-contract 1\n").unwrap(),
            "9.9.9"
        );
        let legacy = format!("{:#}", probe_verdict(x0xd, "x0xd 0.62.1\n").unwrap_err());
        assert!(
            legacy.contains("x0xd 0.62.1 at /opt/x0x/x0xd is too old"),
            "{legacy}"
        );
        assert!(legacy.contains("no `service` subcommand"), "{legacy}");
        let future = format!(
            "{:#}",
            probe_verdict(x0xd, "x0xd 9.9.9 service-contract 2\n").unwrap_err()
        );
        assert!(future.contains("speaks service contract 2"), "{future}");
        let garbage = format!("{:#}", probe_verdict(x0xd, "hello\n").unwrap_err());
        assert!(garbage.contains("unrecognised answer"), "{garbage}");
    }

    #[test]
    fn older_x0xd_warns_and_same_or_newer_does_not() {
        let x0xd = Path::new("/opt/x0x/x0xd");
        assert!(older_x0xd_warning(x0xd, "0.0.1")
            .unwrap()
            .starts_with("warning: x0xd 0.0.1 at /opt/x0x/x0xd is older than x0x "));
        assert_eq!(older_x0xd_warning(x0xd, CLI_VERSION), None);
        assert_eq!(older_x0xd_warning(x0xd, "999.0.0"), None);
        assert_eq!(older_x0xd_warning(x0xd, "not-a-version"), None);
    }

    #[test]
    fn missing_x0xd_doctor_summary_keeps_the_doctor_forms() {
        let mut text = Vec::new();
        let err =
            x0xd_doctor_failure(OutputFormat::Text, "x0xd not found.", &mut text).unwrap_err();
        assert_eq!(format!("{err:#}"), "doctor detected failures");
        assert_eq!(
            String::from_utf8(text).unwrap(),
            "Running diagnostics...\n\nx0xd: FAIL — x0xd not found.\n\nDiagnostics complete with failures.\n"
        );

        let mut json = Vec::new();
        x0xd_doctor_failure(OutputFormat::Json, "x0xd not found.", &mut json).unwrap_err();
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "ok": false,
                "x0xd": { "status": "fail", "detail": "x0xd not found." }
            })
        );
    }

    use crate::cli::commands::test_support::start_mock_server;
    #[tokio::test]
    async fn stop_sends_shutdown_request() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = stop(&client).await;
        assert!(result.is_ok(), "stop should succeed: {:?}", result);
    }
}

#[cfg(test)]
#[cfg(windows)]
mod windows_exec_regressions {
    use super::wait_for_x0xd;
    use std::ffi::OsString;
    use std::path::Path;

    fn exit_code_of_cmd(code: i32) -> i32 {
        wait_for_x0xd(
            Path::new("cmd"),
            vec![OsString::from("/C"), OsString::from(format!("exit {code}"))],
        )
        .expect("run cmd")
    }

    #[test]
    fn shim_exit_keeps_ex_tempfail() {
        assert_eq!(exit_code_of_cmd(75), 75);
    }

    #[test]
    fn shim_exit_keeps_the_upgrade_request() {
        assert_eq!(exit_code_of_cmd(100), 100);
    }

    #[test]
    fn shim_exit_keeps_other_failures() {
        assert_eq!(exit_code_of_cmd(3), 3);
    }
}
