//! Daemon lifecycle CLI commands.
//!
//! The lifecycle commands run in the sibling `x0xd` (`x0xd service ...`,
//! `x0xd admin ...`) through the argv, stdout, stderr and exit-code contract
//! in `docs/x0xd-service-contract.md`. `x0x stop` runs `x0xd service stop`
//! for a local instance. It sends `POST /shutdown` itself with `--api` or
//! `--dump-request`, and, without `--for-good`, when `x0xd` is absent or
//! older than this `x0x`. For one release, `instances`,
//! `autostart --remove`, `doctor` and `identity rebuild-revocation-store`
//! run the built-in code in `lifecycle_fallback.rs` when no usable
//! `x0xd` is found.

use anyhow::{Context, Result};
use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use x0x_api::service_contract::{self, ProbeLine};

use super::lifecycle_fallback;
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

/// `x0x stop [--for-good]` for a local instance — runs `x0xd service stop`
/// when a current `x0xd` is available so supervisor inspection and unloading
/// reuse `src/lifecycle/service.rs`, falling back to HTTP `/shutdown` for plain
/// `stop` when `x0xd` is absent or older.
pub async fn stop_local(name: Option<&str>, format: OutputFormat, for_good: bool) -> Result<()> {
    let args = stop_args(name, format, for_good);
    if !for_good {
        if let Ok(x0xd) = find_x0xd() {
            if let Ok(version) = probe_x0xd(&x0xd).await {
                if older_x0xd_warning(&x0xd, &version).is_none() {
                    return exec_x0xd(&x0xd, args);
                }
            }
        }
        let client = DaemonClient::new(name, None, format)?;
        return stop(&client).await;
    }
    run_x0xd(args).await
}

/// `x0x restart` — `x0xd service restart`.
pub async fn restart(name: Option<&str>) -> Result<()> {
    run_x0xd(restart_args(name)).await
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

/// `x0x autostart --remove` — `x0xd service autostart-remove`, or the
/// built-in fallback when no usable `x0xd` is found.
pub async fn autostart_remove() -> Result<()> {
    run_x0xd_or_fallback(
        service_args("autostart-remove", None),
        "autostart --remove",
        lifecycle_fallback::autostart_remove(),
    )
    .await
}

/// `x0x instances` — `x0xd service instances`, or the built-in fallback
/// when no usable `x0xd` is found.
pub async fn instances() -> Result<()> {
    run_x0xd_or_fallback(
        service_args("instances", None),
        "instances",
        lifecycle_fallback::instances(),
    )
    .await
}

/// `x0x identity rebuild-revocation-store` —
/// `x0xd admin identity install-revocation-store`, or the built-in fallback
/// when no usable `x0xd` is found.
pub async fn rebuild_revocation_store(
    instance: Option<&str>,
    carrier: &str,
    from: Option<&Path>,
    empty: bool,
    confirm_empty: bool,
) -> Result<()> {
    run_x0xd_or_fallback(
        install_revocation_store_args(instance, carrier, from, empty, confirm_empty),
        "identity rebuild-revocation-store",
        lifecycle_fallback::rebuild_revocation_store(instance, carrier, from, empty, confirm_empty),
    )
    .await
}

/// `x0x doctor` — `x0xd service doctor`, or the built-in fallback when no
/// usable `x0xd` is found.
pub async fn doctor(
    name: Option<&str>,
    api: Option<&str>,
    format: OutputFormat,
    dump_request: bool,
    bundle: Option<Option<&Path>>,
) -> Result<()> {
    run_x0xd_or_fallback(
        doctor_args(name, api, format, dump_request, bundle),
        "doctor",
        lifecycle_fallback::doctor(name, api, format, dump_request, bundle),
    )
    .await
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

fn stop_args(name: Option<&str>, format: OutputFormat, for_good: bool) -> Vec<OsString> {
    let mut args = service_args("stop", name);
    if for_good {
        args.push("--for-good".into());
    }
    if matches!(format, OutputFormat::Json) {
        args.push("--json".into());
    }
    args
}

fn restart_args(name: Option<&str>) -> Vec<OsString> {
    service_args("restart", name)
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

async fn run_x0xd_or_fallback(
    args: Vec<OsString>,
    command: &str,
    fallback: impl Future<Output = Result<()>>,
) -> Result<()> {
    match locate_x0xd().await {
        Ok(x0xd) => exec_x0xd(&x0xd, args),
        Err(err) => {
            eprintln!("{}", lifecycle_fallback::deprecation_note(command, &err));
            fallback.await
        }
    }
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
            "x0xd {x0xd_version} at {} is too old for this x0x {CLI_VERSION}: it has no `service` subcommand, which x0x start and autostart need. Install x0x and x0xd from the same release",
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

/// Discovered daemon instance entry from `<data_dir>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredInstance {
    /// `None` for the default instance (`<data_dir>/x0x`), `Some(name)` for `<data_dir>/x0x-<name>`.
    pub name: Option<String>,
    /// Path to the instance's `api.port` file.
    pub port_file: std::path::PathBuf,
}

/// Enumerate default and named instances that have an `api.port` file in `data_dir`.
///
/// Default comes first (if present), followed by named instances sorted by name.
pub fn collect_instances(data_dir: &Path) -> Vec<DiscoveredInstance> {
    let mut found = Vec::new();

    let default_port = data_dir.join("x0x").join("api.port");
    if default_port.exists() {
        found.push(DiscoveredInstance {
            name: None,
            port_file: default_port,
        });
    }

    let mut named = Vec::new();
    if let Ok(entries) = std::fs::read_dir(data_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if let Some(instance) = name_str.strip_prefix("x0x-") {
                if !instance.is_empty() {
                    let port_file = entry.path().join("api.port");
                    if port_file.exists() {
                        named.push(DiscoveredInstance {
                            name: Some(instance.to_string()),
                            port_file,
                        });
                    }
                }
            }
        }
    }
    named.sort_by(|a, b| a.name.cmp(&b.name));
    found.extend(named);
    found
}

/// Parse the state field in `/proc/<pid>/stat` and return `true` when it is `Z` (zombie).
#[cfg(any(test, target_os = "linux"))]
fn proc_stat_is_zombie(stat: &str) -> bool {
    let Some(after_comm) = stat.rfind(')').and_then(|idx| stat.get(idx + 1..)) else {
        return false;
    };
    after_comm.trim_start().starts_with('Z')
}

/// Return `true` when `/proc/<pid>` is a non-zombie `x0xd` process.
#[cfg(any(test, target_os = "linux"))]
fn proc_pid_is_x0xd(pid_dir: &Path) -> bool {
    if let Ok(stat) = std::fs::read_to_string(pid_dir.join("stat")) {
        if proc_stat_is_zombie(&stat) {
            return false;
        }
    }
    if let Ok(exe) = std::fs::read_link(pid_dir.join("exe")) {
        let text = exe.to_string_lossy();
        let clean = text.strip_suffix(" (deleted)").unwrap_or(&text);
        return Path::new(clean).file_name() == Some(std::ffi::OsStr::new("x0xd"));
    }
    if let Ok(comm) = std::fs::read_to_string(pid_dir.join("comm")) {
        return comm.trim() == "x0xd";
    }
    false
}

/// Enumerate non-zombie `x0xd` PIDs in a procfs root, excluding `self_pid`.
#[cfg(any(test, target_os = "linux"))]
fn find_x0xd_pids_in_proc(proc_root: &Path, self_pid: u32) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return pids;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == self_pid {
            continue;
        }
        if proc_pid_is_x0xd(&entry.path()) {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

#[cfg(target_os = "macos")]
fn macos_pid_is_zombie(raw_pid: libc::pid_t) -> bool {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let Ok(expected) = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()) else {
        return false;
    };
    // SAFETY: `info` is valid for `expected` bytes; `proc_pidinfo` writes only within `info`.
    let rc = unsafe {
        libc::proc_pidinfo(
            raw_pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            expected,
        )
    };
    if rc == expected {
        // SAFETY: `proc_pidinfo` returned `size_of::<proc_bsdinfo>()`, initializing `info`.
        let info = unsafe { info.assume_init() };
        return info.pbi_status == libc::SZOMB;
    }
    false
}

/// Parse PIDs from `tasklist /FI "IMAGENAME eq x0xd.exe" /FO CSV /NH` output.
#[cfg(any(test, target_os = "windows"))]
fn parse_windows_tasklist_csv(stdout: &str, self_pid: u32) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('"') {
            continue;
        }
        let mut fields = trimmed.split("\",\"");
        let Some(image) = fields.next().map(|s| s.trim_start_matches('"')) else {
            continue;
        };
        if !image.eq_ignore_ascii_case("x0xd.exe") && !image.eq_ignore_ascii_case("x0xd") {
            continue;
        }
        let Some(pid_field) = fields.next().map(|s| s.trim_matches('"')) else {
            continue;
        };
        if let Ok(pid) = pid_field.parse::<u32>() {
            if pid > 0 && pid != self_pid {
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

#[cfg(target_os = "macos")]
fn macos_pid_path(pid: u32) -> Option<std::path::PathBuf> {
    let pid = libc::c_int::try_from(pid).ok()?;
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let cap = u32::try_from(buf.len()).ok()?;
    // SAFETY: `proc_pidpath` writes at most `cap` bytes into `buf` and reads only `pid`.
    let wrote = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), cap) };
    if wrote <= 0 {
        return None;
    }
    let bytes = std::ffi::CStr::from_bytes_until_nul(&buf).ok()?.to_bytes();
    Some(std::path::PathBuf::from(std::str::from_utf8(bytes).ok()?))
}

/// Return PIDs of any currently running `x0xd` daemon processes.
pub fn find_running_x0xd_pids() -> Result<Vec<u32>> {
    #[cfg(target_os = "linux")]
    {
        Ok(find_x0xd_pids_in_proc(
            Path::new("/proc"),
            std::process::id(),
        ))
    }

    #[cfg(target_os = "macos")]
    {
        const PROC_ALL_PIDS: u32 = 1;
        let self_pid = std::process::id();
        // SAFETY: passing null buffer with size 0 queries the byte capacity needed.
        let needed = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
        if needed <= 0 {
            return Ok(Vec::new());
        }
        let elem_size = std::mem::size_of::<libc::pid_t>();
        let count = (needed as usize) / elem_size + 64;
        let mut buf = vec![0 as libc::pid_t; count];
        let buf_bytes =
            libc::c_int::try_from(buf.len().saturating_mul(elem_size)).unwrap_or(libc::c_int::MAX);
        // SAFETY: `buf` has `buf_bytes` bytes available for `proc_listpids`.
        let actual =
            unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, buf.as_mut_ptr().cast(), buf_bytes) };
        if actual <= 0 {
            return Ok(Vec::new());
        }
        let written = (actual as usize) / elem_size;
        let mut result = Vec::new();
        for &raw_pid in &buf[..written.min(buf.len())] {
            let Ok(pid) = u32::try_from(raw_pid) else {
                continue;
            };
            if pid == 0 || pid == self_pid {
                continue;
            }
            if macos_pid_is_zombie(raw_pid) {
                continue;
            }
            if let Some(exe) = macos_pid_path(pid) {
                if exe.file_name() == Some(std::ffi::OsStr::new("x0xd")) {
                    result.push(pid);
                }
            }
        }
        result.sort_unstable();
        result.dedup();
        Ok(result)
    }

    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", "IMAGENAME eq x0xd.exe", "/FO", "CSV", "/NH"])
            .output()
            .context("failed to run tasklist")?;
        if !out.status.success() {
            return Ok(Vec::new());
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok(parse_windows_tasklist_csv(&stdout, std::process::id()))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(Vec::new())
    }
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
    fn stop_and_restart_map_to_service_commands() {
        assert_eq!(
            strings(stop_args(None, OutputFormat::Text, false)),
            ["service", "stop"]
        );
        assert_eq!(
            strings(stop_args(Some("alice"), OutputFormat::Json, true)),
            ["service", "stop", "--name=alice", "--for-good", "--json"]
        );
        assert_eq!(strings(restart_args(None)), ["service", "restart"]);
        assert_eq!(
            strings(restart_args(Some("alice"))),
            ["service", "restart", "--name=alice"]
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

    use crate::cli::commands::test_support::start_mock_server;
    #[tokio::test]
    async fn stop_sends_shutdown_request() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = stop(&client).await;
        assert!(result.is_ok(), "stop should succeed: {:?}", result);
    }

    #[test]
    fn find_x0xd_pids_in_proc_filters_zombies_non_x0xd_and_self() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let proc_root = dir.path();

        // Live x0xd via comm
        let p101 = proc_root.join("101");
        std::fs::create_dir_all(&p101)?;
        std::fs::write(p101.join("stat"), "101 (x0xd) S 1 101 101 0 -1 0\n")?;
        std::fs::write(p101.join("comm"), "x0xd\n")?;

        // Live x0xd via deleted binary symlink (on Unix) or comm fallback
        let p102 = proc_root.join("102");
        std::fs::create_dir_all(&p102)?;
        std::fs::write(p102.join("stat"), "102 (x0xd) S 1 102 102 0 -1 0\n")?;
        #[cfg(unix)]
        std::os::unix::fs::symlink("/usr/local/bin/x0xd (deleted)", p102.join("exe"))?;
        #[cfg(not(unix))]
        std::fs::write(p102.join("comm"), "x0xd\n")?;

        // Zombie x0xd (must be excluded)
        let p103 = proc_root.join("103");
        std::fs::create_dir_all(&p103)?;
        std::fs::write(p103.join("stat"), "103 (x0xd) Z 1 103 103 0 -1 0\n")?;
        std::fs::write(p103.join("comm"), "x0xd\n")?;

        // Different binary
        let p104 = proc_root.join("104");
        std::fs::create_dir_all(&p104)?;
        std::fs::write(p104.join("stat"), "104 (bash) S 1 104 104 0 -1 0\n")?;
        std::fs::write(p104.join("comm"), "bash\n")?;

        // Self PID (must be excluded)
        let p200 = proc_root.join("200");
        std::fs::create_dir_all(&p200)?;
        std::fs::write(p200.join("stat"), "200 (x0xd) S 1 200 200 0 -1 0\n")?;
        std::fs::write(p200.join("comm"), "x0xd\n")?;

        // Non-numeric proc entry
        std::fs::create_dir_all(proc_root.join("self"))?;

        assert_eq!(find_x0xd_pids_in_proc(proc_root, 200), vec![101, 102]);
        Ok(())
    }

    #[test]
    fn parse_windows_tasklist_csv_parses_matching_pids_only() {
        let csv = "\
\"x0xd.exe\",\"4120\",\"Console\",\"1\",\"12,340 K\"\r\n\
\"x0x.exe\",\"4121\",\"Console\",\"1\",\"8,000 K\"\r\n\
\"x0xd.exe\",\"4122\",\"Console\",\"1\",\"14,000 K\"\r\n\
INFO: No tasks are running which match the specified criteria.\r\n";
        assert_eq!(parse_windows_tasklist_csv(csv, 4121), vec![4120, 4122]);
        assert_eq!(parse_windows_tasklist_csv(csv, 4120), vec![4122]);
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
