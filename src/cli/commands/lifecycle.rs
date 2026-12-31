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
    // #2660: on Linux, remember the daemon's pid and uptime before asking it
    // to stop, then wait until it has exited and released its instance lock.
    // `--dump-request` contacts no daemon, so it never waits.
    #[cfg(target_os = "linux")]
    let snapshot = if client.dumping_requests() {
        None
    } else {
        Some(linux_stop_snapshot(client, client.instance_dir()).await)
    };
    request_shutdown(client).await?;
    #[cfg(target_os = "linux")]
    if let Some(snapshot) = snapshot.as_ref() {
        wait_until_linux_daemon_gone(client, client.instance_dir(), snapshot).await?;
    }
    println!("Daemon shutting down.");
    Ok(())
}

/// How long `x0x stop` (and the Linux `autostart` takeover) waits for the
/// daemon to exit. Matches `x0x setup`: the stopped daemon drains before it
/// releases its instance lock.
#[cfg(target_os = "linux")]
const LINUX_STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(45);
#[cfg(target_os = "linux")]
const LINUX_STOP_POLL: Duration = Duration::from_millis(200);
#[cfg(any(test, target_os = "linux"))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const LINUX_UPTIME_SLACK_SECS: u64 = 3;

/// What the instance lock says about the daemon that holds it.
#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinuxLockState {
    /// The lock file is missing or can be locked: no daemon holds it.
    Free,
    /// A live daemon holds the lock; the pid is the one it recorded, if any.
    Held { holder: Option<u32> },
    /// There is no local instance directory (`--api`), or the lock could not
    /// be checked.
    Unknown,
}

/// Whether `pid` is still a live (non-zombie) `x0xd`. A pid that was reused
/// by another program counts as gone.
#[cfg(target_os = "linux")]
fn linux_pid_is_live_x0xd(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 sends nothing; it only checks that the pid exists and
    // may be signalled. `raw_pid > 0` guarantees we never target a process
    // group or all processes.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc != 0
        && !matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        )
    {
        return false;
    }
    let dir = PathBuf::from(format!("/proc/{pid}"));
    if std::fs::read_to_string(dir.join("stat"))
        .ok()
        .is_some_and(|stat| proc_stat_is_zombie(&stat))
    {
        return false;
    }
    if let Ok(exe) = std::fs::read_link(dir.join("exe")) {
        let text = exe.to_string_lossy();
        let clean = text.strip_suffix(" (deleted)").unwrap_or(&text);
        return Path::new(clean).file_name() == Some(OsStr::new("x0xd"));
    }
    if let Ok(comm) = std::fs::read_to_string(dir.join("comm")) {
        return comm.trim() == "x0xd";
    }
    // Alive, but its identity cannot be read: never report a false "gone".
    true
}

/// The pid recorded in `<instance_dir>/instance.lock`, if any.
#[cfg(all(unix, any(test, target_os = "linux")))]
fn linux_lock_holder_pid(instance_dir: &Path) -> Option<u32> {
    std::fs::read_to_string(instance_dir.join("instance.lock"))
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid != 0 && i32::try_from(*pid).is_ok())
}

/// Non-blocking exclusive `flock`, the same lock the daemon takes on
/// `instance.lock`. `Ok(false)` means another open file description holds
/// it. Kept local to the CLI so new CLI code does not reach into the core
/// `file_lock` module (crate-direction check).
#[cfg(all(unix, any(test, target_os = "linux")))]
fn linux_try_lock_exclusive(file: &std::fs::File) -> std::io::Result<bool> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `flock` operates on our own open fd and never invalidates it;
    // LOCK_NB makes contention return EWOULDBLOCK instead of blocking.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::WouldBlock {
        return Ok(false);
    }
    Err(err)
}

/// Probe the instance lock without changing it. A lock that is taken by the
/// probe is released again at once, so the next `x0x start` is not blocked.
#[cfg(all(unix, any(test, target_os = "linux")))]
pub(crate) fn linux_instance_lock_state(instance_dir: Option<&Path>) -> LinuxLockState {
    use std::os::unix::io::AsRawFd;

    let Some(instance_dir) = instance_dir else {
        return LinuxLockState::Unknown;
    };
    let path = instance_dir.join("instance.lock");
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return LinuxLockState::Free,
        Err(_) => return LinuxLockState::Unknown,
    };
    let holder = linux_lock_holder_pid(instance_dir);
    match linux_try_lock_exclusive(&file) {
        Ok(true) => {
            // SAFETY: the fd is our own open file; unlocking it releases only
            // the lock this probe just took.
            unsafe {
                libc::flock(file.as_raw_fd(), libc::LOCK_UN);
            }
            LinuxLockState::Free
        }
        Ok(false) => LinuxLockState::Held { holder },
        Err(_) => LinuxLockState::Unknown,
    }
}

#[cfg(all(not(unix), test))]
pub(crate) fn linux_instance_lock_state(_instance_dir: Option<&Path>) -> LinuxLockState {
    LinuxLockState::Unknown
}

/// Whether the daemon that was asked to stop has exited: the pid it recorded
/// is gone (or is no longer an `x0xd`), and its instance lock is free or is
/// held by a different, readable pid (a supervisor already started a new
/// daemon). A held lock whose holder pid cannot be read still counts as
/// held.
/// Without a local lock (for example `--api`), fall back to `/health`:
/// nothing answers, or a newer process does (its uptime restarted).
#[cfg(any(test, target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn linux_stop_wait_done(
    asked_pid: Option<u32>,
    asked_pid_alive: bool,
    lock: LinuxLockState,
    health_ok: bool,
    uptime_before: Option<u64>,
    uptime_now: Option<u64>,
    elapsed_secs: u64,
    uptime_slack_secs: u64,
) -> bool {
    if asked_pid.is_some() && asked_pid_alive {
        return false;
    }
    let newer_process = matches!(
        (uptime_before, uptime_now),
        (Some(before), Some(now)) if now + uptime_slack_secs < before + elapsed_secs
    );
    let health_gone_or_replaced = !health_ok || newer_process;
    match lock {
        LinuxLockState::Held { holder: None } => newer_process,
        LinuxLockState::Held {
            holder: Some(holder),
        } => {
            if asked_pid == Some(holder) {
                return false;
            }
            match asked_pid {
                Some(_) => true,
                None => newer_process,
            }
        }
        LinuxLockState::Free => asked_pid.is_some() || health_gone_or_replaced,
        LinuxLockState::Unknown => health_gone_or_replaced,
    }
}

/// What `x0x stop` records about the daemon before it asks it to shut down.
#[cfg(target_os = "linux")]
pub(crate) struct LinuxStopSnapshot {
    asked_pid: Option<u32>,
    uptime_before: Option<u64>,
    asked: std::time::Instant,
}

#[cfg(target_os = "linux")]
const LINUX_HEALTH_POLL_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(target_os = "linux")]
async fn linux_health_uptime(client: &DaemonClient) -> (bool, Option<u64>) {
    match client
        .get_with_timeout("/health", LINUX_HEALTH_POLL_TIMEOUT)
        .await
    {
        Ok(value) => (true, value["uptime_secs"].as_u64()),
        Err(_) => (false, None),
    }
}

#[cfg(target_os = "linux")]
pub(crate) async fn linux_stop_snapshot(
    client: &DaemonClient,
    instance_dir: Option<&Path>,
) -> LinuxStopSnapshot {
    let asked_pid = instance_dir.and_then(linux_lock_holder_pid);
    let (_, uptime_before) = linux_health_uptime(client).await;
    LinuxStopSnapshot {
        asked_pid,
        uptime_before,
        asked: std::time::Instant::now(),
    }
}

/// Wait (bounded) until the daemon in `snapshot` has exited and released its
/// instance lock, so a following `x0x start` does not race it. Fails when it
/// is still running after the stop wait timeout.
#[cfg(target_os = "linux")]
pub(crate) async fn wait_until_linux_daemon_gone(
    client: &DaemonClient,
    instance_dir: Option<&Path>,
    snapshot: &LinuxStopSnapshot,
) -> Result<()> {
    loop {
        let asked_pid_alive = snapshot.asked_pid.is_some_and(linux_pid_is_live_x0xd);
        let lock = linux_instance_lock_state(instance_dir);
        let (health_ok, uptime_now) = linux_health_uptime(client).await;
        if linux_stop_wait_done(
            snapshot.asked_pid,
            asked_pid_alive,
            lock,
            health_ok,
            snapshot.uptime_before,
            uptime_now,
            snapshot.asked.elapsed().as_secs(),
            LINUX_UPTIME_SLACK_SECS,
        ) {
            return Ok(());
        }
        if snapshot.asked.elapsed() >= LINUX_STOP_WAIT_TIMEOUT {
            anyhow::bail!(
                "the daemon did not stop within {} seconds",
                LINUX_STOP_WAIT_TIMEOUT.as_secs()
            );
        }
        tokio::time::sleep(LINUX_STOP_POLL).await;
    }
}

/// Stop a local `x0xd` daemon owning `instance_dir` through the registered
/// handover probes (local socket/pipe first, then Unix `SIGTERM` or Windows
/// gated handover), waiting on `instance.lock` until the daemon exits.
///
/// Idempotent: returns `Ok(())` when no daemon holds the lock.
pub async fn stop_instance_dir(instance_dir: &Path) -> Result<()> {
    let probes = super::user_id::require_daemon_probes(
        super::user_id::registered_daemon_probes(),
        "stop x0xd",
    )?;
    #[cfg(target_os = "linux")]
    let wait_timeout = LINUX_STOP_WAIT_TIMEOUT;
    #[cfg(not(target_os = "linux"))]
    let wait_timeout = Duration::from_secs(15);
    match (probes.request_stop)(instance_dir).await? {
        super::user_id::StopOutcome::NotRunning => Ok(()),
        super::user_id::StopOutcome::Asked(asked) => {
            (probes.wait_stopped)(instance_dir, &asked, wait_timeout).await
        }
    }
}

async fn stop_local_dir_strict(
    instance_dir: &Path,
    name: Option<&str>,
    format: OutputFormat,
) -> Result<()> {
    let probes = super::user_id::require_daemon_probes(
        super::user_id::registered_daemon_probes(),
        "stop x0xd",
    )?;
    let asked = match (probes.request_stop)(instance_dir).await? {
        super::user_id::StopOutcome::NotRunning => match name {
            Some(n) => anyhow::bail!(
                "Named instance '{n}' is not running ({}). Start it with: x0x --name {n} start",
                instance_dir.display()
            ),
            None => anyhow::bail!(
                "Default instance 'x0x' is not running ({}). Start it with: x0x start",
                instance_dir.display()
            ),
        },
        super::user_id::StopOutcome::Asked(asked) => asked,
    };
    #[cfg(target_os = "linux")]
    let wait_timeout = LINUX_STOP_WAIT_TIMEOUT;
    #[cfg(not(target_os = "linux"))]
    let wait_timeout = Duration::from_secs(15);
    (probes.wait_stopped)(instance_dir, &asked, wait_timeout).await?;
    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::json!({ "ok": true, "status": "stopped" }));
        }
        OutputFormat::Text => println!("Daemon stopped"),
    }
    Ok(())
}

/// `x0x stop [--for-good]` for a local instance — runs `x0xd service stop`
/// when a current `x0xd` is available so supervisor inspection and unloading
/// reuse `src/lifecycle/service.rs`, falling back to the local handover path
/// for plain `stop` when `x0xd` is absent or older.
pub async fn stop_local(
    data_dir_override: Option<&Path>,
    name: Option<&str>,
    format: OutputFormat,
    for_good: bool,
) -> Result<()> {
    if let Some(dir) = data_dir_override {
        if for_good {
            anyhow::bail!(
                "x0x stop --for-good does not manage a daemon specified with --data-dir; it unloads a \
                 supervisor on this machine. Drop --data-dir, or drop --for-good"
            );
        }
        if dir.as_os_str().is_empty() {
            anyhow::bail!("--data-dir cannot be empty");
        }
        return stop_local_dir_strict(dir, name, format).await;
    }
    let args = stop_args(name, format, for_good);
    if !for_good {
        if let Ok(x0xd) = find_x0xd() {
            if let Ok(version) = probe_x0xd(&x0xd).await {
                if older_x0xd_warning(&x0xd, &version).is_none() {
                    return exec_x0xd(&x0xd, args);
                }
            }
        }
        let dir = super::user_id::resolve_daemon_data_dir(name);
        return stop_local_dir_strict(&dir, name, format).await;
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
/// usable `x0xd` is found (or when `--data-dir` targets an explicit daemon
/// directory).
pub async fn doctor(
    data_dir_override: Option<&Path>,
    name: Option<&str>,
    api: Option<&str>,
    format: OutputFormat,
    dump_request: bool,
    bundle: Option<Option<&Path>>,
) -> Result<()> {
    if data_dir_override.is_some() {
        return lifecycle_fallback::doctor(
            data_dir_override,
            name,
            api,
            format,
            dump_request,
            bundle,
        )
        .await;
    }
    run_x0xd_or_fallback(
        doctor_args(name, api, format, dump_request, bundle),
        "doctor",
        lifecycle_fallback::doctor(None, name, api, format, dump_request, bundle),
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

/// If an installed sibling `x0xd` binary is older than this CLI, return its
/// version string so socket-absent messages can advise installing a matching
/// `x0xd` instead of suggesting `x0x restart`.
#[doc(hidden)]
pub async fn older_installed_x0xd_version() -> Option<String> {
    let x0xd = find_x0xd().ok()?;
    let x0xd_version = probe_x0xd(&x0xd).await.ok()?;
    let daemon = semver::Version::parse(&x0xd_version).ok()?;
    let cli = semver::Version::parse(CLI_VERSION).ok()?;
    (daemon < cli).then_some(x0xd_version)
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
mod linux_stop_wait_tests {
    use super::*;

    const HELD_OLD: LinuxLockState = LinuxLockState::Held { holder: Some(41) };
    const FREE: LinuxLockState = LinuxLockState::Free;
    const UNKNOWN: LinuxLockState = LinuxLockState::Unknown;

    fn done(
        asked: Option<u32>,
        alive: bool,
        lock: LinuxLockState,
        health_ok: bool,
        before: Option<u64>,
        now: Option<u64>,
    ) -> bool {
        linux_stop_wait_done(asked, alive, lock, health_ok, before, now, 5, 3)
    }

    #[test]
    fn health_down_but_pid_alive_is_not_done() {
        assert!(!done(Some(41), true, FREE, false, Some(10), None));
    }

    #[test]
    fn health_down_and_pid_gone_but_lock_still_held_by_it_is_not_done() {
        assert!(!done(Some(41), false, HELD_OLD, false, Some(10), None));
    }

    #[test]
    fn pid_gone_lock_free_and_health_down_is_done() {
        assert!(done(Some(41), false, FREE, false, Some(10), None));
    }

    #[test]
    fn pid_gone_and_lock_held_by_a_restarted_daemon_is_done() {
        assert!(done(
            Some(41),
            false,
            LinuxLockState::Held { holder: Some(77) },
            true,
            Some(100),
            Some(1)
        ));
    }

    #[test]
    fn pid_gone_but_same_process_still_healthy_and_locked_is_not_done() {
        assert!(!done(Some(41), false, HELD_OLD, true, Some(100), Some(105)));
    }

    #[test]
    fn lock_held_with_unreadable_holder_pid_is_not_done_when_old_pid_exited() {
        let held_unknown = LinuxLockState::Held { holder: None };
        assert!(!done(Some(41), false, held_unknown, false, Some(10), None));
        assert!(!done(
            Some(41),
            false,
            held_unknown,
            true,
            Some(100),
            Some(105)
        ));
        assert!(!done(None, false, held_unknown, false, Some(10), None));
        assert!(done(
            Some(41),
            false,
            held_unknown,
            true,
            Some(100),
            Some(1)
        ));
    }

    #[test]
    fn without_a_local_lock_health_down_is_done() {
        assert!(done(None, false, UNKNOWN, false, Some(10), None));
        assert!(!done(None, false, UNKNOWN, true, Some(100), Some(105)));
        assert!(done(None, false, UNKNOWN, true, Some(100), Some(1)));
    }

    #[test]
    fn without_a_recorded_pid_a_free_lock_still_waits_for_health() {
        assert!(!done(None, false, FREE, true, Some(100), Some(105)));
        assert!(done(None, false, FREE, false, Some(100), None));
    }

    #[cfg(unix)]
    #[test]
    fn lock_probe_sees_a_held_lock_and_releases_what_it_takes() -> Result<()> {
        use std::os::unix::io::AsRawFd;
        let dir = tempfile::tempdir()?;
        assert_eq!(linux_instance_lock_state(Some(dir.path())), FREE);
        assert!(
            !dir.path().join("instance.lock").exists(),
            "probe creates nothing"
        );
        assert_eq!(linux_instance_lock_state(None), UNKNOWN);

        let path = dir.path().join("instance.lock");
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        assert!(linux_try_lock_exclusive(&holder)?);
        std::fs::write(&path, "41")?;
        assert_eq!(linux_instance_lock_state(Some(dir.path())), HELD_OLD);
        // SAFETY: unlock our own fd.
        unsafe {
            libc::flock(holder.as_raw_fd(), libc::LOCK_UN);
        }
        assert_eq!(linux_instance_lock_state(Some(dir.path())), FREE);
        let next = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)?;
        assert!(linux_try_lock_exclusive(&next)?);
        Ok(())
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

    #[tokio::test]
    async fn stop_sends_shutdown_request() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let shutdown_flag = Arc::clone(&shutdown_seen);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let is_shutdown = req.starts_with("POST /shutdown ");
                let is_health = req.starts_with("GET /health ");
                if is_shutdown {
                    shutdown_flag.store(true, Ordering::SeqCst);
                    let body = r#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                    break;
                }
                if is_health {
                    let body = r#"{"ok":true,"uptime_secs":10}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            }
        });

        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = stop(&client).await;
        assert!(result.is_ok(), "stop should succeed: {:?}", result);
        assert!(
            shutdown_seen.load(Ordering::SeqCst),
            "stop must send POST /shutdown"
        );
        let _ = server.await;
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
