//! Local daemon handover (`request_stop` and `wait_stopped`).
//!
//! Stops a local `x0xd` by its instance directory (honouring configured `data_dir`):
//! tries `POST /shutdown` over the per-instance Unix socket or Windows named pipe
//! first, then falls back to verified-lock `SIGTERM` on Unix (never sending a token
//! over TCP) or a six-gated loopback TCP `POST /shutdown` handover on Windows for
//! pre-socket daemons.

use std::future::Future;
use std::io::Read;
use std::path::Path;
use std::pin::Pin;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
#[cfg(any(windows, test))]
use x0x_client::LocalSocketError;
use x0x_client::{DaemonClient, OutputFormat};

use crate::cli::commands::user_id::{StopAsked, StopMethod, StopOutcome};
#[cfg(unix)]
use crate::lifecycle::service::live_instance_x0xd_pid;
use crate::lifecycle::service::pid_is_live_x0xd;
use crate::server::InstanceLock;

const WAIT_STOPPED_POLL: Duration = Duration::from_millis(100);
const MAX_LOCK_FILE_BYTES: u64 = 64;
#[cfg(any(windows, test))]
const MAX_PORT_FILE_BYTES: u64 = 256;

/// Boxed-future adapter for [`crate::cli::commands::user_id::DaemonProbes`].
pub(crate) fn request_stop_boxed<'a>(
    instance_dir: &'a Path,
) -> Pin<Box<dyn Future<Output = Result<StopOutcome>> + Send + 'a>> {
    Box::pin(request_stop(instance_dir))
}

/// Boxed-future adapter for [`crate::cli::commands::user_id::DaemonProbes`].
pub(crate) fn wait_stopped_boxed<'a>(
    instance_dir: &'a Path,
    asked: &'a StopAsked,
    timeout: Duration,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(wait_stopped(instance_dir, asked, timeout))
}

/// Read a small regular (non-symlink) file up to `max_bytes`.
fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    String::from_utf8(buf).map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

/// Read the best-effort holder pid stored in `<instance_dir>/instance.lock`.
/// Works on both Unix and Windows (Windows lock opens with `FILE_SHARE_READ`).
pub(crate) fn read_lock_holder_pid(instance_dir: &Path) -> Option<u32> {
    read_bounded_regular_file(&instance_dir.join("instance.lock"), MAX_LOCK_FILE_BYTES)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&pid| pid > 0)
}

/// Ask a local `x0xd` owning `instance_dir` to stop.
pub(crate) async fn request_stop(instance_dir: &Path) -> Result<StopOutcome> {
    #[cfg(unix)]
    {
        request_stop_unix_with(
            instance_dir,
            UnixHandoverOps {
                is_lock_held: InstanceLock::is_held,
                find_live_x0xd_pid: live_instance_x0xd_pid,
                read_holder_pid: read_lock_holder_pid,
                pid_owner_uid: process_owner_uid,
                kill_pid: send_sigterm,
            },
        )
        .await
    }

    #[cfg(windows)]
    {
        let lock_held = InstanceLock::is_held(instance_dir).with_context(|| {
            format!("cannot inspect instance lock in {}", instance_dir.display())
        })?;
        if !lock_held {
            return Ok(StopOutcome::NotRunning);
        }
        let initial_pid = read_lock_holder_pid(instance_dir);
        let env_token = std::env::var("X0X_API_TOKEN").ok();
        let local_err = try_local_api_shutdown(instance_dir, env_token.as_deref()).await;
        match local_err {
            Ok(()) => Ok(StopOutcome::Asked(StopAsked {
                initial_pid,
                method: StopMethod::LocalApi,
            })),
            Err(err) => {
                windows_handover_with(
                    instance_dir,
                    initial_pid,
                    Some(&err),
                    env_token.as_deref(),
                    InstanceLock::is_held,
                    read_lock_holder_pid,
                )
                .await
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let lock_held = InstanceLock::is_held(instance_dir).with_context(|| {
            format!("cannot inspect instance lock in {}", instance_dir.display())
        })?;
        if !lock_held {
            return Ok(StopOutcome::NotRunning);
        }
        let initial_pid = read_lock_holder_pid(instance_dir);
        let env_token = std::env::var("X0X_API_TOKEN").ok();
        if try_local_api_shutdown(instance_dir, env_token.as_deref())
            .await
            .is_ok()
        {
            return Ok(StopOutcome::Asked(StopAsked {
                initial_pid,
                method: StopMethod::LocalApi,
            }));
        }
        bail!(
            "x0xd holds {} but local shutdown failed and handover is unsupported on this platform; stop the process manually",
            instance_dir.join("instance.lock").display()
        )
    }
}

async fn try_local_api_shutdown(instance_dir: &Path, env_token: Option<&str>) -> Result<()> {
    let client =
        DaemonClient::new_in_instance_dir(None, None, env_token, instance_dir, OutputFormat::Text)?;
    client.post_empty("/shutdown").await?;
    Ok(())
}

#[cfg(unix)]
struct UnixHandoverOps<L, P, R, U, K> {
    is_lock_held: L,
    find_live_x0xd_pid: P,
    read_holder_pid: R,
    pid_owner_uid: U,
    kill_pid: K,
}

#[cfg(unix)]
async fn request_stop_unix_with<L, P, R, U, K>(
    instance_dir: &Path,
    ops: UnixHandoverOps<L, P, R, U, K>,
) -> Result<StopOutcome>
where
    L: Fn(&Path) -> std::io::Result<bool>,
    P: Fn(&Path) -> Option<u32>,
    R: Fn(&Path) -> Option<u32>,
    U: Fn(u32) -> Option<u32>,
    K: Fn(u32) -> std::io::Result<()>,
{
    let lock_held = (ops.is_lock_held)(instance_dir)
        .with_context(|| format!("cannot inspect instance lock in {}", instance_dir.display()))?;
    if !lock_held {
        return Ok(StopOutcome::NotRunning);
    }
    let initial_pid = (ops.read_holder_pid)(instance_dir);

    let env_token = std::env::var("X0X_API_TOKEN").ok();
    if try_local_api_shutdown(instance_dir, env_token.as_deref())
        .await
        .is_ok()
    {
        return Ok(StopOutcome::Asked(StopAsked {
            initial_pid,
            method: StopMethod::LocalApi,
        }));
    }

    // If the daemon already released the lock after receiving `/shutdown`,
    // treat the stop as done without falling through to SIGTERM.
    let still_held = (ops.is_lock_held)(instance_dir)
        .with_context(|| format!("cannot inspect instance lock in {}", instance_dir.display()))?;
    if !still_held {
        return Ok(StopOutcome::Asked(StopAsked {
            initial_pid,
            method: StopMethod::LocalApi,
        }));
    }

    unix_handover(instance_dir, initial_pid, ops)
}

#[cfg(unix)]
fn verify_unix_handover_dir_and_lock(instance_dir: &Path) -> Result<(std::path::PathBuf, u32)> {
    use std::os::unix::fs::MetadataExt;
    use x0x_api::local_endpoint::current_euid;

    let canonical_dir = std::fs::canonicalize(instance_dir).with_context(|| {
        format!(
            "cannot resolve instance directory {}",
            instance_dir.display()
        )
    })?;
    let dir_meta = std::fs::metadata(&canonical_dir).with_context(|| {
        format!(
            "cannot inspect instance directory {}",
            canonical_dir.display()
        )
    })?;
    if !dir_meta.is_dir() {
        bail!("refusing {}: not a directory", canonical_dir.display());
    }

    // Do not enforce socket-directory mode (`0o022`) here: a daemon running
    // without a socket because its directory is group-writable (including an
    // older daemon) must still be stoppable by its owner via SIGTERM.
    let lock_path = canonical_dir.join("instance.lock");
    let lock_meta = std::fs::symlink_metadata(&lock_path)
        .with_context(|| format!("cannot inspect {}", lock_path.display()))?;
    if lock_meta.file_type().is_symlink() || !lock_meta.file_type().is_file() {
        bail!(
            "refusing {}: instance lock is not a regular file",
            lock_path.display()
        );
    }
    let euid = current_euid();
    let lock_uid = lock_meta.uid();
    if euid != 0 && lock_uid != euid {
        bail!(
            "refusing {}: instance lock is owned by uid {lock_uid}",
            lock_path.display()
        );
    }
    if euid == 0 && lock_uid != 0 && lock_uid != dir_meta.uid() {
        bail!(
            "refusing {}: instance lock owner uid {lock_uid} does not match directory owner uid {}",
            lock_path.display(),
            dir_meta.uid()
        );
    }
    Ok((canonical_dir, lock_uid))
}

#[cfg(any(target_os = "linux", all(unix, test)))]
fn parse_proc_status_uid(status: &str) -> Option<u32> {
    let mut state_ok = true;
    let mut uids: Option<[u32; 4]> = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            if rest.trim_start().starts_with('Z') {
                state_ok = false;
            }
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let real: u32 = parts.next()?.parse().ok()?;
            let effective: u32 = parts.next()?.parse().ok()?;
            let saved: u32 = parts.next()?.parse().ok()?;
            let fs: u32 = parts.next()?.parse().ok()?;
            if parts.next().is_some() {
                return None;
            }
            uids = Some([real, effective, saved, fs]);
        }
    }
    if !state_ok {
        return None;
    }
    let [real, effective, saved, fs] = uids?;
    (real == effective && effective == saved && saved == fs).then_some(effective)
}

/// Return the Unix owner UID of live process `pid` when all of its credential
/// UIDs agree on a single user, or `None` if the process is gone, a zombie,
/// unreadable, or has mismatched credential UIDs.
#[cfg(unix)]
fn process_owner_uid(pid: u32) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        if pid == 0 {
            return None;
        }
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        parse_proc_status_uid(&status)
    }

    #[cfg(target_os = "macos")]
    {
        let raw_pid = libc::pid_t::try_from(pid).ok().filter(|&p| p > 0)?;
        // SAFETY: proc_bsdinfo holds integers and fixed byte arrays; zero is a
        // valid value for each field.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = libc::c_int::try_from(std::mem::size_of_val(&info)).ok()?;
        // SAFETY: proc_pidinfo writes at most `size` bytes into the owned,
        // sized `info` buffer and reads only the arguments passed.
        let received = unsafe {
            libc::proc_pidinfo(
                raw_pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if received != size || info.pbi_pid != pid || info.pbi_status == libc::SZOMB {
            return None;
        }
        if info.pbi_uid == info.pbi_ruid && info.pbi_uid == info.pbi_svuid {
            Some(info.pbi_uid)
        } else {
            None
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

#[cfg(unix)]
fn send_sigterm(pid: u32) -> std::io::Result<()> {
    let raw_pid = libc::pid_t::try_from(pid)
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid pid"))?;
    // SAFETY: `pid` was just confirmed as the live `x0xd` holding `instance.lock`
    // and owned by the instance lock owner.
    let rc = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(err)
}

#[cfg(unix)]
fn unix_handover<L, P, R, U, K>(
    instance_dir: &Path,
    initial_pid: Option<u32>,
    ops: UnixHandoverOps<L, P, R, U, K>,
) -> Result<StopOutcome>
where
    L: Fn(&Path) -> std::io::Result<bool>,
    P: Fn(&Path) -> Option<u32>,
    R: Fn(&Path) -> Option<u32>,
    U: Fn(u32) -> Option<u32>,
    K: Fn(u32) -> std::io::Result<()>,
{
    let (canonical_dir, lock_uid) = verify_unix_handover_dir_and_lock(instance_dir)?;
    let lock_path = canonical_dir.join("instance.lock");

    let still_held = (ops.is_lock_held)(&canonical_dir).with_context(|| {
        format!(
            "cannot inspect instance lock in {}",
            canonical_dir.display()
        )
    })?;
    if !still_held {
        return Ok(StopOutcome::Asked(StopAsked {
            initial_pid,
            method: StopMethod::LocalApi,
        }));
    }

    if let Some(pid) = (ops.find_live_x0xd_pid)(&canonical_dir) {
        // If a different pid now holds the lock than when we started, the
        // original daemon already exited (for example a supervisor respawned it);
        // never signal the replacement process.
        if let Some(orig) = initial_pid {
            if pid != orig {
                return Ok(StopOutcome::Asked(StopAsked {
                    initial_pid: Some(orig),
                    method: StopMethod::LocalApi,
                }));
            }
        }
        // Re-check lock, recorded pid, and process owner immediately before signalling.
        let held_now = (ops.is_lock_held)(&canonical_dir).with_context(|| {
            format!(
                "cannot inspect instance lock in {}",
                canonical_dir.display()
            )
        })?;
        if !held_now {
            return Ok(StopOutcome::Asked(StopAsked {
                initial_pid: initial_pid.or(Some(pid)),
                method: StopMethod::LocalApi,
            }));
        }
        match (ops.read_holder_pid)(&canonical_dir) {
            Some(current_pid) if current_pid == pid => {}
            Some(_) => {
                return Ok(StopOutcome::Asked(StopAsked {
                    initial_pid: initial_pid.or(Some(pid)),
                    method: StopMethod::LocalApi,
                }));
            }
            None => {
                bail!(
                    "cannot stop daemon holding {} (recorded pid {pid} disappeared before signalling); stop that process manually",
                    lock_path.display()
                );
            }
        }
        match (ops.pid_owner_uid)(pid) {
            Some(target_uid) if target_uid == lock_uid => {}
            Some(target_uid) => {
                bail!(
                    "refusing to signal pid {pid} for {}: process is owned by uid {target_uid}, expected instance lock owner uid {lock_uid}",
                    lock_path.display()
                );
            }
            None => {
                bail!(
                    "refusing to signal pid {pid} for {}: cannot verify process owner uid matches instance lock owner uid {lock_uid}",
                    lock_path.display()
                );
            }
        }
        (ops.kill_pid)(pid)
            .with_context(|| format!("failed to send SIGTERM to x0xd (pid {pid})"))?;
        return Ok(StopOutcome::Asked(StopAsked {
            initial_pid: Some(pid),
            method: StopMethod::Sigterm,
        }));
    }

    match initial_pid.or_else(|| (ops.read_holder_pid)(&canonical_dir)) {
        Some(pid) => bail!(
            "cannot stop daemon holding {} (recorded pid {pid} is not a live x0xd process on this host, or is an embedded daemon); stop that process manually",
            lock_path.display()
        ),
        None => bail!(
            "cannot stop daemon holding {} (no live x0xd pid recorded); stop that process manually",
            lock_path.display()
        ),
    }
}

/// Inputs for the pure Windows six-gate handover decision so every gate can be
/// unit-tested on Unix and Windows alike.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct WindowsHandoverGateInput {
    pub(crate) pipe_missing_only: bool,
    pub(crate) lock_held_before: bool,
    pub(crate) port_is_symlink: bool,
    pub(crate) port_raw: Option<String>,
    pub(crate) port_mtime: Option<SystemTime>,
    pub(crate) lock_mtime: Option<SystemTime>,
    pub(crate) holder_pid_before: Option<u32>,
    pub(crate) health_status: Option<u16>,
    pub(crate) lock_held_after: bool,
    pub(crate) port_is_symlink_after: bool,
    pub(crate) port_mtime_after: Option<SystemTime>,
    pub(crate) lock_mtime_after: Option<SystemTime>,
    pub(crate) holder_pid_after: Option<u32>,
    pub(crate) port_raw_after: Option<String>,
}

/// Pure evaluation of the six Windows handover gates.
///
/// Returns the validated loopback `SocketAddr` when all six gates pass, or a
/// descriptive reason explaining which gate blocked TCP handover.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn evaluate_windows_handover_gates(
    input: &WindowsHandoverGateInput,
) -> std::result::Result<std::net::SocketAddr, &'static str> {
    if !input.pipe_missing_only {
        return Err("local API pipe check did not fail with missing pipe");
    }
    if !input.lock_held_before {
        return Err("instance lock is not held");
    }
    if input.port_is_symlink {
        return Err("api.port is a symlink");
    }
    let Some(raw) = input
        .port_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("api.port is missing or empty");
    };
    let addr = parse_loopback_socket_addr(raw).ok_or("api.port is not a loopback address")?;
    let (port_mtime_before, lock_mtime_before) = match (input.port_mtime, input.lock_mtime) {
        (Some(port_t), Some(lock_t)) if port_t >= lock_t => (port_t, lock_t),
        _ => return Err("api.port is older than instance.lock"),
    };
    if input.health_status != Some(200) {
        return Err("tokenless GET /health did not return 200");
    }
    if !input.lock_held_after {
        return Err("instance lock was released before shutdown");
    }
    if input.holder_pid_after != input.holder_pid_before {
        return Err("instance lock holder pid changed before shutdown");
    }
    if input.port_is_symlink_after {
        return Err("api.port became a symlink before shutdown");
    }
    let (port_mtime_after, lock_mtime_after) =
        match (input.port_mtime_after, input.lock_mtime_after) {
            (Some(port_t), Some(lock_t)) if port_t >= lock_t => (port_t, lock_t),
            _ => return Err("api.port became older than instance.lock before shutdown"),
        };
    if port_mtime_after != port_mtime_before {
        return Err("api.port modification time changed before shutdown");
    }
    if lock_mtime_after != lock_mtime_before {
        return Err("instance.lock modification time changed before shutdown");
    }
    if input.port_raw_after.as_deref().map(str::trim) != Some(raw) {
        return Err("api.port changed before shutdown");
    }
    Ok(addr)
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn parse_loopback_socket_addr(raw: &str) -> Option<std::net::SocketAddr> {
    let trimmed = raw
        .trim()
        .strip_prefix("http://")
        .unwrap_or_else(|| raw.trim());
    let addr: std::net::SocketAddr = trimmed.parse().ok()?;
    addr.ip().is_loopback().then_some(addr)
}

#[cfg(any(windows, test))]
async fn windows_handover_with<L, R>(
    instance_dir: &Path,
    initial_pid: Option<u32>,
    local_err: Option<&anyhow::Error>,
    env_token: Option<&str>,
    is_lock_held: L,
    read_holder_pid: R,
) -> Result<StopOutcome>
where
    L: Fn(&Path) -> std::io::Result<bool>,
    R: Fn(&Path) -> Option<u32>,
{
    let lock_path = instance_dir.join("instance.lock");
    let port_path = instance_dir.join("api.port");
    let fail_with_pid = |why: &str| -> anyhow::Error {
        match initial_pid.or_else(|| read_holder_pid(instance_dir)) {
            Some(pid) => anyhow::anyhow!(
                "cannot stop daemon holding {} (pid {pid}): {why}. End process {pid} manually",
                lock_path.display()
            ),
            None => anyhow::anyhow!(
                "cannot stop daemon holding {}: {why}. End that process manually",
                lock_path.display()
            ),
        }
    };

    // Check lock state first so an unknown lock error fails closed and a daemon
    // that already exited mid-reply over a live pipe reports Asked instead of
    // tripping the non-missing pipe gate.
    let lock_held_before = is_lock_held(instance_dir)
        .with_context(|| format!("cannot inspect instance lock in {}", instance_dir.display()))?;
    if !lock_held_before {
        return Ok(StopOutcome::Asked(StopAsked {
            initial_pid,
            method: StopMethod::LocalApi,
        }));
    }

    let holder_pid_before = read_holder_pid(instance_dir);
    if let (Some(orig), Some(cur)) = (initial_pid, holder_pid_before) {
        if cur != orig {
            return Ok(StopOutcome::Asked(StopAsked {
                initial_pid: Some(orig),
                method: StopMethod::LocalApi,
            }));
        }
    }
    if initial_pid.is_some() && holder_pid_before.is_none() {
        return Err(fail_with_pid(
            "instance lock holder pid became unreadable before shutdown",
        ));
    }

    let pipe_missing_only = local_err.is_some_and(|err| {
        matches!(
            x0x_client::local_socket_error_in(err),
            Some(LocalSocketError::Missing { .. })
        )
    });
    if !pipe_missing_only {
        return Err(fail_with_pid(
            "local API pipe failed with a non-missing error; refusing TCP handover",
        ));
    }

    let port_meta = std::fs::symlink_metadata(&port_path).ok();
    let port_is_symlink = port_meta
        .as_ref()
        .is_some_and(|m| m.file_type().is_symlink() || !m.file_type().is_file());
    let port_mtime = port_meta.as_ref().and_then(|m| m.modified().ok());
    let lock_mtime = std::fs::symlink_metadata(&lock_path)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .and_then(|m| m.modified().ok());
    let port_raw = if port_is_symlink {
        None
    } else {
        read_bounded_regular_file(&port_path, MAX_PORT_FILE_BYTES).ok()
    };

    let pre_addr = match port_raw
        .as_deref()
        .filter(|_| !port_is_symlink)
        .and_then(parse_loopback_socket_addr)
    {
        Some(addr) => addr,
        None => {
            return Err(fail_with_pid(
                "api.port is missing, symlinked, or non-loopback",
            ))
        }
    };

    // Short-circuit stale api.port before even probing /health.
    match (port_mtime, lock_mtime) {
        (Some(port_t), Some(lock_t)) if port_t >= lock_t => {}
        _ => return Err(fail_with_pid("api.port is older than instance.lock")),
    }

    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
        .context("failed to build Windows handover HTTP client")?;

    let health_status = http
        .get(format!("http://{pre_addr}/health"))
        .send()
        .await
        .ok()
        .map(|r| r.status().as_u16());

    let lock_held_after = is_lock_held(instance_dir)
        .with_context(|| format!("cannot inspect instance lock in {}", instance_dir.display()))?;
    if !lock_held_after {
        return Ok(StopOutcome::Asked(StopAsked {
            initial_pid,
            method: StopMethod::LocalApi,
        }));
    }
    let holder_pid_after = read_holder_pid(instance_dir);
    if let (Some(orig), Some(cur)) = (initial_pid, holder_pid_after) {
        if cur != orig {
            return Ok(StopOutcome::Asked(StopAsked {
                initial_pid: Some(orig),
                method: StopMethod::LocalApi,
            }));
        }
    }

    let port_meta_after = std::fs::symlink_metadata(&port_path).ok();
    let port_is_symlink_after = port_meta_after
        .as_ref()
        .is_some_and(|m| m.file_type().is_symlink() || !m.file_type().is_file());
    let port_mtime_after = port_meta_after.as_ref().and_then(|m| m.modified().ok());
    let lock_mtime_after = std::fs::symlink_metadata(&lock_path)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .and_then(|m| m.modified().ok());
    let port_raw_after = if port_is_symlink_after {
        None
    } else {
        read_bounded_regular_file(&port_path, MAX_PORT_FILE_BYTES).ok()
    };

    let input = WindowsHandoverGateInput {
        pipe_missing_only,
        lock_held_before,
        port_is_symlink,
        port_raw,
        port_mtime,
        lock_mtime,
        holder_pid_before,
        health_status,
        lock_held_after,
        port_is_symlink_after,
        port_mtime_after,
        lock_mtime_after,
        holder_pid_after,
        port_raw_after,
    };
    let addr = match evaluate_windows_handover_gates(&input) {
        Ok(addr) => addr,
        Err(why) => return Err(fail_with_pid(why)),
    };

    let token = match env_token.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tok) => Some(tok.to_string()),
        None => {
            let token_path = instance_dir.join("api-token");
            match std::fs::symlink_metadata(&token_path) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                    return Err(fail_with_pid("api-token is not a regular file"));
                }
                _ => DaemonClient::resolve_api_token_in(None, None, instance_dir),
            }
        }
    };

    let asked_pid = initial_pid.or(holder_pid_before);
    let mut req = http.post(format!("http://{addr}/shutdown"));
    if let Some(tok) = token {
        req = req.bearer_auth(tok);
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => Ok(StopOutcome::Asked(StopAsked {
            initial_pid: asked_pid,
            method: StopMethod::WindowsTcpHandover,
        })),
        Ok(resp) => Err(fail_with_pid(&format!(
            "TCP /shutdown handover returned HTTP {}",
            resp.status()
        ))),
        Err(err) if !err.is_connect() && !err.is_timeout() => Ok(StopOutcome::Asked(StopAsked {
            initial_pid: asked_pid,
            method: StopMethod::WindowsTcpHandover,
        })),
        Err(err) => {
            if matches!(is_lock_held(instance_dir), Ok(false)) {
                return Ok(StopOutcome::Asked(StopAsked {
                    initial_pid: asked_pid,
                    method: StopMethod::WindowsTcpHandover,
                }));
            }
            Err(fail_with_pid(&format!(
                "TCP /shutdown handover failed: {err}"
            )))
        }
    }
}

/// Wait until the daemon owning `instance_dir` has stopped:
/// waits for `asked.initial_pid` (when known) to exit first so lock probes do
/// not collide with a supervisor respawn, then confirms the lock is free or held
/// by a different pid.
pub(crate) async fn wait_stopped(
    instance_dir: &Path,
    asked: &StopAsked,
    timeout: Duration,
) -> Result<()> {
    wait_stopped_with(
        instance_dir,
        asked,
        timeout,
        pid_is_live_x0xd,
        InstanceLock::is_held,
        read_lock_holder_pid,
    )
    .await
}

pub(crate) async fn wait_stopped_with<P, L, R>(
    instance_dir: &Path,
    asked: &StopAsked,
    timeout: Duration,
    pid_is_live: P,
    is_lock_held: L,
    read_holder_pid: R,
) -> Result<()>
where
    P: Fn(u32) -> bool,
    L: Fn(&Path) -> std::io::Result<bool>,
    R: Fn(&Path) -> Option<u32>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let initial_pid_still_live = asked.initial_pid.is_some_and(&pid_is_live);
        if !initial_pid_still_live {
            match is_lock_held(instance_dir) {
                Ok(false) => return Ok(()),
                Ok(true) => {
                    if let (Some(old_pid), Some(cur_pid)) =
                        (asked.initial_pid, read_holder_pid(instance_dir))
                    {
                        if cur_pid != old_pid {
                            return Ok(());
                        }
                    }
                }
                Err(_) => {}
            }
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("x0xd did not stop within {} seconds", timeout.as_secs());
        }
        tokio::time::sleep(WAIT_STOPPED_POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    #[cfg(unix)]
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    #[cfg(unix)]
    fn private_tempdir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new()
            .prefix("x0x")
            .tempdir_in("/tmp")
            .unwrap_or_else(|_| tempfile::tempdir().expect("tempdir"));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
        dir
    }

    #[cfg(not(unix))]
    fn private_tempdir() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    #[test]
    fn windows_handover_gates_fail_individually_and_pass_together() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let t1 = t0 + Duration::from_secs(5);
        let base = WindowsHandoverGateInput {
            pipe_missing_only: true,
            lock_held_before: true,
            port_is_symlink: false,
            port_raw: Some("127.0.0.1:12700\n".to_string()),
            port_mtime: Some(t1),
            lock_mtime: Some(t0),
            holder_pid_before: Some(4242),
            health_status: Some(200),
            lock_held_after: true,
            port_is_symlink_after: false,
            port_mtime_after: Some(t1),
            lock_mtime_after: Some(t0),
            holder_pid_after: Some(4242),
            port_raw_after: Some("127.0.0.1:12700\n".to_string()),
        };

        assert_eq!(
            evaluate_windows_handover_gates(&base).expect("all gates pass"),
            "127.0.0.1:12700".parse().unwrap()
        );

        let mut g = base.clone();
        g.pipe_missing_only = false;
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.lock_held_before = false;
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.port_is_symlink = true;
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.port_raw = Some("10.0.0.5:12700".to_string());
        g.port_raw_after = g.port_raw.clone();
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.port_mtime = Some(t0);
        g.lock_mtime = Some(t1);
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.health_status = Some(503);
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.lock_held_after = false;
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.port_is_symlink_after = true;
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.port_mtime_after = Some(t0);
        g.lock_mtime_after = Some(t1);
        assert!(evaluate_windows_handover_gates(&g).is_err());

        // Changing either mtime while preserving port_mtime_after >= lock_mtime_after must fail.
        let mut g = base.clone();
        g.port_mtime_after = Some(t1 + Duration::from_secs(1));
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.lock_mtime_after = Some(t0 + Duration::from_secs(1));
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.port_mtime_after = Some(t1 + Duration::from_secs(10));
        g.lock_mtime_after = Some(t0 + Duration::from_secs(10));
        assert!(evaluate_windows_handover_gates(&g).is_err());

        // Holder pid must not change between before and after /health, even if initially None.
        let mut g = base.clone();
        g.holder_pid_after = Some(9999);
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.holder_pid_after = None;
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.holder_pid_before = None;
        g.holder_pid_after = Some(9999);
        assert!(evaluate_windows_handover_gates(&g).is_err());

        let mut g = base.clone();
        g.holder_pid_before = None;
        g.holder_pid_after = None;
        assert_eq!(
            evaluate_windows_handover_gates(&g).expect("unchanged None pids pass"),
            "127.0.0.1:12700".parse().unwrap()
        );

        let mut g = base.clone();
        g.port_raw_after = Some("127.0.0.1:12701".to_string());
        assert!(evaluate_windows_handover_gates(&g).is_err());
    }

    #[tokio::test]
    async fn windows_handover_io_enforces_gates_and_sends_token_only_on_shutdown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        type RecordedRequest = (String, String, Option<String>);

        let dir = private_tempdir();
        let lock_path = dir.path().join("instance.lock");
        let port_path = dir.path().join("api.port");
        let token_path = dir.path().join("api-token");
        std::fs::write(&lock_path, "4242\n").expect("lock");
        std::fs::write(&token_path, "win-handover-secret\n").expect("token");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        std::fs::write(&port_path, format!("{addr}\n")).expect("port");
        let t_lock = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let t_port = t_lock + Duration::from_secs(10);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&lock_path)
            .expect("open lock")
            .set_modified(t_lock)
            .expect("set lock mtime");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&port_path)
            .expect("open port")
            .set_modified(t_port)
            .expect("set port mtime");

        let health_code = Arc::new(AtomicU32::new(200));
        let recorded: Arc<Mutex<Vec<RecordedRequest>>> = Arc::default();
        let health_code_bg = Arc::clone(&health_code);
        let recorded_bg = Arc::clone(&recorded);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let mut lines = text.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut auth = None;
                for line in lines.take_while(|l| !l.is_empty()) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("authorization") {
                            auth = Some(v.trim().to_string());
                        }
                    }
                }
                recorded_bg
                    .lock()
                    .unwrap()
                    .push((method, path.clone(), auth));
                let (status, body) = if path == "/health" {
                    let code = health_code_bg.load(Ordering::SeqCst);
                    if code == 200 {
                        ("200 OK", r#"{"ok":true}"#)
                    } else {
                        ("503 Service Unavailable", r#"{"ok":false}"#)
                    }
                } else {
                    ("200 OK", r#"{"ok":true,"status":"shutting_down"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let missing_err: anyhow::Error = LocalSocketError::Missing {
            endpoint: r"\\.\pipe\x0x-api-test".to_string(),
            data_dir: dir.path().to_path_buf(),
        }
        .into();
        let refused_err: anyhow::Error = LocalSocketError::Refused {
            path: PathBuf::from(r"\\.\pipe\x0x-api-test"),
            reason: "it belongs to another user".to_string(),
        }
        .into();

        // Unknown lock state MUST be an error and touch nothing on TCP.
        let err = windows_handover_with(
            dir.path(),
            Some(4242),
            Some(&missing_err),
            None,
            |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied",
                ))
            },
            |_| Some(4242),
        )
        .await
        .expect_err("unknown lock state must fail closed");
        assert!(err.to_string().contains("instance lock"), "{err}");
        assert!(recorded.lock().unwrap().is_empty());

        // Non-Missing pipe error with lock already released => Asked (shutdown race), zero TCP.
        let race_ok = windows_handover_with(
            dir.path(),
            Some(4242),
            Some(&refused_err),
            None,
            |_| Ok(false),
            |_| Some(4242),
        )
        .await
        .expect("already stopped after pipe error");
        assert_eq!(
            race_ok,
            StopOutcome::Asked(StopAsked {
                initial_pid: Some(4242),
                method: StopMethod::LocalApi,
            })
        );
        assert!(recorded.lock().unwrap().is_empty());

        // Non-Missing pipe error with lock still held => refused, zero TCP.
        assert!(windows_handover_with(
            dir.path(),
            Some(4242),
            Some(&refused_err),
            None,
            |_| Ok(true),
            |_| Some(4242),
        )
        .await
        .is_err());
        assert!(recorded.lock().unwrap().is_empty());

        // Stale api.port older than instance.lock => refused before touching TCP.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&port_path)
            .expect("open port")
            .set_modified(t_lock - Duration::from_secs(5))
            .expect("set older port mtime");
        assert!(windows_handover_with(
            dir.path(),
            Some(4242),
            Some(&missing_err),
            None,
            |_| Ok(true),
            |_| Some(4242),
        )
        .await
        .is_err());
        assert!(recorded.lock().unwrap().is_empty());
        std::fs::OpenOptions::new()
            .write(true)
            .open(&port_path)
            .expect("open port")
            .set_modified(t_port)
            .expect("restore port mtime");

        // /health returning 503 => sends tokenless /health only, NEVER sends /shutdown or token.
        health_code.store(503, Ordering::SeqCst);
        assert!(windows_handover_with(
            dir.path(),
            Some(4242),
            Some(&missing_err),
            None,
            |_| Ok(true),
            |_| Some(4242),
        )
        .await
        .is_err());
        {
            let calls = recorded.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0], ("GET".into(), "/health".into(), None));
        }
        recorded.lock().unwrap().clear();
        health_code.store(200, Ordering::SeqCst);

        // Lock holder pid changes during /health => stops without sending token over TCP.
        let pid_calls = Arc::new(AtomicUsize::new(0));
        let pc = Arc::clone(&pid_calls);
        let replaced = windows_handover_with(
            dir.path(),
            Some(4242),
            Some(&missing_err),
            None,
            |_| Ok(true),
            move |_| {
                if pc.fetch_add(1, Ordering::SeqCst) == 0 {
                    Some(4242)
                } else {
                    Some(9999)
                }
            },
        )
        .await
        .expect("replacement pid counts as old daemon gone");
        assert_eq!(
            replaced,
            StopOutcome::Asked(StopAsked {
                initial_pid: Some(4242),
                method: StopMethod::LocalApi,
            })
        );
        {
            let calls = recorded.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0], ("GET".into(), "/health".into(), None));
        }
        recorded.lock().unwrap().clear();

        // All gates pass => exact sequence: tokenless GET /health, then POST /shutdown with token.
        let outcome = windows_handover_with(
            dir.path(),
            Some(4242),
            Some(&missing_err),
            None,
            |_| Ok(true),
            |_| Some(4242),
        )
        .await
        .expect("all gates pass");
        assert_eq!(
            outcome,
            StopOutcome::Asked(StopAsked {
                initial_pid: Some(4242),
                method: StopMethod::WindowsTcpHandover,
            })
        );
        {
            let calls = recorded.lock().unwrap();
            assert_eq!(calls.len(), 2, "{calls:?}");
            assert_eq!(calls[0], ("GET".into(), "/health".into(), None));
            assert_eq!(
                calls[1],
                (
                    "POST".into(),
                    "/shutdown".into(),
                    Some("Bearer win-handover-secret".into()),
                )
            );
        }

        server.abort();
    }

    #[tokio::test]
    async fn windows_handover_io_rejects_mtime_and_unknown_initial_pid_changes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        type RecordedRequest = (String, String, Option<String>);

        #[derive(Clone, Copy)]
        enum HealthMutation {
            None,
            BumpPortMtime,
            BumpLockMtime,
        }

        let dir = private_tempdir();
        let lock_path = dir.path().join("instance.lock");
        let port_path = dir.path().join("api.port");
        let token_path = dir.path().join("api-token");
        std::fs::write(&lock_path, "4242\n").expect("lock");
        std::fs::write(&token_path, "win-handover-secret\n").expect("token");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        std::fs::write(&port_path, format!("{addr}\n")).expect("port");
        let t_lock = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let t_port = t_lock + Duration::from_secs(10);
        let set_mtime = |path: &Path, t: SystemTime| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .expect("open for mtime")
                .set_modified(t)
                .expect("set mtime");
        };
        set_mtime(&lock_path, t_lock);
        set_mtime(&port_path, t_port);

        let mutation = Arc::new(Mutex::new(HealthMutation::None));
        let recorded: Arc<Mutex<Vec<RecordedRequest>>> = Arc::default();
        let mutation_bg = Arc::clone(&mutation);
        let recorded_bg = Arc::clone(&recorded);
        let lock_path_bg = lock_path.clone();
        let port_path_bg = port_path.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let mut lines = text.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut auth = None;
                for line in lines.take_while(|l| !l.is_empty()) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("authorization") {
                            auth = Some(v.trim().to_string());
                        }
                    }
                }
                recorded_bg
                    .lock()
                    .unwrap()
                    .push((method, path.clone(), auth));
                if path == "/health" {
                    let action = *mutation_bg.lock().unwrap();
                    match action {
                        HealthMutation::None => {}
                        HealthMutation::BumpPortMtime => {
                            std::fs::OpenOptions::new()
                                .write(true)
                                .open(&port_path_bg)
                                .expect("open port")
                                .set_modified(t_port + Duration::from_secs(5))
                                .expect("bump port mtime");
                        }
                        HealthMutation::BumpLockMtime => {
                            std::fs::OpenOptions::new()
                                .write(true)
                                .open(&lock_path_bg)
                                .expect("open lock")
                                .set_modified(t_lock + Duration::from_secs(2))
                                .expect("bump lock mtime");
                        }
                    }
                }
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let missing_err: anyhow::Error = LocalSocketError::Missing {
            endpoint: r"\\.\pipe\x0x-api-test".to_string(),
            data_dir: dir.path().to_path_buf(),
        }
        .into();
        let health_only: Vec<RecordedRequest> = vec![("GET".into(), "/health".into(), None)];

        // 1. api.port mtime changes during /health while still >= lock mtime and same port text => rejected, no token sent.
        *mutation.lock().unwrap() = HealthMutation::BumpPortMtime;
        let err = windows_handover_with(
            dir.path(),
            Some(4242),
            Some(&missing_err),
            None,
            |_| Ok(true),
            |_| Some(4242),
        )
        .await
        .expect_err("changed api.port mtime must fail Gate 6");
        assert!(err.to_string().contains("modification time"), "{err}");
        assert_eq!(*recorded.lock().unwrap(), health_only);
        recorded.lock().unwrap().clear();
        set_mtime(&port_path, t_port);

        // 2. instance.lock mtime changes during /health while port mtime still >= lock mtime => rejected, no token sent.
        *mutation.lock().unwrap() = HealthMutation::BumpLockMtime;
        let err = windows_handover_with(
            dir.path(),
            Some(4242),
            Some(&missing_err),
            None,
            |_| Ok(true),
            |_| Some(4242),
        )
        .await
        .expect_err("changed instance.lock mtime must fail Gate 6");
        assert!(err.to_string().contains("modification time"), "{err}");
        assert_eq!(*recorded.lock().unwrap(), health_only);
        recorded.lock().unwrap().clear();
        set_mtime(&lock_path, t_lock);
        *mutation.lock().unwrap() = HealthMutation::None;

        // 3. initial_pid is None and holder pid changes during /health => rejected, no token sent.
        for (before, after) in [
            (None, Some(9999)),
            (Some(4242), Some(9999)),
            (Some(4242), None),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let c = Arc::clone(&calls);
            let err = windows_handover_with(
                dir.path(),
                None,
                Some(&missing_err),
                None,
                |_| Ok(true),
                move |_| {
                    if c.fetch_add(1, Ordering::SeqCst) == 0 {
                        before
                    } else {
                        after
                    }
                },
            )
            .await
            .expect_err("holder pid change with unknown initial_pid must fail Gate 6");
            assert!(
                err.to_string().contains("holder pid"),
                "before={before:?} after={after:?}: {err}"
            );
            assert_eq!(
                *recorded.lock().unwrap(),
                health_only,
                "before={before:?} after={after:?}"
            );
            recorded.lock().unwrap().clear();
        }

        // 4. initial_pid is Some(4242), holder pid vanishes after /health => rejected, no token sent.
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let err = windows_handover_with(
            dir.path(),
            Some(4242),
            Some(&missing_err),
            None,
            |_| Ok(true),
            move |_| {
                if c.fetch_add(1, Ordering::SeqCst) == 0 {
                    Some(4242)
                } else {
                    None
                }
            },
        )
        .await
        .expect_err("holder pid vanishing during /health must fail Gate 6");
        assert!(err.to_string().contains("holder pid"), "{err}");
        assert_eq!(*recorded.lock().unwrap(), health_only);
        recorded.lock().unwrap().clear();

        // 5. initial_pid is None and holder pid stays None across /health => allowed when all other gates pass.
        let outcome = windows_handover_with(
            dir.path(),
            None,
            Some(&missing_err),
            None,
            |_| Ok(true),
            |_| None,
        )
        .await
        .expect("unchanged unknown holder pid passes when all gates hold");
        assert_eq!(
            outcome,
            StopOutcome::Asked(StopAsked {
                initial_pid: None,
                method: StopMethod::WindowsTcpHandover,
            })
        );
        let expected_both: Vec<RecordedRequest> = vec![
            ("GET".into(), "/health".into(), None),
            (
                "POST".into(),
                "/shutdown".into(),
                Some("Bearer win-handover-secret".into()),
            ),
        ];
        assert_eq!(*recorded.lock().unwrap(), expected_both);

        server.abort();
    }

    #[cfg(unix)]
    #[test]
    fn unix_handover_signals_lock_holder_and_needs_lock() {
        use std::os::unix::fs::MetadataExt;

        let dir = private_tempdir();
        let lock_path = dir.path().join("instance.lock");
        std::fs::write(&lock_path, "4242\n").expect("lock file");
        let lock_uid = std::fs::metadata(&lock_path).expect("lock meta").uid();
        let signalled = Arc::new(AtomicU32::new(0));
        let s = Arc::clone(&signalled);

        let outcome = unix_handover(
            dir.path(),
            Some(4242),
            UnixHandoverOps {
                is_lock_held: |_: &Path| Ok(true),
                find_live_x0xd_pid: |_: &Path| Some(4242),
                read_holder_pid: |_: &Path| Some(4242),
                pid_owner_uid: |_| Some(lock_uid),
                kill_pid: move |pid| {
                    s.store(pid, Ordering::SeqCst);
                    Ok(())
                },
            },
        )
        .expect("handover succeeds");
        assert_eq!(signalled.load(Ordering::SeqCst), 4242);
        assert_eq!(
            outcome,
            StopOutcome::Asked(StopAsked {
                initial_pid: Some(4242),
                method: StopMethod::Sigterm,
            })
        );

        // Free lock with live recorded pid => NO signal.
        let signalled2 = Arc::new(AtomicU32::new(0));
        let s2 = Arc::clone(&signalled2);
        let outcome = unix_handover(
            dir.path(),
            Some(4242),
            UnixHandoverOps {
                is_lock_held: |_: &Path| Ok(false),
                find_live_x0xd_pid: |_: &Path| Some(4242),
                read_holder_pid: |_: &Path| Some(4242),
                pid_owner_uid: |_| Some(lock_uid),
                kill_pid: move |pid| {
                    s2.store(pid, Ordering::SeqCst);
                    Ok(())
                },
            },
        )
        .expect("lock already free");
        assert_eq!(signalled2.load(Ordering::SeqCst), 0);
        assert!(matches!(outcome, StopOutcome::Asked(_)));

        // Lock held by a different pid than initial_pid => NEVER signal the new process.
        let outcome = unix_handover(
            dir.path(),
            Some(4242),
            UnixHandoverOps {
                is_lock_held: |_: &Path| Ok(true),
                find_live_x0xd_pid: |_: &Path| Some(7777),
                read_holder_pid: |_: &Path| Some(7777),
                pid_owner_uid: |_| Some(lock_uid),
                kill_pid: |_| panic!("must not signal replacement process"),
            },
        )
        .expect("replacement process counts as original daemon gone");
        assert_eq!(
            outcome,
            StopOutcome::Asked(StopAsked {
                initial_pid: Some(4242),
                method: StopMethod::LocalApi,
            })
        );

        // Lock held, no live x0xd pid => error naming instance.lock.
        let err = unix_handover(
            dir.path(),
            Some(9999),
            UnixHandoverOps {
                is_lock_held: |_: &Path| Ok(true),
                find_live_x0xd_pid: |_: &Path| None,
                read_holder_pid: |_: &Path| Some(9999),
                pid_owner_uid: |_| Some(lock_uid),
                kill_pid: |_| panic!("must not signal"),
            },
        )
        .expect_err("must fail without live x0xd pid");
        assert!(err.to_string().contains("instance.lock"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn unix_handover_refuses_mismatched_or_unverifiable_target_uid() {
        use std::os::unix::fs::MetadataExt;

        let dir = private_tempdir();
        let lock_path = dir.path().join("instance.lock");
        std::fs::write(&lock_path, "4242\n").expect("lock file");
        let lock_uid = std::fs::metadata(&lock_path).expect("lock meta").uid();

        let err = unix_handover(
            dir.path(),
            Some(4242),
            UnixHandoverOps {
                is_lock_held: |_: &Path| Ok(true),
                find_live_x0xd_pid: |_: &Path| Some(4242),
                read_holder_pid: |_: &Path| Some(4242),
                pid_owner_uid: |_| Some(lock_uid.wrapping_add(1)),
                kill_pid: |_| panic!("must not signal process owned by another uid"),
            },
        )
        .expect_err("mismatched process uid must be refused");
        assert!(err.to_string().contains("owned by uid"), "{err}");

        let err = unix_handover(
            dir.path(),
            Some(4242),
            UnixHandoverOps {
                is_lock_held: |_: &Path| Ok(true),
                find_live_x0xd_pid: |_: &Path| Some(4242),
                read_holder_pid: |_: &Path| Some(4242),
                pid_owner_uid: |_| None,
                kill_pid: |_| panic!("must not signal process with unverifiable uid"),
            },
        )
        .expect_err("unverifiable process uid must be refused");
        assert!(
            err.to_string().contains("cannot verify process owner uid"),
            "{err}"
        );

        let signalled = Arc::new(AtomicU32::new(0));
        let s = Arc::clone(&signalled);
        let outcome = unix_handover(
            dir.path(),
            Some(4242),
            UnixHandoverOps {
                is_lock_held: |_: &Path| Ok(true),
                find_live_x0xd_pid: |_: &Path| Some(4242),
                read_holder_pid: |_: &Path| Some(4242),
                pid_owner_uid: |_| Some(lock_uid),
                kill_pid: move |pid| {
                    s.store(pid, Ordering::SeqCst);
                    Ok(())
                },
            },
        )
        .expect("matching process uid succeeds");
        assert_eq!(signalled.load(Ordering::SeqCst), 4242);
        assert_eq!(
            outcome,
            StopOutcome::Asked(StopAsked {
                initial_pid: Some(4242),
                method: StopMethod::Sigterm,
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_handover_refuses_when_recorded_holder_pid_disappears_before_signalling() {
        use std::os::unix::fs::MetadataExt;

        let dir = private_tempdir();
        let lock_path = dir.path().join("instance.lock");
        std::fs::write(&lock_path, "4242\n").expect("lock file");
        let lock_uid = std::fs::metadata(&lock_path).expect("lock meta").uid();

        let err = unix_handover(
            dir.path(),
            Some(4242),
            UnixHandoverOps {
                is_lock_held: |_: &Path| Ok(true),
                find_live_x0xd_pid: |_: &Path| Some(4242),
                read_holder_pid: |_: &Path| None,
                pid_owner_uid: |_| Some(lock_uid),
                kill_pid: |_| panic!("must not signal when recorded pid disappeared"),
            },
        )
        .expect_err("disappeared holder pid must refuse to signal");
        assert!(
            err.to_string().contains("disappeared before signalling"),
            "{err}"
        );

        let lock_path_bg = lock_path.clone();
        let err = unix_handover(
            dir.path(),
            Some(4242),
            UnixHandoverOps {
                is_lock_held: |_: &Path| Ok(true),
                find_live_x0xd_pid: move |_: &Path| {
                    std::fs::write(&lock_path_bg, "").expect("clear lock pid");
                    Some(4242)
                },
                read_holder_pid: read_lock_holder_pid,
                pid_owner_uid: |_| Some(lock_uid),
                kill_pid: |_| panic!("must not signal after lock pid cleared"),
            },
        )
        .expect_err("cleared instance.lock must refuse to signal");
        assert!(
            err.to_string().contains("disappeared before signalling"),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn parse_proc_status_uid_accepts_uniform_uid_and_rejects_mismatched_or_zombie() {
        assert_eq!(
            parse_proc_status_uid(
                "Name:\tx0xd\nState:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\n"
            ),
            Some(1000)
        );
        assert_eq!(
            parse_proc_status_uid("Name:\tx0xd\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\n"),
            Some(0)
        );
        assert_eq!(
            parse_proc_status_uid("State:\tS (sleeping)\nUid:\t1000\t0\t0\t0\n"),
            None
        );
        assert_eq!(
            parse_proc_status_uid("State:\tS (sleeping)\nUid:\t0\t1000\t0\t1000\n"),
            None
        );
        assert_eq!(
            parse_proc_status_uid("State:\tZ (zombie)\nUid:\t1000\t1000\t1000\t1000\n"),
            None
        );
        assert_eq!(
            parse_proc_status_uid("State:\tS (sleeping)\nUid:\t1000\t1000\t1000\n"),
            None
        );
        assert_eq!(
            parse_proc_status_uid("State:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\t1000\n"),
            None
        );
        assert_eq!(parse_proc_status_uid("Name:\tx0xd\n"), None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn process_owner_uid_matches_current_process_and_rejects_zero() {
        assert_eq!(
            process_owner_uid(std::process::id()),
            Some(x0x_api::local_endpoint::current_euid())
        );
        assert_eq!(process_owner_uid(0), None);
    }

    #[cfg(unix)]
    #[test]
    fn unix_handover_refuses_symlink_and_non_regular_lock() {
        let euid = x0x_api::local_endpoint::current_euid();

        // Symlink instance.lock refused before signalling.
        let dir = private_tempdir();
        let target = dir.path().join("other.lock");
        std::fs::write(&target, "4242\n").expect("target");
        std::os::unix::fs::symlink(&target, dir.path().join("instance.lock"))
            .expect("symlink lock");
        let err = unix_handover(
            dir.path(),
            Some(4242),
            UnixHandoverOps {
                is_lock_held: |_: &Path| Ok(true),
                find_live_x0xd_pid: |_: &Path| Some(4242),
                read_holder_pid: |_: &Path| Some(4242),
                pid_owner_uid: |_| Some(euid),
                kill_pid: |_| panic!("must not signal via symlink lock"),
            },
        )
        .expect_err("symlink instance.lock must be refused");
        assert!(err.to_string().contains("not a regular file"), "{err}");

        // Non-regular instance.lock (directory) refused before signalling.
        let dir2 = private_tempdir();
        std::fs::create_dir(dir2.path().join("instance.lock")).expect("dir lock");
        let err = unix_handover(
            dir2.path(),
            Some(4242),
            UnixHandoverOps {
                is_lock_held: |_: &Path| Ok(true),
                find_live_x0xd_pid: |_: &Path| Some(4242),
                read_holder_pid: |_: &Path| Some(4242),
                pid_owner_uid: |_| Some(euid),
                kill_pid: |_| panic!("must not signal via non-regular lock"),
            },
        )
        .expect_err("directory instance.lock must be refused");
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_request_stop_group_writable_dir_falls_back_to_sigterm_without_tcp() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::ExitStatusExt;

        for case in ["group-writable-no-socket", "group-writable-with-socket"] {
            let dir = private_tempdir();
            let trap = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("trap");
            let trap_addr = trap.local_addr().expect("addr");
            let trap_hit = Arc::new(AtomicBool::new(false));
            let trap_hit_bg = Arc::clone(&trap_hit);
            let trap_task = tokio::spawn(async move {
                if trap.accept().await.is_ok() {
                    trap_hit_bg.store(true, Ordering::SeqCst);
                }
            });
            std::fs::write(dir.path().join("api.port"), format!("{trap_addr}\n")).expect("port");
            std::fs::write(dir.path().join("api-token"), "super-secret\n").expect("token");

            let _live_sock = if case == "group-writable-with-socket" {
                let sock = dir.path().join("api.sock");
                let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind sock");
                std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))
                    .expect("chmod sock");
                Some(listener)
            } else {
                None
            };

            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o775))
                .expect("chmod 0775");

            let mut child = std::process::Command::new("sleep")
                .arg("60")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn child");
            let child_pid = child.id();

            let _lock = InstanceLock::acquire(dir.path()).expect("hold lock");
            std::fs::write(dir.path().join("instance.lock"), format!("{child_pid}\n"))
                .expect("record child pid");

            let socket_err = try_local_api_shutdown(dir.path(), None)
                .await
                .expect_err("group-writable dir must refuse socket shutdown");
            assert!(
                matches!(
                    x0x_client::local_socket_error_in(&socket_err),
                    Some(LocalSocketError::Refused { reason, .. })
                        if reason == "other users can write to it"
                ),
                "{case}: expected directory refusal, got {socket_err:#}"
            );

            let outcome = request_stop_unix_with(
                dir.path(),
                UnixHandoverOps {
                    is_lock_held: InstanceLock::is_held,
                    find_live_x0xd_pid: |_: &Path| Some(child_pid),
                    read_holder_pid: read_lock_holder_pid,
                    pid_owner_uid: process_owner_uid,
                    kill_pid: send_sigterm,
                },
            )
            .await
            .expect("group-writable dir must still fall back to SIGTERM");
            assert_eq!(
                outcome,
                StopOutcome::Asked(StopAsked {
                    initial_pid: Some(child_pid),
                    method: StopMethod::Sigterm,
                }),
                "{case}"
            );

            let status = child.wait().expect("child wait");
            assert_eq!(
                status.signal(),
                Some(libc::SIGTERM),
                "{case}: child must be terminated by SIGTERM, got {status:?}"
            );
            assert!(
                !trap_hit.load(Ordering::SeqCst),
                "{case}: TCP trap must never receive a connection during Unix request_stop"
            );
            trap_task.abort();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_request_stop_missing_and_stale_socket_signals_child_and_never_touches_tcp_trap() {
        use std::os::unix::process::ExitStatusExt;

        for case in ["missing-socket", "stale-socket"] {
            let dir = private_tempdir();
            let trap = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("trap");
            let trap_addr = trap.local_addr().expect("addr");
            let trap_hit = Arc::new(AtomicBool::new(false));
            let trap_hit_bg = Arc::clone(&trap_hit);
            let trap_task = tokio::spawn(async move {
                if trap.accept().await.is_ok() {
                    trap_hit_bg.store(true, Ordering::SeqCst);
                }
            });
            std::fs::write(dir.path().join("api.port"), format!("{trap_addr}\n")).expect("port");
            std::fs::write(dir.path().join("api-token"), "super-secret\n").expect("token");
            if case == "stale-socket" {
                let _stale = std::os::unix::net::UnixListener::bind(dir.path().join("api.sock"))
                    .expect("stale sock");
            }

            let mut child = std::process::Command::new("sleep")
                .arg("60")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn child");
            let child_pid = child.id();

            let _lock = InstanceLock::acquire(dir.path()).expect("hold lock");
            // Record the child's pid in instance.lock while keeping the flock held.
            std::fs::write(dir.path().join("instance.lock"), format!("{child_pid}\n"))
                .expect("record child pid");

            let outcome = request_stop_unix_with(
                dir.path(),
                UnixHandoverOps {
                    is_lock_held: InstanceLock::is_held,
                    find_live_x0xd_pid: |_: &Path| Some(child_pid),
                    read_holder_pid: read_lock_holder_pid,
                    pid_owner_uid: process_owner_uid,
                    kill_pid: send_sigterm,
                },
            )
            .await
            .expect("request_stop must fall back to SIGTERM");
            assert_eq!(
                outcome,
                StopOutcome::Asked(StopAsked {
                    initial_pid: Some(child_pid),
                    method: StopMethod::Sigterm,
                }),
                "{case}"
            );

            let status = child.wait().expect("child wait");
            assert_eq!(
                status.signal(),
                Some(libc::SIGTERM),
                "{case}: child must be terminated by SIGTERM, got {status:?}"
            );
            assert!(
                !trap_hit.load(Ordering::SeqCst),
                "{case}: TCP trap must never receive a connection during Unix request_stop"
            );
            trap_task.abort();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_request_stop_falls_back_to_sigterm_on_socket_401_and_long_path() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Case 1: live socket returns HTTP 401 => falls back to verified SIGTERM, zero TCP.
        let dir = private_tempdir();
        let trap = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("trap");
        let trap_addr = trap.local_addr().expect("addr");
        let trap_hit = Arc::new(AtomicBool::new(false));
        let trap_hit_bg = Arc::clone(&trap_hit);
        let trap_task = tokio::spawn(async move {
            if trap.accept().await.is_ok() {
                trap_hit_bg.store(true, Ordering::SeqCst);
            }
        });
        let sock = dir.path().join("api.sock");
        let listener = tokio::net::UnixListener::bind(&sock).expect("bind sock");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        std::fs::write(dir.path().join("api.port"), format!("{trap_addr}\n")).expect("port");
        std::fs::write(dir.path().join("api-token"), "wrong-tok\n").expect("tok");
        let _lock = InstanceLock::acquire(dir.path()).expect("lock");
        let self_pid = std::process::id();
        let server = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let body = r#"{"ok":false,"error":"unauthorized"}"#;
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let signalled = Arc::new(AtomicU32::new(0));
        let s = Arc::clone(&signalled);
        let outcome = request_stop_unix_with(
            dir.path(),
            UnixHandoverOps {
                is_lock_held: InstanceLock::is_held,
                find_live_x0xd_pid: |_: &Path| Some(self_pid),
                read_holder_pid: read_lock_holder_pid,
                pid_owner_uid: process_owner_uid,
                kill_pid: move |pid| {
                    s.store(pid, Ordering::SeqCst);
                    Ok(())
                },
            },
        )
        .await
        .expect("401 over socket must fall back to verified SIGTERM");
        assert_eq!(signalled.load(Ordering::SeqCst), self_pid);
        assert_eq!(
            outcome,
            StopOutcome::Asked(StopAsked {
                initial_pid: Some(self_pid),
                method: StopMethod::Sigterm,
            })
        );
        assert!(
            !trap_hit.load(Ordering::SeqCst),
            "TCP trap must never receive a connection on 401 fallback"
        );
        server.abort();
        trap_task.abort();

        // Case 2: socket path exceeds sun_path => falls back to verified SIGTERM, zero TCP.
        let long_root = private_tempdir();
        let long_dir = long_root.path().join("a".repeat(60)).join("b".repeat(60));
        std::fs::create_dir_all(&long_dir).expect("create long dir");
        std::fs::set_permissions(&long_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod long dir");
        let trap2 = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("trap2");
        let trap2_addr = trap2.local_addr().expect("addr2");
        let trap2_hit = Arc::new(AtomicBool::new(false));
        let trap2_hit_bg = Arc::clone(&trap2_hit);
        let trap2_task = tokio::spawn(async move {
            if trap2.accept().await.is_ok() {
                trap2_hit_bg.store(true, Ordering::SeqCst);
            }
        });
        std::fs::write(long_dir.join("api.port"), format!("{trap2_addr}\n")).expect("port");
        std::fs::write(long_dir.join("api-token"), "secret\n").expect("tok");
        let _lock2 = InstanceLock::acquire(&long_dir).expect("lock2");

        let long_err = try_local_api_shutdown(&long_dir, None)
            .await
            .expect_err("overlong socket path must fail socket shutdown");
        assert!(
            matches!(
                x0x_client::local_socket_error_in(&long_err),
                Some(LocalSocketError::PathTooLong { .. })
            ),
            "expected PathTooLong, got {long_err:#}"
        );

        let signalled2 = Arc::new(AtomicU32::new(0));
        let s2 = Arc::clone(&signalled2);
        let outcome2 = request_stop_unix_with(
            &long_dir,
            UnixHandoverOps {
                is_lock_held: InstanceLock::is_held,
                find_live_x0xd_pid: |_: &Path| Some(self_pid),
                read_holder_pid: read_lock_holder_pid,
                pid_owner_uid: process_owner_uid,
                kill_pid: move |pid| {
                    s2.store(pid, Ordering::SeqCst);
                    Ok(())
                },
            },
        )
        .await
        .expect("overlong socket path must fall back to verified SIGTERM");
        assert_eq!(signalled2.load(Ordering::SeqCst), self_pid);
        assert_eq!(
            outcome2,
            StopOutcome::Asked(StopAsked {
                initial_pid: Some(self_pid),
                method: StopMethod::Sigterm,
            })
        );
        assert!(
            !trap2_hit.load(Ordering::SeqCst),
            "TCP trap must never receive a connection on long-path fallback"
        );
        trap2_task.abort();

        // Case 3: refused socket (regular file at api.sock) => falls back to verified SIGTERM, zero TCP.
        let refused_dir = private_tempdir();
        let trap3 = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("trap3");
        let trap3_addr = trap3.local_addr().expect("addr3");
        let trap3_hit = Arc::new(AtomicBool::new(false));
        let trap3_hit_bg = Arc::clone(&trap3_hit);
        let trap3_task = tokio::spawn(async move {
            if trap3.accept().await.is_ok() {
                trap3_hit_bg.store(true, Ordering::SeqCst);
            }
        });
        std::fs::write(refused_dir.path().join("api.sock"), "not-a-socket").expect("fake sock");
        std::fs::write(
            refused_dir.path().join("api.port"),
            format!("{trap3_addr}\n"),
        )
        .expect("port");
        std::fs::write(refused_dir.path().join("api-token"), "secret\n").expect("tok");
        let _lock3 = InstanceLock::acquire(refused_dir.path()).expect("lock3");

        let refused_err = try_local_api_shutdown(refused_dir.path(), None)
            .await
            .expect_err("non-socket api.sock must fail with Refused");
        assert!(
            matches!(
                x0x_client::local_socket_error_in(&refused_err),
                Some(LocalSocketError::Refused { .. })
            ),
            "expected Refused, got {refused_err:#}"
        );

        let signalled3 = Arc::new(AtomicU32::new(0));
        let s3 = Arc::clone(&signalled3);
        let outcome3 = request_stop_unix_with(
            refused_dir.path(),
            UnixHandoverOps {
                is_lock_held: InstanceLock::is_held,
                find_live_x0xd_pid: |_: &Path| Some(self_pid),
                read_holder_pid: read_lock_holder_pid,
                pid_owner_uid: process_owner_uid,
                kill_pid: move |pid| {
                    s3.store(pid, Ordering::SeqCst);
                    Ok(())
                },
            },
        )
        .await
        .expect("refused socket must fall back to verified SIGTERM");
        assert_eq!(signalled3.load(Ordering::SeqCst), self_pid);
        assert_eq!(
            outcome3,
            StopOutcome::Asked(StopAsked {
                initial_pid: Some(self_pid),
                method: StopMethod::Sigterm,
            })
        );
        assert!(
            !trap3_hit.load(Ordering::SeqCst),
            "TCP trap must never receive a connection on refused-socket fallback"
        );
        trap3_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn wait_stopped_uses_the_lock_and_waits_for_pid_first() {
        let dir = private_tempdir();
        let asked = StopAsked {
            initial_pid: Some(1111),
            method: StopMethod::LocalApi,
        };

        let pid_polls = Arc::new(AtomicUsize::new(0));
        let lock_polls = Arc::new(AtomicUsize::new(0));
        let pp = Arc::clone(&pid_polls);
        let lp = Arc::clone(&lock_polls);
        wait_stopped_with(
            dir.path(),
            &asked,
            Duration::from_secs(5),
            move |_| pp.fetch_add(1, Ordering::SeqCst) < 3,
            move |_| {
                lp.fetch_add(1, Ordering::SeqCst);
                Ok(false)
            },
            |_| None,
        )
        .await
        .expect("stopped once pid exits and lock free");
        assert_eq!(pid_polls.load(Ordering::SeqCst), 4);
        assert_eq!(
            lock_polls.load(Ordering::SeqCst),
            1,
            "lock must not be probed while recorded pid is still live"
        );

        let err = wait_stopped_with(
            dir.path(),
            &asked,
            Duration::from_millis(350),
            |_| false,
            |_| Ok(true),
            |_| Some(1111),
        )
        .await
        .expect_err("held lock with same pid must time out");
        assert!(err.to_string().contains("did not stop"), "{err}");

        wait_stopped_with(
            dir.path(),
            &asked,
            Duration::from_secs(5),
            |_| false,
            |_| Ok(true),
            |_| Some(2222),
        )
        .await
        .expect("different holder pid means old daemon exited");
    }
}
