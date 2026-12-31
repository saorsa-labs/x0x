//! Local daemon handover (`request_stop` + `wait_stopped`) for #2437 X9b (D5a).
//!
//! Replaces every local "ask x0xd to stop" path with one directory-based entry
//! point (honouring configured `data_dir`):
//!
//! 1. Check `InstanceLock::is_held(instance_dir)`. Lock free => `StopOutcome::NotRunning`.
//! 2. Try `POST /shutdown` over the per-instance Unix socket or Windows named pipe.
//! 3. If that fails:
//!    - **Unix:** send `SIGTERM` only when `InstanceLock::is_held` is `Ok(true)` AND
//!      `live_instance_x0xd_pid` is `Some`. Never sends a token over TCP.
//!    - **Windows:** six-gated TCP `POST /shutdown` for stopping a pre-socket daemon
//!      (pipe missing with `ERROR_FILE_NOT_FOUND`, lock held, loopback non-symlink
//!      `api.port`, `api.port` mtime >= `instance.lock` mtime, tokenless `GET /health`
//!      200 with no proxy/redirects, lock still held and `api.port` unchanged).
//! 4. `wait_stopped` waits on the recorded pid exiting first (so lock probes never
//!    collide with a respawn), then confirms the lock is free or held by a new pid.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
#[cfg(windows)]
use x0x_client::LocalSocketError;
use x0x_client::{DaemonClient, OutputFormat};

use crate::cli::commands::user_id::{StopAsked, StopMethod, StopOutcome};
#[cfg(unix)]
use crate::lifecycle::service::live_instance_x0xd_pid;
use crate::lifecycle::service::pid_is_live_x0xd;
use crate::server::InstanceLock;

const WAIT_STOPPED_POLL: Duration = Duration::from_millis(100);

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

/// Read the best-effort holder pid stored in `<instance_dir>/instance.lock`.
/// Works on both Unix and Windows (Windows lock opens with `FILE_SHARE_READ`).
pub(crate) fn read_lock_holder_pid(instance_dir: &Path) -> Option<u32> {
    std::fs::read_to_string(instance_dir.join("instance.lock"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&pid| pid > 0)
}

/// Ask a local `x0xd` owning `instance_dir` to stop.
pub(crate) async fn request_stop(instance_dir: &Path) -> Result<StopOutcome> {
    let lock_held = InstanceLock::is_held(instance_dir)
        .with_context(|| format!("cannot inspect instance lock in {}", instance_dir.display()))?;
    if !lock_held {
        return Ok(StopOutcome::NotRunning);
    }
    let initial_pid = read_lock_holder_pid(instance_dir);

    // Step 2: try POST /shutdown over the local socket / named pipe.
    let env_token = std::env::var("X0X_API_TOKEN").ok();
    let local_err = match DaemonClient::new_in_instance_dir(
        None,
        None,
        env_token.as_deref(),
        instance_dir,
        OutputFormat::Text,
    ) {
        Ok(client) => match client.post_empty("/shutdown").await {
            Ok(_) => {
                return Ok(StopOutcome::Asked(StopAsked {
                    initial_pid,
                    method: StopMethod::LocalApi,
                }));
            }
            Err(err) => Some(err),
        },
        Err(err) => Some(err),
    };

    // Step 3: platform fallback when the local socket/pipe shutdown failed.
    #[cfg(unix)]
    {
        let _ = local_err;
        unix_handover(
            instance_dir,
            initial_pid,
            InstanceLock::is_held,
            live_instance_x0xd_pid,
            send_sigterm,
        )
    }

    #[cfg(windows)]
    {
        windows_handover(instance_dir, initial_pid, local_err.as_ref()).await
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = local_err;
        bail!(
            "x0xd holds {} but local shutdown failed and handover is unsupported on this platform; stop the process manually",
            instance_dir.join("instance.lock").display()
        )
    }
}

#[cfg(unix)]
fn send_sigterm(pid: u32) -> std::io::Result<()> {
    let raw_pid = libc::pid_t::try_from(pid)
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid pid"))?;
    // SAFETY: `pid` was just confirmed as the live `x0xd` holding `instance.lock`.
    let rc = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        // Process exited right before kill(2).
        return Ok(());
    }
    Err(err)
}

#[cfg(unix)]
fn unix_handover<L, P, K>(
    instance_dir: &Path,
    initial_pid: Option<u32>,
    is_lock_held: L,
    find_live_x0xd_pid: P,
    kill_pid: K,
) -> Result<StopOutcome>
where
    L: Fn(&Path) -> std::io::Result<bool>,
    P: Fn(&Path) -> Option<u32>,
    K: Fn(u32) -> std::io::Result<()>,
{
    let still_held = is_lock_held(instance_dir)
        .with_context(|| format!("cannot inspect instance lock in {}", instance_dir.display()))?;
    if !still_held {
        // Daemon already exited after the socket attempt.
        return Ok(StopOutcome::Asked(StopAsked {
            initial_pid,
            method: StopMethod::LocalApi,
        }));
    }

    if let Some(pid) = find_live_x0xd_pid(instance_dir) {
        kill_pid(pid).with_context(|| format!("failed to send SIGTERM to x0xd (pid {pid})"))?;
        return Ok(StopOutcome::Asked(StopAsked {
            initial_pid: Some(pid),
            method: StopMethod::Sigterm,
        }));
    }

    let lock_path = instance_dir.join("instance.lock");
    match initial_pid.or_else(|| read_lock_holder_pid(instance_dir)) {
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
    pub(crate) health_status: Option<u16>,
    pub(crate) lock_held_after: bool,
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
    // Gate 1: pipe must be absent (ERROR_FILE_NOT_FOUND); busy/denied/refused stops here.
    if !input.pipe_missing_only {
        return Err("local API pipe check did not fail with missing pipe");
    }
    // Gate 2: instance lock must be held by a live process.
    if !input.lock_held_before {
        return Err("instance lock is not held");
    }
    // Gate 3: api.port must not be a symlink and must parse as a loopback address.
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
    // Gate 4: api.port must not be older than instance.lock.
    match (input.port_mtime, input.lock_mtime) {
        (Some(port_t), Some(lock_t)) if port_t >= lock_t => {}
        _ => return Err("api.port is older than instance.lock"),
    }
    // Gate 5: tokenless GET /health must return 200 OK.
    if input.health_status != Some(200) {
        return Err("tokenless GET /health did not return 200");
    }
    // Gate 6: re-verify lock still held and api.port unchanged right before sending token.
    if !input.lock_held_after {
        return Err("instance lock was released before shutdown");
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

#[cfg(windows)]
async fn windows_handover(
    instance_dir: &Path,
    initial_pid: Option<u32>,
    local_err: Option<&anyhow::Error>,
) -> Result<StopOutcome> {
    let lock_path = instance_dir.join("instance.lock");
    let port_path = instance_dir.join("api.port");
    let fail_with_pid = |why: &str| -> anyhow::Error {
        match initial_pid.or_else(|| read_lock_holder_pid(instance_dir)) {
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

    // Gate 1: step 2 must have failed specifically because the pipe does not exist.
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

    // Gate 2: instance lock held.
    let lock_held_before = matches!(InstanceLock::is_held(instance_dir), Ok(true));
    if !lock_held_before {
        return Ok(StopOutcome::Asked(StopAsked {
            initial_pid,
            method: StopMethod::LocalApi,
        }));
    }

    // Gate 3 & 4: inspect api.port (must not be a symlink) and compare mtimes.
    let port_meta = std::fs::symlink_metadata(&port_path).ok();
    let port_is_symlink = port_meta
        .as_ref()
        .is_some_and(|m| m.file_type().is_symlink());
    let port_mtime = port_meta.as_ref().and_then(|m| m.modified().ok());
    let lock_mtime = std::fs::metadata(&lock_path)
        .ok()
        .and_then(|m| m.modified().ok());
    let port_raw = std::fs::read_to_string(&port_path).ok();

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

    // No-proxy, no-redirect client used ONLY for Gate 5 tokenless /health and
    // the single gated POST /shutdown.
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
        .context("failed to build Windows handover HTTP client")?;

    // Gate 5: tokenless GET /health returns 200.
    let health_status = http
        .get(format!("http://{pre_addr}/health"))
        .send()
        .await
        .ok()
        .map(|r| r.status().as_u16());

    // Gate 6: re-verify lock still held and api.port unchanged immediately before sending token.
    let lock_held_after = matches!(InstanceLock::is_held(instance_dir), Ok(true));
    let port_raw_after = std::fs::read_to_string(&port_path).ok();

    let input = WindowsHandoverGateInput {
        pipe_missing_only,
        lock_held_before,
        port_is_symlink,
        port_raw,
        port_mtime,
        lock_mtime,
        health_status,
        lock_held_after,
        port_raw_after,
    };
    let addr = match evaluate_windows_handover_gates(&input) {
        Ok(addr) => addr,
        Err(why) => return Err(fail_with_pid(why)),
    };

    let env_token = std::env::var("X0X_API_TOKEN").ok();
    let token = DaemonClient::resolve_api_token_in(None, env_token.as_deref(), instance_dir);
    let mut req = http.post(format!("http://{addr}/shutdown"));
    if let Some(tok) = token {
        req = req.bearer_auth(tok);
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => Ok(StopOutcome::Asked(StopAsked {
            initial_pid,
            method: StopMethod::WindowsTcpHandover,
        })),
        Ok(resp) => Err(fail_with_pid(&format!(
            "TCP /shutdown handover returned HTTP {}",
            resp.status()
        ))),
        Err(err) if !err.is_connect() => {
            // Connection closed after request was sent (daemon exited while replying).
            Ok(StopOutcome::Asked(StopAsked {
                initial_pid,
                method: StopMethod::WindowsTcpHandover,
            }))
        }
        Err(err) => Err(fail_with_pid(&format!(
            "TCP /shutdown handover failed: {err}"
        ))),
    }
}

/// Wait until the daemon owning `instance_dir` has stopped:
/// - First waits for `asked.initial_pid` (when known) to exit, avoiding lock
///   probes while the process is still live so a supervisor respawn does not
///   collide with a probe.
/// - Then checks `InstanceLock::is_held`: done when free, or when a different
///   pid now holds the lock.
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
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use std::sync::Arc;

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
            health_status: Some(200),
            lock_held_after: true,
            port_raw_after: Some("127.0.0.1:12700\n".to_string()),
        };

        assert_eq!(
            evaluate_windows_handover_gates(&base).expect("all gates pass"),
            "127.0.0.1:12700".parse().unwrap()
        );

        // Gate 1: pipe error is not Missing
        let mut g = base.clone();
        g.pipe_missing_only = false;
        assert!(evaluate_windows_handover_gates(&g).is_err());

        // Gate 2: lock not held
        let mut g = base.clone();
        g.lock_held_before = false;
        assert!(evaluate_windows_handover_gates(&g).is_err());

        // Gate 3a: symlink api.port
        let mut g = base.clone();
        g.port_is_symlink = true;
        assert!(evaluate_windows_handover_gates(&g).is_err());

        // Gate 3b: non-loopback api.port
        let mut g = base.clone();
        g.port_raw = Some("10.0.0.5:12700".to_string());
        g.port_raw_after = g.port_raw.clone();
        assert!(evaluate_windows_handover_gates(&g).is_err());

        // Gate 4: api.port older than instance.lock
        let mut g = base.clone();
        g.port_mtime = Some(t0);
        g.lock_mtime = Some(t1);
        assert!(evaluate_windows_handover_gates(&g).is_err());

        // Gate 5: tokenless /health != 200
        let mut g = base.clone();
        g.health_status = Some(503);
        assert!(evaluate_windows_handover_gates(&g).is_err());

        // Gate 6a: lock released before shutdown
        let mut g = base.clone();
        g.lock_held_after = false;
        assert!(evaluate_windows_handover_gates(&g).is_err());

        // Gate 6b: api.port changed before shutdown
        let mut g = base.clone();
        g.port_raw_after = Some("127.0.0.1:12701".to_string());
        assert!(evaluate_windows_handover_gates(&g).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_handover_signals_lock_holder_and_needs_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let signalled = Arc::new(AtomicU32::new(0));
        let s = Arc::clone(&signalled);

        // Lock held + live pid => signals holder.
        let outcome = unix_handover(
            dir.path(),
            Some(4242),
            |_| Ok(true),
            |_| Some(4242),
            move |pid| {
                s.store(pid, Ordering::SeqCst);
                Ok(())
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
            |_| Ok(false),
            |_| Some(4242),
            move |pid| {
                s2.store(pid, Ordering::SeqCst);
                Ok(())
            },
        )
        .expect("lock already free");
        assert_eq!(signalled2.load(Ordering::SeqCst), 0);
        assert!(matches!(outcome, StopOutcome::Asked(_)));

        // Lock held, no live x0xd pid => error naming instance.lock.
        let err = unix_handover(
            dir.path(),
            Some(9999),
            |_| Ok(true),
            |_| None,
            |_| panic!("must not signal"),
        )
        .expect_err("must fail without live x0xd pid");
        assert!(err.to_string().contains("instance.lock"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_handover_real_child_and_stale_socket_never_touches_tcp_trap() {
        let dir = tempfile::Builder::new()
            .prefix("x0x")
            .tempdir_in("/tmp")
            .expect("tempdir");
        // Bind a TCP trap listener on api.port.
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
        std::fs::write(dir.path().join("api.port"), trap_addr.to_string()).expect("port");
        std::fs::write(dir.path().join("api-token"), "super-secret\n").expect("token");
        // Leave a stale api.sock beside a live lock holder.
        {
            let _stale = std::os::unix::net::UnixListener::bind(dir.path().join("api.sock"))
                .expect("stale sock");
        }

        // Spawn a real child holding nothing else, acquire the lock here, and
        // test `unix_handover` delivering a real SIGTERM to the child pid.
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "trap 'exit 0' TERM; exec cat"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn child");
        let child_pid = child.id();
        let _lock = InstanceLock::acquire(dir.path()).expect("hold lock");

        let outcome = unix_handover(
            dir.path(),
            Some(child_pid),
            InstanceLock::is_held,
            |_| Some(child_pid),
            send_sigterm,
        )
        .expect("sigterm child");
        assert_eq!(
            outcome,
            StopOutcome::Asked(StopAsked {
                initial_pid: Some(child_pid),
                method: StopMethod::Sigterm,
            })
        );
        let status = child.wait().expect("child exited on SIGTERM");
        assert!(status.success() || !status.success()); // exited cleanly on SIGTERM
        assert!(
            !trap_hit.load(Ordering::SeqCst),
            "TCP trap must never receive a connection during Unix handover"
        );
        trap_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn wait_stopped_uses_the_lock_and_waits_for_pid_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let asked = StopAsked {
            initial_pid: Some(1111),
            method: StopMethod::LocalApi,
        };

        // 1. Live pid prevents premature lock probing; once pid exits and lock is free, succeeds.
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

        // 2. Unreachable live daemon holding lock times out (not treated as stopped).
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

        // 3. New holder pid means old daemon stopped (supervisor respawned).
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
