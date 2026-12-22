//! Runtime version-pin verification for cross-owner text-only harness wakes.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;

use super::builtin::{ForeignTextOnlySpec, ForeignVersionPin};
use super::env::{is_never_pass_env, isolated_base_env, X0X_HARNESS_WAKE_ENV};

const MAX_VERSION_STDOUT_BYTES: usize = 4096;

/// Longest installed-version text kept for logs, errors and owner views.
const MAX_REPORTED_VERSION_CHARS: usize = 64;

/// How long to wait for buffered stdout after the probed CLI has exited.
const STDOUT_DRAIN_GRACE: Duration = Duration::from_millis(250);

/// Attempts allowed when the probe itself fails, so one slow cold start does not lose a wake.
const PROBE_ATTEMPTS: usize = 2;

/// Why a cross-owner CLI version check refused the wake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VersionCheckFailure {
    /// The CLI reported a version other than the verified one.
    Mismatch,
    /// The version could not be determined.
    ProbeFailed,
}

impl VersionCheckFailure {
    /// Machine-readable reason shown to the owner.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Mismatch => "version_mismatch",
            Self::ProbeFailed => "version_probe_failed",
        }
    }

    /// Outcome recorded on the foreign wake audit target.
    pub(crate) fn audit_outcome(self) -> &'static str {
        match self {
            Self::Mismatch => "refused_version_mismatch",
            Self::ProbeFailed => "refused_version_probe_failed",
        }
    }
}

/// Error returned when a cross-owner CLI fails its runtime version-pin check.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("CLI version check failed (expected {expected}): {reason} (actual={actual:?})")]
pub(crate) struct VersionCheckError {
    /// Failure class.
    pub failure: VersionCheckFailure,
    /// Pinned version required by the built-in spec.
    pub expected: &'static str,
    /// Sanitised first line of version output, if any.
    pub actual: String,
    /// Short explanation of why verification failed closed.
    pub reason: String,
}

/// First non-empty line of `stdout` without control characters, capped in length.
pub(crate) fn sanitize_version_line(stdout: &str) -> String {
    stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_REPORTED_VERSION_CHARS)
        .collect()
}

/// Returns true iff `expected` is the only version-like token in the first non-empty line of
/// `stdout`.
///
/// Tokens are split on ASCII whitespace and `'/'`, and one leading `'v'`/`'V'` before a digit is
/// ignored. A line that names a second version is refused, because it does not say which of them
/// is the CLI's own.
pub(crate) fn version_output_matches(stdout: &str, expected: &str) -> bool {
    let Some(first_line) = stdout.lines().map(str::trim).find(|line| !line.is_empty()) else {
        return false;
    };
    let mut versions = first_line
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .filter_map(version_like_token);
    versions.next() == Some(expected) && versions.next().is_none()
}

/// Returns `token` without its `v` prefix if it has a `v<digit>` prefix or contains
/// `<digit>.<digit>`.
fn version_like_token(token: &str) -> Option<&str> {
    let unprefixed = token
        .strip_prefix(['v', 'V'])
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
    let dotted = token
        .as_bytes()
        .windows(3)
        .any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit());
    unprefixed.or(dotted.then_some(token))
}

struct ProbeTempDir {
    path: PathBuf,
}

impl ProbeTempDir {
    fn create() -> std::io::Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..8 {
            let candidate = base.join(format!("x0x-ver-probe-{}", uuid::Uuid::new_v4()));
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique version probe directory",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ProbeTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Kills the probe's process group on drop, so a background process left by the CLI cannot
/// outlive the probe or hold its stdout open.
struct ProbeProcessGroup {
    #[cfg(unix)]
    pgid: Option<libc::pid_t>,
}

impl ProbeProcessGroup {
    #[cfg(unix)]
    fn of(child: &tokio::process::Child) -> Self {
        Self {
            pgid: child
                .id()
                .and_then(|pid| libc::pid_t::try_from(pid).ok())
                .filter(|pid| *pid > 1),
        }
    }

    #[cfg(not(unix))]
    fn of(_child: &tokio::process::Child) -> Self {
        Self {}
    }

    /// Waits for `child`, the group leader, to exit, kills the rest of its group, then reaps it.
    ///
    /// The group is signalled before the reap because the unreaped leader keeps the kernel from
    /// giving its pid, and so this pgid, to an unrelated process.
    async fn kill_after_exit(
        mut self,
        child: &mut tokio::process::Child,
    ) -> std::io::Result<std::process::ExitStatus> {
        #[cfg(unix)]
        if let Some(pid) = self.pgid {
            if let Err(e) = wait_exited_unreaped(pid).await {
                if e.raw_os_error() == Some(libc::ECHILD) {
                    self.pgid = None;
                }
                return Err(e);
            }
        }
        self.kill();
        child.wait().await
    }

    /// Signals the group at most once. The leader must not have been reaped.
    fn kill(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            // SAFETY: `killpg` takes no pointers. The child was spawned with `process_group(0)`,
            // so `pgid` names the group it created, and the unreaped leader keeps it allocated.
            let _ = unsafe { libc::killpg(pgid, libc::SIGKILL) };
        }
    }
}

impl Drop for ProbeProcessGroup {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Waits until child `pid` has exited and leaves it unreaped. Fails with `ECHILD` if `pid` is not
/// an unreaped child of this process.
#[cfg(unix)]
pub(super) async fn wait_exited_unreaped(pid: libc::pid_t) -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};

    // Registered before the first check, so an exit between a check and `recv` still wakes it.
    let mut child_exits = signal(SignalKind::child())?;
    while !has_exited_unreaped(pid)? {
        if child_exits.recv().await.is_none() {
            return Err(std::io::Error::other("SIGCHLD listener closed"));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn has_exited_unreaped(pid: libc::pid_t) -> std::io::Result<bool> {
    let id = libc::id_t::try_from(pid)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `siginfo_t` is a plain C struct for which all zeroes is a valid value.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid, writable `siginfo_t` for the duration of the call.
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            id,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(info.si_signo != 0)
}

async fn read_capped(pipe: Option<tokio::process::ChildStdout>, out: &mut Vec<u8>) {
    use tokio::io::AsyncReadExt;

    let Some(mut pipe) = pipe else { return };
    let mut buf = [0u8; 512];
    while let Ok(n) = pipe.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let room = MAX_VERSION_STDOUT_BYTES.saturating_sub(out.len());
        out.extend_from_slice(&buf[..n.min(room)]);
    }
}

/// Probes `resolved_bin <pin.version_flag>` inside an isolated empty 0700 temp dir
/// with a cleared environment, failing closed on any error, timeout, non-zero exit,
/// or version mismatch. A probe that fails without a version answer is tried again once.
pub(crate) async fn verify_foreign_cli_version(
    resolved_bin: &Path,
    pin: ForeignVersionPin,
    child_path: Option<&OsStr>,
    spec: ForeignTextOnlySpec,
    timeout: Duration,
) -> Result<(), VersionCheckError> {
    let mut attempt = 1;
    loop {
        match probe_once(resolved_bin, pin, child_path, spec, timeout).await {
            Err(err)
                if err.failure == VersionCheckFailure::ProbeFailed && attempt < PROBE_ATTEMPTS =>
            {
                attempt += 1;
            }
            result => return result,
        }
    }
}

async fn probe_once(
    resolved_bin: &Path,
    pin: ForeignVersionPin,
    child_path: Option<&OsStr>,
    spec: ForeignTextOnlySpec,
    timeout: Duration,
) -> Result<(), VersionCheckError> {
    let probe_failed = |actual: String, reason: String| VersionCheckError {
        failure: VersionCheckFailure::ProbeFailed,
        expected: pin.expected_version,
        actual,
        reason,
    };

    let probe_dir = ProbeTempDir::create().map_err(|e| {
        probe_failed(
            String::new(),
            format!("failed to create version probe directory: {e}"),
        )
    })?;
    let base_env = isolated_base_env(probe_dir.path(), probe_dir.path(), &|key| {
        std::env::var_os(key)
    })
    .map_err(|e| probe_failed(String::new(), format!("version probe environment: {e}")))?;

    let mut cmd = tokio::process::Command::new(resolved_bin);
    cmd.arg(pin.version_flag)
        .current_dir(probe_dir.path())
        .env_clear()
        .env(X0X_HARNESS_WAKE_ENV, "1")
        .envs(base_env)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    if let Some(path) = child_path {
        cmd.env("PATH", path);
    }
    if let Some(cfg_var) = spec.config_dir_env {
        if is_never_pass_env(cfg_var) || cfg_var.eq_ignore_ascii_case(X0X_HARNESS_WAKE_ENV) {
            return Err(probe_failed(
                String::new(),
                format!("version probe environment: {cfg_var} is not allowed"),
            ));
        }
        cmd.env(cfg_var, probe_dir.path());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| probe_failed(String::new(), format!("failed to spawn version probe: {e}")))?;
    let group = ProbeProcessGroup::of(&child);
    let stdout_pipe = child.stdout.take();

    let run = async {
        let mut out = Vec::new();
        let status = {
            let read = read_capped(stdout_pipe, &mut out);
            let exit = group.kill_after_exit(&mut child);
            tokio::pin!(read, exit);
            let (status, at_eof) = tokio::select! {
                status = &mut exit => (status, false),
                () = &mut read => (exit.await, true),
            };
            if !at_eof {
                let _ = tokio::time::timeout(STDOUT_DRAIN_GRACE, &mut read).await;
            }
            status
        };
        (status, out)
    };
    let (status, stdout) = tokio::time::timeout(timeout, run)
        .await
        .map_err(|_| probe_failed(String::new(), "version probe timed out".to_string()))?;
    let status = status
        .map_err(|e| probe_failed(String::new(), format!("version probe wait failed: {e}")))?;

    let stdout = String::from_utf8_lossy(&stdout);
    let actual = sanitize_version_line(&stdout);
    if !status.success() {
        return Err(probe_failed(
            actual,
            format!("version probe exited with status {status}"),
        ));
    }
    if actual.is_empty() {
        return Err(probe_failed(
            actual,
            "version probe printed no version".to_string(),
        ));
    }
    if !version_output_matches(&stdout, pin.expected_version) {
        return Err(VersionCheckError {
            failure: VersionCheckFailure::Mismatch,
            expected: pin.expected_version,
            actual,
            reason: "installed CLI version does not match verified version".to_string(),
        });
    }

    Ok(())
}
