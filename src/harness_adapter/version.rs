//! Runtime version-pin verification for cross-owner text-only harness wakes.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;

use super::builtin::{ForeignTextOnlySpec, ForeignVersionPin};
use super::env::X0X_HARNESS_WAKE_ENV;

const MAX_VERSION_STDOUT_BYTES: usize = 4096;

/// Error returned when a cross-owner CLI fails its runtime version-pin check.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("CLI version check failed (expected {expected}): {reason} (actual={actual:?})")]
pub(crate) struct VersionMismatchError {
    /// Pinned version required by the built-in spec.
    pub expected: &'static str,
    /// Captured first-line version output, if any.
    pub actual: String,
    /// Short explanation of why verification failed closed.
    pub reason: String,
}

/// Returns true iff the first non-empty line of `stdout` contains an exact token
/// matching `expected` (splitting on ASCII whitespace and `'/'`, and stripping a
/// single leading `'v'`/`'V'` when followed by an ASCII digit).
pub(crate) fn version_output_matches(stdout: &str, expected: &str) -> bool {
    let Some(first_line) = stdout.lines().map(str::trim).find(|line| !line.is_empty()) else {
        return false;
    };
    first_line
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .any(|token| {
            let trimmed = token.trim();
            let normalized = match trimmed
                .strip_prefix('v')
                .or_else(|| trimmed.strip_prefix('V'))
            {
                Some(rest) if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) => rest,
                _ => trimmed,
            };
            normalized == expected
        })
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

/// Probes `resolved_bin <pin.version_flag>` inside an isolated empty 0700 temp dir
/// with a cleared environment, failing closed on any error, timeout, non-zero exit,
/// or version mismatch.
pub(crate) async fn verify_foreign_cli_version(
    resolved_bin: &Path,
    pin: ForeignVersionPin,
    child_path: Option<&OsStr>,
    spec: ForeignTextOnlySpec,
    timeout: Duration,
) -> Result<(), VersionMismatchError> {
    let probe_dir = ProbeTempDir::create().map_err(|e| VersionMismatchError {
        expected: pin.expected_version,
        actual: String::new(),
        reason: format!("failed to create version probe directory: {e}"),
    })?;

    let mut cmd = tokio::process::Command::new(resolved_bin);
    cmd.arg(pin.version_flag)
        .current_dir(probe_dir.path())
        .env_clear()
        .env(X0X_HARNESS_WAKE_ENV, "1")
        .env("HOME", probe_dir.path())
        .env("XDG_CONFIG_HOME", probe_dir.path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if let Some(path) = child_path {
        cmd.env("PATH", path);
    }
    if let Some(cfg_var) = spec.config_dir_env {
        cmd.env(cfg_var, probe_dir.path());
    }

    let mut child = cmd.spawn().map_err(|e| VersionMismatchError {
        expected: pin.expected_version,
        actual: String::new(),
        reason: format!("failed to spawn version probe: {e}"),
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let run = async {
        let read_stdout = async {
            let mut out = Vec::new();
            if let Some(mut pipe) = stdout_pipe {
                let mut buf = [0u8; 512];
                while let Ok(n) = tokio::io::AsyncReadExt::read(&mut pipe, &mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if out.len() < MAX_VERSION_STDOUT_BYTES {
                        let rem = MAX_VERSION_STDOUT_BYTES - out.len();
                        out.extend_from_slice(&buf[..n.min(rem)]);
                    }
                }
            }
            out
        };
        let drain_stderr = async {
            if let Some(mut pipe) = stderr_pipe {
                let mut buf = [0u8; 512];
                while let Ok(n) = tokio::io::AsyncReadExt::read(&mut pipe, &mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            }
        };
        let (status, stdout, ()) = tokio::join!(child.wait(), read_stdout, drain_stderr);
        (status, stdout)
    };

    let (status_res, stdout_bytes) =
        tokio::time::timeout(timeout, run)
            .await
            .map_err(|_| VersionMismatchError {
                expected: pin.expected_version,
                actual: String::new(),
                reason: "version probe timed out".to_string(),
            })?;

    let status = status_res.map_err(|e| VersionMismatchError {
        expected: pin.expected_version,
        actual: String::new(),
        reason: format!("version probe wait failed: {e}"),
    })?;

    let stdout_text = String::from_utf8_lossy(&stdout_bytes);
    let actual_line = stdout_text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("")
        .to_string();

    if !status.success() {
        return Err(VersionMismatchError {
            expected: pin.expected_version,
            actual: actual_line,
            reason: format!("version probe exited with status {status}"),
        });
    }

    if !version_output_matches(&stdout_text, pin.expected_version) {
        return Err(VersionMismatchError {
            expected: pin.expected_version,
            actual: actual_line,
            reason: "installed CLI version does not match verified version".to_string(),
        });
    }

    Ok(())
}
