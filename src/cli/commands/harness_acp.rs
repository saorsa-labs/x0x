//! CLI-side ACP probe framing, minimal environment allowlist, and Unix process-group teardown.

use std::time::Duration;

use anyhow::{bail, Result};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{Child, Command};

pub(super) const DEFAULT_INIT_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const DEFAULT_CANCEL_GRACE: Duration = Duration::from_secs(2);
#[cfg(not(unix))]
const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(25);

const MINIMAL_ENV_ALLOWLIST: &[&str] = &[
    "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "TERM",
];
#[cfg(windows)]
const MINIMAL_ENV_ALLOWLIST_WINDOWS: &[&str] = &[
    "SYSTEMROOT",
    "PATHEXT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "USERPROFILE",
];

pub(super) fn apply_minimal_env(cmd: &mut Command) {
    cmd.env_clear();
    for key in MINIMAL_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    #[cfg(windows)]
    for key in MINIMAL_ENV_ALLOWLIST_WINDOWS {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
}

/// Guards a spawned Unix process group so descendants are torn down when the leader exits or the
/// probe future is dropped. The leader must not be reaped before signalling so the kernel keeps
/// the `pgid` reserved.
pub(super) struct ProcessGroupGuard {
    #[cfg(unix)]
    pgid: Option<libc::pid_t>,
}

impl ProcessGroupGuard {
    #[cfg(unix)]
    pub(super) fn of(child: &Child) -> Self {
        Self {
            pgid: child
                .id()
                .and_then(|pid| libc::pid_t::try_from(pid).ok())
                .filter(|pid| *pid > 1),
        }
    }

    #[cfg(not(unix))]
    pub(super) fn of(_child: &Child) -> Self {
        Self {}
    }

    fn disarm(&mut self) {
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }

    #[cfg(unix)]
    fn send_signal(&self, sig: libc::c_int) {
        if let Some(pgid) = self.pgid {
            // SAFETY: `killpg` takes no pointers. The child was spawned with `process_group(0)`,
            // so `pgid` names the group it created, and the unreaped leader keeps it allocated.
            let _ = unsafe { libc::killpg(pgid, sig) };
        }
    }

    pub(super) async fn shutdown_and_reap(mut self, child: &mut Child, grace: Duration) {
        #[cfg(unix)]
        {
            if let Some(pgid) = self.pgid {
                match tokio::time::timeout(grace, wait_exited_unreaped(pgid)).await {
                    Ok(Err(e)) if e.raw_os_error() == Some(libc::ECHILD) => {
                        self.disarm();
                        return;
                    }
                    Ok(Ok(())) => {
                        self.send_signal(libc::SIGKILL);
                        self.disarm();
                        let _ = child.wait().await;
                        return;
                    }
                    Ok(Err(_)) | Err(_) => {}
                }

                self.send_signal(libc::SIGTERM);
                match tokio::time::timeout(grace, wait_exited_unreaped(pgid)).await {
                    Ok(Err(e)) if e.raw_os_error() == Some(libc::ECHILD) => {
                        self.disarm();
                        return;
                    }
                    _ => {
                        self.send_signal(libc::SIGKILL);
                    }
                }
            }
            self.disarm();
            let _ = child.wait().await;
        }

        #[cfg(not(unix))]
        {
            let deadline = tokio::time::Instant::now() + grace;
            while tokio::time::Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    self.disarm();
                    return;
                }
                tokio::time::sleep(EXIT_POLL_INTERVAL).await;
            }
            let _ = child.start_kill();
            self.disarm();
            let _ = child.wait().await;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            // SAFETY: same invariant as `send_signal`; leader has not been reaped.
            let _ = unsafe { libc::killpg(pgid, libc::SIGKILL) };
        }
    }
}

#[cfg(unix)]
async fn wait_exited_unreaped(pid: libc::pid_t) -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};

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

pub(super) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
) -> Result<()> {
    let mut encoded = serde_json::to_vec(value)?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub(super) async fn read_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_line_bytes: usize,
) -> Result<Option<Value>> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let eof = read_line_bounded(reader, &mut buf, max_line_bytes).await?;
        let trimmed = trim_ascii_whitespace(&buf);
        if trimmed.is_empty() {
            if eof {
                return Ok(None);
            }
            continue;
        }
        let parsed = serde_json::from_slice::<Value>(trimmed)
            .map_err(|e| anyhow::anyhow!("ACP NDJSON parse error: {e}"))?;
        return Ok(Some(parsed));
    }
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    dst: &mut Vec<u8>,
    max_line_bytes: usize,
) -> Result<bool> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(true);
        }
        if let Some(newline_pos) = available.iter().position(|b| *b == b'\n') {
            if dst.len().saturating_add(newline_pos) > max_line_bytes {
                bail!("ACP NDJSON frame exceeded {max_line_bytes} bytes");
            }
            dst.extend_from_slice(&available[..newline_pos]);
            reader.consume(newline_pos + 1);
            return Ok(false);
        }
        let chunk_len = available.len();
        if dst.len().saturating_add(chunk_len) > max_line_bytes {
            bail!("ACP NDJSON frame exceeded {max_line_bytes} bytes");
        }
        dst.extend_from_slice(available);
        reader.consume(chunk_len);
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}
