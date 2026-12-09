//! Pidfile persistence and safe exe-verified orphan reclaim for `llama-server`.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::ai::sidecar::SidecarError;

const TEMP_PIDFILE_ATTEMPTS: usize = 32;
const KILL_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Pidfile record identifying a supervised sidecar child process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarPidRecord {
    /// OS process identifier of the child.
    pub pid: u32,
    /// Path to the executable launched by the supervisor.
    pub exe_path: PathBuf,
}

/// Outcome of running [`reclaim_orphan`] against a pidfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrphanReclaimOutcome {
    /// No pidfile existed.
    None,
    /// Pidfile was malformed or pointed to a dead process and was removed.
    RemovedStale,
    /// Pidfile pointed to a live process whose executable did not match; process was not killed and pidfile was removed.
    SkippedNonMatching {
        /// PID of the unrelated live process left untouched.
        pid: u32,
    },
    /// Pidfile pointed to a live process matching the expected executable; it was terminated and the pidfile removed.
    Reclaimed {
        /// PID of the reclaimed orphan process.
        pid: u32,
    },
}

/// Atomically persist a [`SidecarPidRecord`] with mode `0o600` on Unix.
pub fn write_pidfile(path: &Path, record: &SidecarPidRecord) -> Result<(), SidecarError> {
    let mut bytes = serde_json::to_vec(record)?;
    bytes.push(b'\n');

    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|source| SidecarError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let (tmp_path, mut tmp_file) = create_temp_pidfile(parent)?;
    let write_res = (|| -> io::Result<()> {
        tmp_file.write_all(&bytes)?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        std::fs::rename(&tmp_path, path)
    })();

    if let Err(source) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(SidecarError::Io {
            path: path.to_path_buf(),
            source,
        });
    }

    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

/// Read a [`SidecarPidRecord`] from disk. Returns `Ok(None)` when absent.
pub fn read_pidfile(path: &Path) -> Result<Option<SidecarPidRecord>, SidecarError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(SidecarError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let record: SidecarPidRecord = serde_json::from_slice(&bytes)?;
    Ok(Some(record))
}

/// Remove a pidfile if present, ignoring `NotFound`.
pub fn remove_pidfile(path: &Path) -> Result<(), SidecarError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(SidecarError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Inspect `pidfile` and reclaim a leftover orphan child only if its live executable matches `expected_exe`.
///
/// A malformed pidfile, a dead PID, or a live PID whose executable path does not match
/// `expected_exe` results in removing the stale pidfile without signalling any unrelated
/// process.
pub fn reclaim_orphan(
    pidfile: &Path,
    expected_exe: &Path,
    grace_period: Duration,
) -> Result<OrphanReclaimOutcome, SidecarError> {
    let bytes = match std::fs::read(pidfile) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(OrphanReclaimOutcome::None),
        Err(source) => {
            return Err(SidecarError::Io {
                path: pidfile.to_path_buf(),
                source,
            });
        }
    };

    let Ok(record) = serde_json::from_slice::<SidecarPidRecord>(&bytes) else {
        remove_pidfile(pidfile)?;
        return Ok(OrphanReclaimOutcome::RemovedStale);
    };

    if record.pid == 0 || record.pid == std::process::id() {
        remove_pidfile(pidfile)?;
        return Ok(OrphanReclaimOutcome::RemovedStale);
    }

    if !is_process_alive(record.pid) {
        remove_pidfile(pidfile)?;
        return Ok(OrphanReclaimOutcome::RemovedStale);
    }

    let expected_canon = canonicalize_or_owned(expected_exe);
    let record_canon = canonicalize_or_owned(&record.exe_path);
    let live_exe = process_executable_path(record.pid).map(|p| canonicalize_or_owned(&p));

    let matches = live_exe.as_ref() == Some(&expected_canon) && record_canon == expected_canon;
    if !matches {
        remove_pidfile(pidfile)?;
        return Ok(OrphanReclaimOutcome::SkippedNonMatching { pid: record.pid });
    }

    terminate_process_group(record.pid, grace_period);
    remove_pidfile(pidfile)?;
    Ok(OrphanReclaimOutcome::Reclaimed { pid: record.pid })
}

fn canonicalize_or_owned(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn create_temp_pidfile(parent: &Path) -> Result<(PathBuf, File), SidecarError> {
    for _ in 0..TEMP_PIDFILE_ATTEMPTS {
        let candidate = parent.join(format!(
            ".sidecar.pid.tmp.{}.{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(SidecarError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    Err(SidecarError::Io {
        path: parent.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not reserve temporary sidecar pidfile",
        ),
    })
}

#[cfg(unix)]
pub(crate) fn is_process_alive(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` performs an existence/permission check without sending a signal.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    let owned = rc == 0;
    let exists = owned || matches!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
    if !exists {
        return false;
    }
    !is_process_zombie_or_gone(pid, raw_pid, owned)
}

#[cfg(not(unix))]
pub(crate) fn is_process_alive(_pid: u32) -> bool {
    false
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_proc_stat_state(stat: &[u8]) -> Option<u8> {
    // `(comm)` may contain spaces, newlines, non-UTF-8 bytes, or `)`; later fields are
    // single-letter state and decimal numbers, so the rightmost `)` always ends `(comm)`.
    let close = stat.iter().rposition(|&b| b == b')')?;
    let after = stat.get(close + 1..)?.strip_prefix(b" ")?;
    let &state = after.first()?;
    if !state.is_ascii_alphabetic() {
        return None;
    }
    match after.get(1) {
        None | Some(b' ' | b'\n' | b'\t') => Some(state),
        Some(_) => None,
    }
}

#[cfg(target_os = "linux")]
fn is_process_zombie_or_gone(pid: u32, _raw_pid: libc::pid_t, owned: bool) -> bool {
    match std::fs::read(format!("/proc/{pid}/stat")) {
        Ok(bytes) => matches!(
            parse_linux_proc_stat_state(&bytes),
            Some(b'Z' | b'X' | b'x')
        ),
        Err(err)
            if owned
                && (err.kind() == io::ErrorKind::NotFound
                    || err.raw_os_error() == Some(libc::ESRCH)) =>
        {
            Path::new("/proc/self/stat").exists()
        }
        Err(_) => false,
    }
}

#[cfg(target_os = "macos")]
fn is_process_zombie_or_gone(_pid: u32, raw_pid: libc::pid_t, owned: bool) -> bool {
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
        // SAFETY: `proc_pidinfo` returned `size_of::<proc_bsdinfo>()`, fully initializing `info`.
        let info = unsafe { info.assume_init() };
        return info.pbi_status == libc::SZOMB;
    }
    owned && rc == 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn is_process_zombie_or_gone(_pid: u32, _raw_pid: libc::pid_t, _owned: bool) -> bool {
    false
}

#[cfg(target_os = "macos")]
pub(crate) fn process_executable_path(pid: u32) -> Option<PathBuf> {
    let pid = libc::c_int::try_from(pid).ok()?;
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let cap = u32::try_from(buf.len()).ok()?;
    // SAFETY: `proc_pidpath` writes at most `cap` bytes into `buf` and reads only `pid`.
    let wrote = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), cap) };
    if wrote <= 0 {
        return None;
    }
    let bytes = std::ffi::CStr::from_bytes_until_nul(&buf).ok()?.to_bytes();
    Some(PathBuf::from(std::str::from_utf8(bytes).ok()?))
}

#[cfg(target_os = "linux")]
pub(crate) fn process_executable_path(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(crate) fn process_executable_path(_pid: u32) -> Option<PathBuf> {
    None
}

/// Terminate `pid` and its process group (when `pid` is its own process-group leader)
/// with `SIGTERM`, escalating to `SIGKILL` after `grace_period`.
#[cfg(unix)]
pub(crate) fn terminate_process_group(pid: u32, grace_period: Duration) {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return;
    };
    if raw_pid <= 1 {
        return;
    }

    // Signal the process group only when `pid` is its own group leader so an
    // unrelated parent's process group (including this daemon) is never signalled.
    // SAFETY: `getpgid` only queries kernel metadata for `raw_pid`.
    let pgid = unsafe { libc::getpgid(raw_pid) };
    let target = if pgid == raw_pid { -raw_pid } else { raw_pid };

    // SAFETY: `target` is either `raw_pid > 1` or `-raw_pid < -1`, never 0 or -1.
    let _ = unsafe { libc::kill(target, libc::SIGTERM) };

    let deadline = Instant::now() + grace_period;
    while Instant::now() < deadline {
        if !is_process_alive(pid) {
            return;
        }
        std::thread::sleep(KILL_POLL_INTERVAL);
    }

    // SAFETY: `target` is validated above as > 1 or < -1.
    let _ = unsafe { libc::kill(target, libc::SIGKILL) };
}

#[cfg(not(unix))]
pub(crate) fn terminate_process_group(_pid: u32, _grace_period: Duration) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::TempDir;

    #[test]
    fn pidfile_round_trips_and_handles_missing_and_malformed() {
        let dir = TempDir::new().unwrap();
        let pidfile = dir.path().join("sidecar.pid");

        assert!(read_pidfile(&pidfile).unwrap().is_none());
        assert_eq!(
            reclaim_orphan(
                &pidfile,
                Path::new("/nonexistent/llama"),
                Duration::from_millis(100)
            )
            .unwrap(),
            OrphanReclaimOutcome::None
        );

        let record = SidecarPidRecord {
            pid: 4242,
            exe_path: PathBuf::from("/opt/llama-server-b5000"),
        };
        write_pidfile(&pidfile, &record).unwrap();
        assert_eq!(read_pidfile(&pidfile).unwrap(), Some(record));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&pidfile).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        std::fs::write(&pidfile, b"not-json").unwrap();
        assert_eq!(
            reclaim_orphan(
                &pidfile,
                Path::new("/opt/llama-server-b5000"),
                Duration::from_millis(100)
            )
            .unwrap(),
            OrphanReclaimOutcome::RemovedStale
        );
        assert!(!pidfile.exists());
    }

    #[cfg(unix)]
    #[test]
    fn reclaim_orphan_removes_dead_pid_and_never_kills_non_matching_live_process() {
        use std::os::unix::process::CommandExt;

        let dir = TempDir::new().unwrap();
        let pidfile = dir.path().join("sidecar.pid");

        let mut short_lived = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .unwrap();
        let dead_pid = short_lived.id();
        let _ = short_lived.wait();

        write_pidfile(
            &pidfile,
            &SidecarPidRecord {
                pid: dead_pid,
                exe_path: PathBuf::from("/opt/llama-server-b5000"),
            },
        )
        .unwrap();
        assert_eq!(
            reclaim_orphan(
                &pidfile,
                Path::new("/opt/llama-server-b5000"),
                Duration::from_millis(100)
            )
            .unwrap(),
            OrphanReclaimOutcome::RemovedStale
        );
        assert!(!pidfile.exists());

        let mut unrelated = Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let unrelated_pid = unrelated.id();

        write_pidfile(
            &pidfile,
            &SidecarPidRecord {
                pid: unrelated_pid,
                exe_path: PathBuf::from("/opt/llama-server-b5000"),
            },
        )
        .unwrap();

        let outcome = reclaim_orphan(
            &pidfile,
            Path::new("/opt/llama-server-b5000"),
            Duration::from_millis(200),
        )
        .unwrap();
        assert_eq!(
            outcome,
            OrphanReclaimOutcome::SkippedNonMatching { pid: unrelated_pid }
        );
        assert!(!pidfile.exists());
        assert!(
            unrelated.try_wait().unwrap().is_none(),
            "reclaim_orphan must never kill a live process whose executable does not match"
        );

        let _ = unrelated.kill();
        let _ = unrelated.wait();
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn reclaim_orphan_kills_matching_live_process() {
        use std::os::unix::process::CommandExt;

        let dir = TempDir::new().unwrap();
        let pidfile = dir.path().join("sidecar.pid");

        let mut orphan = Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let orphan_pid = orphan.id();

        let sleep_exe = process_executable_path(orphan_pid).unwrap();
        write_pidfile(
            &pidfile,
            &SidecarPidRecord {
                pid: orphan_pid,
                exe_path: sleep_exe.clone(),
            },
        )
        .unwrap();

        let outcome = reclaim_orphan(&pidfile, &sleep_exe, Duration::from_millis(500)).unwrap();
        assert_eq!(outcome, OrphanReclaimOutcome::Reclaimed { pid: orphan_pid });
        assert!(!pidfile.exists());

        let status = orphan.wait().unwrap();
        assert!(!status.success());
    }

    #[test]
    fn parse_linux_proc_stat_state_handles_spaces_parens_and_malformed_lines() {
        assert_eq!(
            parse_linux_proc_stat_state(b"42 (sleep) Z 1 40 40 0 -1\n"),
            Some(b'Z')
        );
        assert_eq!(
            parse_linux_proc_stat_state(b"42 (sleep) X 1 40 40 0 -1\n"),
            Some(b'X')
        );
        assert_eq!(
            parse_linux_proc_stat_state(b"42 (sleep) x 1 40 40 0 -1\n"),
            Some(b'x')
        );
        assert_eq!(
            parse_linux_proc_stat_state(b"42 (llama server) S 1 42 42 0 -1\n"),
            Some(b'S')
        );
        assert_eq!(
            parse_linux_proc_stat_state(b"42 (weird (comm) )) Z 1 40 40\n"),
            Some(b'Z')
        );
        assert_eq!(
            parse_linux_proc_stat_state(b"42 (multi\nline) R 1 42 42\n"),
            Some(b'R')
        );
        assert_eq!(
            parse_linux_proc_stat_state(b"42 (\xff\xfe) Z 1 40\n"),
            Some(b'Z')
        );
        assert_eq!(parse_linux_proc_stat_state(b"42 (unterminated Z 1"), None);
        assert_eq!(parse_linux_proc_stat_state(b"42 (sleep)"), None);
        assert_eq!(parse_linux_proc_stat_state(b"42 (sleep) "), None);
        assert_eq!(parse_linux_proc_stat_state(b"42 (sleep)Z 1"), None);
        assert_eq!(parse_linux_proc_stat_state(b"42 (sleep) ZZ 1"), None);
        assert_eq!(parse_linux_proc_stat_state(b"42 (sleep) 1 2"), None);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn zombie_process_is_reported_not_alive_and_reclaim_treats_it_as_stale() {
        use std::io::Read;
        use std::process::Stdio;

        let dir = TempDir::new().unwrap();
        let pidfile = dir.path().join("sidecar.pid");

        let mut zombie = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let zombie_pid = zombie.id();

        let mut sink = Vec::new();
        zombie
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut sink)
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while is_process_alive(zombie_pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }

        assert_eq!(
            unsafe { libc::kill(zombie_pid as libc::pid_t, 0) },
            0,
            "expected unreaped zombie pid to still exist for kill(pid, 0)"
        );
        assert!(
            !is_process_alive(zombie_pid),
            "zombie process must be reported not alive"
        );

        write_pidfile(
            &pidfile,
            &SidecarPidRecord {
                pid: zombie_pid,
                exe_path: PathBuf::from("/opt/llama-server-b5000"),
            },
        )
        .unwrap();
        assert_eq!(
            reclaim_orphan(
                &pidfile,
                Path::new("/opt/llama-server-b5000"),
                Duration::from_millis(100)
            )
            .unwrap(),
            OrphanReclaimOutcome::RemovedStale
        );
        assert!(!pidfile.exists());

        let status = zombie.wait().unwrap();
        assert!(status.success());
    }
}
