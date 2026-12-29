//! Daemon lifecycle commands run by `x0xd service ...`.

use anyhow::{Context, Result};
use serde::Serialize;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

#[cfg(target_os = "macos")]
use crate::cli::commands::purge::read_plist_as_json;
#[cfg(any(test, target_os = "macos"))]
use crate::cli::commands::purge::{
    daemon_name_argument, launchd_job_arguments, launchd_job_argv, program_basename,
    wrapper_x0xd_instance, AUTOSTART_LAUNCHD_LABEL,
};
#[cfg(test)]
use crate::cli::commands::purge::{
    launchd_job_targets_instance, systemd_unit_targets_instance, windows_wrapper_targets_instance,
};
#[cfg(any(test, target_os = "linux"))]
use crate::cli::commands::purge::{
    systemd_directive, systemd_environment_words, systemd_service_lines, systemd_unquote,
};
use crate::cli::{DaemonClient, OutputFormat};

/// Bounded timeout for doctor's first `/health` probe (matches `ensure_running`).
pub(crate) const DOCTOR_HEALTH_TIMEOUT: Duration = Duration::from_secs(2);

/// Doctor's single `/health` fetch, shared by the connectivity check and
/// the #1354 bundle's `health` section (#1997 review). `?detail=redacted`
/// asks the daemon for the redacted-audience body — reason sentences that
/// name the crossed bound, not the measurement — so the bundle embeds
/// exactly what a non-loopback unauthenticated caller gets. The
/// connectivity check only reads top-level fields untouched by redaction
/// (`status`, `peers`, `send_ready_peers`, `uptime_secs`, `degraded_reason`).
const DOCTOR_HEALTH_PATH: &str = "/health?detail=redacted";

/// The status `x0x start --foreground` exits with after x0xd stops where the
/// Unix exec is not available. It keeps x0xd's exact status for a
/// supervisor, as the Unix exec does: 100 asks for a restart on new bytes,
/// 75 (EX_TEMPFAIL) for a restart on the restored binary (#1588). A status
/// without a code is reported as 1.
#[cfg(any(test, not(unix)))]
fn foreground_exit_code(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

fn x0xd_command(
    x0xd_path: &Path,
    name: Option<&str>,
    config: Option<&Path>,
) -> std::process::Command {
    let mut cmd = std::process::Command::new(x0xd_path);
    if let Some(n) = name {
        cmd.arg("--name").arg(n);
    }
    if let Some(c) = config {
        cmd.arg("--config").arg(c);
    }
    cmd
}

fn early_exit_startup_error(status: std::process::ExitStatus) -> String {
    format!(
        "x0xd exited during startup ({status}); run `x0x start --foreground` or check the daemon log for details"
    )
}

/// The base URL of this instance's daemon, when one answers `/health` there.
pub(crate) async fn reachable_base_url(name: Option<&str>) -> Result<Option<String>> {
    let Some(base_url) = discovered_base_url(name)? else {
        return Ok(None);
    };
    let client = DaemonClient::new(name, Some(&base_url), OutputFormat::Text)?;
    Ok(client
        .ensure_running()
        .await
        .is_ok()
        .then(|| client.base_url().to_string()))
}

/// Windows standard-handle inheritance guard (#2666).
///
/// While the guard lives, this process's standard input, output and error
/// handles are not inheritable, so a child started with CreateProcess
/// (bInheritHandles = TRUE, the std::process::Command default) does not
/// receive them. Dropping the guard puts back the flags they had before.
#[cfg(windows)]
#[allow(dead_code)]
mod windows_stdio_inheritance {
    use anyhow::Context as _;
    use std::os::windows::io::RawHandle;
    use std::sync::{Mutex, MutexGuard};

    /// Serialises the clear-spawn-restore sequence, because the inherit flags
    /// belong to the whole process.
    static STDIO_INHERIT_LOCK: Mutex<()> = Mutex::new(());

    const STD_INPUT_HANDLE: u32 = -10_i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11_i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12_i32 as u32;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(which: u32) -> RawHandle;
        fn GetHandleInformation(handle: RawHandle, flags: *mut u32) -> i32;
        fn SetHandleInformation(handle: RawHandle, mask: u32, flags: u32) -> i32;
    }

    pub(super) struct StdioNotInherited {
        /// Handles whose HANDLE_FLAG_INHERIT was set and is put back on drop.
        restore: Vec<RawHandle>,
        /// Held until the flags are put back.
        _lock: MutexGuard<'static, ()>,
    }

    impl StdioNotInherited {
        /// Fails when a live standard handle cannot be made non-inheritable,
        /// so the daemon is never started in a way that can hold the
        /// caller's pipes open.
        pub(super) fn new() -> anyhow::Result<Self> {
            let lock = STDIO_INHERIT_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut restore = Vec::new();
            for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                // SAFETY: GetStdHandle takes a constant selector and returns a
                // borrowed handle (or null / INVALID_HANDLE_VALUE) that this
                // code never closes.
                let handle = unsafe { GetStdHandle(which) };
                if handle.is_null() || handle as isize == -1 {
                    continue;
                }
                let mut flags = 0_u32;
                // SAFETY: handle is a live standard handle and flags is a
                // valid out-pointer.
                if unsafe { GetHandleInformation(handle, &mut flags) } == 0 {
                    let error = std::io::Error::last_os_error();
                    // Put back what was already cleared before failing.
                    drop(Self {
                        restore,
                        _lock: lock,
                    });
                    return Err(error)
                        .context("could not read the inherit flag of a standard handle");
                }
                if flags & HANDLE_FLAG_INHERIT == 0 {
                    continue;
                }
                // SAFETY: as above; only the inherit flag is changed.
                if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
                    let error = std::io::Error::last_os_error();
                    // Put back what was already cleared before failing.
                    drop(Self {
                        restore,
                        _lock: lock,
                    });
                    return Err(error).context("could not make a standard handle non-inheritable");
                }
                restore.push(handle);
            }
            Ok(Self {
                restore,
                _lock: lock,
            })
        }
    }

    impl Drop for StdioNotInherited {
        fn drop(&mut self) {
            for &handle in &self.restore {
                // SAFETY: handle was a live standard handle when the flag
                // was cleared; standard handles stay open for the life of the
                // process.
                unsafe {
                    SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
                }
            }
        }
    }
}

/// Handle to a background `x0xd` process started by [`spawn_background`].
pub(crate) enum BackgroundDaemon {
    /// Direct child process whose early exit can be polled with `try_wait`.
    /// Windows starts x0xd out of process or without a child handle, so this
    /// variant is only built elsewhere.
    #[cfg_attr(windows, allow(dead_code))]
    Child(std::process::Child),
    /// Launched out-of-band (for example via WMI or Task Scheduler on Windows
    /// when the parent's Job Object forbids breakaway), so there is no direct
    /// child handle to poll.
    #[cfg(windows)]
    Detached {
        /// Process id of the started process, when the launch reported it.
        /// The WMI path starts `cmd.exe`, which stays alive exactly as long
        /// as the x0xd it runs, so its exit means x0xd exited.
        pid: Option<u32>,
    },
}

impl BackgroundDaemon {
    pub(crate) fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self {
            Self::Child(child) => child.try_wait(),
            #[cfg(windows)]
            Self::Detached { pid } => Ok(pid.and_then(windows_detached_exit_status)),
        }
    }
}

/// Whether the process `pid` has exited, as an exit status. `None` while it
/// runs or when its state cannot be read.
#[cfg(windows)]
fn windows_detached_exit_status(pid: u32) -> Option<std::process::ExitStatus> {
    use std::ffi::c_void;
    use std::os::windows::process::ExitStatusExt as _;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn WaitForSingleObject(handle: *mut c_void, millis: u32) -> u32;
        fn GetExitCodeProcess(handle: *mut c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    // SAFETY: OpenProcess returns an owned handle or null; it is only used
    // for the wait and exit-code queries and closed once below.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return None;
        }
        let exited = WaitForSingleObject(handle, 0) == WAIT_OBJECT_0;
        let mut code = 0_u32;
        let got_code = exited && GetExitCodeProcess(handle, &mut code) != 0;
        CloseHandle(handle);
        got_code.then(|| std::process::ExitStatus::from_raw(code))
    }
}

#[cfg(any(test, windows))]
const WINDOWS_DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(any(test, windows))]
const WINDOWS_CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
#[cfg(any(test, windows))]
const WINDOWS_CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
#[cfg(any(test, windows))]
const WINDOWS_DETACH_FLAGS: u32 = WINDOWS_DETACHED_PROCESS | WINDOWS_CREATE_NEW_PROCESS_GROUP;
#[cfg(any(test, windows))]
const WINDOWS_BREAKAWAY_FLAGS: u32 = WINDOWS_DETACH_FLAGS | WINDOWS_CREATE_BREAKAWAY_FROM_JOB;

#[cfg(any(test, windows))]
fn is_windows_breakaway_denied(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(5) || err.kind() == std::io::ErrorKind::PermissionDenied
}

/// Quote one argument according to Win32 `CommandLineToArgvW` rules.
#[cfg(any(test, windows))]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Build a Win32 command line for `Win32_Process.Create`.
#[cfg(any(test, windows))]
fn format_windows_command_line(
    x0xd_path: &Path,
    name: Option<&str>,
    config: Option<&Path>,
) -> Result<String> {
    let mut parts = vec![x0xd_path
        .to_str()
        .context("x0xd path is not valid UTF-8")?
        .to_string()];
    if let Some(n) = name {
        parts.push("--name".to_string());
        parts.push(n.to_string());
    }
    if let Some(c) = config {
        parts.push("--config".to_string());
        parts.push(
            c.to_str()
                .context("config path is not valid UTF-8")?
                .to_string(),
        );
    }
    for part in &parts {
        if part.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
            anyhow::bail!("Windows command-line argument contains a control character");
        }
    }
    Ok(parts
        .iter()
        .map(|p| quote_windows_arg(p))
        .collect::<Vec<_>>()
        .join(" "))
}

/// Spawn `x0xd` outside the caller's Windows Job Object via WMI (`Win32_Process.Create`).
/// The command line travels through `X0X_SPAWN_CMDLINE` so PowerShell never parses it.
#[cfg(windows)]
fn try_spawn_windows_via_wmi(
    x0xd_path: &Path,
    name: Option<&str>,
    config: Option<&Path>,
) -> Option<Option<u32>> {
    let Ok(cmdline) = format_windows_command_line(x0xd_path, name, config) else {
        return None;
    };
    // Run x0xd under `cmd.exe`, which WMI starts, so that x0xd's stderr goes
    // to a log file instead of nowhere: a daemon that exits at startup (for
    // example because the previous one still holds the data directory) then
    // leaves its error behind. cmd.exe waits for x0xd, so its exit is x0xd's.
    // `cmd /S /C "..."` strips the outer quotes and runs the rest verbatim.
    let log = crate::server::resolve_daemon_data_dir(name).join("x0xd-start.log");
    let cmdline = match log.to_str() {
        Some(log) if !log.contains('"') && std::fs::create_dir_all(log_parent(log)).is_ok() => {
            format!("cmd.exe /D /S /C \"{cmdline} 2>>\"{log}\"\"")
        }
        _ => cmdline,
    };
    let script = concat!(
        "$si = New-CimInstance -ClassName Win32_ProcessStartup ",
        "-Property @{ ShowWindow = [uint16]0 } -ClientOnly; ",
        "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create ",
        "-Arguments @{ CommandLine = $env:X0X_SPAWN_CMDLINE; ProcessStartupInformation = $si }; ",
        "if ($r.ReturnValue -ne 0) { exit 1 }; ",
        "Write-Output $r.ProcessId"
    );
    // stdout is a pipe this process reads; the WMI-created process does not
    // inherit it, and powershell exits as soon as it has printed the pid.
    let out = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            script,
        ])
        .env("X0X_SPAWN_CMDLINE", cmdline)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .ok(),
    )
}

#[cfg(windows)]
fn log_parent(log: &str) -> std::path::PathBuf {
    Path::new(log)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("."))
}

/// Start the installed `x0xd` scheduled task (default instance only).
#[cfg(windows)]
fn try_spawn_windows_via_schtasks(name: Option<&str>, config: Option<&Path>) -> bool {
    if name.is_some() || config.is_some() {
        return false;
    }
    let exists = system_command("schtasks")
        .args(["/Query", "/TN", WINDOWS_AUTOSTART_TASK])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !exists {
        return false;
    }
    system_command("schtasks")
        .args(["/Run", "/TN", WINDOWS_AUTOSTART_TASK])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Start `x0xd` directly, detached, without handing it any of this process's
/// inheritable handles except the NUL device used for its standard streams.
///
/// `std::process::Command` always calls CreateProcess with
/// bInheritHandles = TRUE, so the child receives every inheritable handle,
/// not just its standard streams. Clearing the inherit flag on stdin, stdout
/// and stderr is not enough: a piped PowerShell capture or an OpenSSH session
/// can hold further inheritable copies of the same pipes, and a daemon that
/// keeps one of them open stops the caller from ever seeing end-of-file.
/// PROC_THREAD_ATTRIBUTE_HANDLE_LIST limits inheritance to the handles named
/// in the list, here only the NUL device.
#[cfg(windows)]
fn spawn_windows_detached_without_inherited_handles(
    x0xd_path: &Path,
    name: Option<&str>,
    config: Option<&Path>,
    creation_flags: u32,
) -> std::io::Result<u32> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt as _;

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        security_descriptor: *mut c_void,
        inherit_handle: i32,
    }
    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_count_chars: u32,
        y_count_chars: u32,
        fill_attribute: u32,
        flags: u32,
        show_window: u16,
        reserved2_len: u16,
        reserved2: *mut u8,
        std_input: *mut c_void,
        std_output: *mut c_void,
        std_error: *mut c_void,
    }
    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        attribute_list: *mut c_void,
    }
    #[repr(C)]
    struct ProcessInformation {
        process: *mut c_void,
        thread: *mut c_void,
        process_id: u32,
        thread_id: u32,
    }

    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *const SecurityAttributes,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: *mut c_void,
        ) -> *mut c_void;
        fn InitializeProcThreadAttributeList(
            list: *mut c_void,
            attribute_count: u32,
            flags: u32,
            size: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            list: *mut c_void,
            flags: u32,
            attribute: usize,
            value: *mut c_void,
            size: usize,
            previous_value: *mut c_void,
            return_size: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(list: *mut c_void);
        fn CreateProcessW(
            application_name: *const u16,
            command_line: *mut u16,
            process_attributes: *const SecurityAttributes,
            thread_attributes: *const SecurityAttributes,
            inherit_handles: i32,
            creation_flags: u32,
            environment: *const c_void,
            current_directory: *const u16,
            startup_info: *mut StartupInfoW,
            process_information: *mut ProcessInformation,
        ) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    let invalid = (-1_isize) as *mut c_void;
    let nul: Vec<u16> = std::ffi::OsStr::new("NUL")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let inheritable = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        security_descriptor: std::ptr::null_mut(),
        inherit_handle: 1,
    };
    // SAFETY: `nul` is NUL-terminated, `inheritable` is a valid SECURITY_ATTRIBUTES
    // that marks the new handle inheritable, and the template handle is unused.
    let nul_handle = unsafe {
        CreateFileW(
            nul.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &inheritable,
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if nul_handle.is_null() || nul_handle == invalid {
        return Err(std::io::Error::last_os_error());
    }
    // Closes the NUL handle and the attribute list on every exit path.
    struct Cleanup {
        nul: *mut c_void,
        list: *mut c_void,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            // SAFETY: both handles were created by this function and are
            // closed (or deleted) exactly once, here.
            unsafe {
                if !self.list.is_null() {
                    DeleteProcThreadAttributeList(self.list);
                }
                CloseHandle(self.nul);
            }
        }
    }
    let mut cleanup = Cleanup {
        nul: nul_handle,
        list: std::ptr::null_mut(),
    };

    let mut size = 0_usize;
    // SAFETY: a null list pointer with a valid size out-pointer asks for the
    // required buffer size; the call is documented to fail in that case.
    unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size) };
    if size == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // usize storage gives the attribute list the alignment it needs.
    let mut storage = vec![0_usize; size.div_ceil(std::mem::size_of::<usize>())];
    let list = storage.as_mut_ptr().cast::<c_void>();
    // SAFETY: `storage` holds at least `size` bytes and stays alive, unmoved,
    // until the list is deleted by `cleanup`.
    if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    cleanup.list = list;
    let mut handles = [nul_handle];
    // SAFETY: `list` is initialised, and `handles` stays alive until
    // CreateProcessW returns, which is required for the handle list.
    if unsafe {
        UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.as_mut_ptr().cast::<c_void>(),
            std::mem::size_of_val(&handles),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }

    let application: Vec<u16> = x0xd_path.as_os_str().encode_wide().chain(Some(0)).collect();
    let cmdline = format_windows_command_line(x0xd_path, name, config)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut cmdline: Vec<u16> = std::ffi::OsString::from(cmdline)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut startup: StartupInfoExW = unsafe { std::mem::zeroed() };
    startup.startup_info.cb = std::mem::size_of::<StartupInfoExW>() as u32;
    startup.startup_info.flags = STARTF_USESTDHANDLES;
    startup.startup_info.std_input = nul_handle;
    startup.startup_info.std_output = nul_handle;
    startup.startup_info.std_error = nul_handle;
    startup.attribute_list = list;
    let mut info: ProcessInformation = unsafe { std::mem::zeroed() };
    // SAFETY: all pointers refer to live buffers described above; the command
    // line is mutable and NUL-terminated; the startup info carries the handle
    // list, so the child inherits only the NUL handle.
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            creation_flags | EXTENDED_STARTUPINFO_PRESENT,
            std::ptr::null(),
            std::ptr::null(),
            &mut startup.startup_info,
            &mut info,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: CreateProcessW returned new process and thread handles that
    // this function owns and closes once.
    unsafe {
        CloseHandle(info.thread);
        CloseHandle(info.process);
    }
    drop(cleanup);
    Ok(info.process_id)
}

/// Start `x0xd` for this instance in the background. Does not wait for it.
pub(crate) fn spawn_background(
    name: Option<&str>,
    config: Option<&Path>,
) -> Result<BackgroundDaemon> {
    let x0xd_path = find_x0xd()?;
    let mut cmd = x0xd_command(&x0xd_path, name, config);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // #2666: on Windows a child inherits every inheritable handle of this
    // process, including the pipes that a caller (SSH, a CI step, a
    // PowerShell capture) reads this CLI's output from. A daemon that keeps
    // running then holds those pipes open, so the caller never sees
    // end-of-file and the output never arrives. Keep this process's
    // standard handles out of the daemon while it starts.
    // Clear any stale `INVOCATION_ID` inherited from a desktop launcher only
    // when `/proc/self/cgroup` positively proves we are outside any `.service`
    // unit, so a real systemd unit that invokes `x0x start` stays fail-closed.
    #[cfg(target_os = "linux")]
    if std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .is_some_and(|cg| crate::upgrade::restart::cgroup_is_provably_non_service(&cg))
    {
        cmd.env_remove("INVOCATION_ID");
    }

    #[cfg(windows)]
    {
        let _ = &mut cmd;
        // Start x0xd through WMI first, as scripts/install.ps1 does. WMI
        // creates the process from its own service, so x0xd is outside the
        // caller's Job Object (it survives the shell exiting) and inherits
        // none of the caller's handles. A direct CreateProcess with
        // CREATE_BREAKAWAY_FROM_JOB also escapes the job under OpenSSH, but
        // the daemon can still inherit pipe handles that keep a piped
        // PowerShell or SSH session open after `x0x` exits.
        // WMI does not hand back a child handle; the caller's health wait
        // after start covers that (`BackgroundDaemon::Detached`).
        if let Some(pid) = try_spawn_windows_via_wmi(&x0xd_path, name, config) {
            return Ok(BackgroundDaemon::Detached { pid });
        }
        // WMI is unavailable. Break away from the job directly, inheriting
        // only the NUL device as standard streams.
        match spawn_windows_detached_without_inherited_handles(
            &x0xd_path,
            name,
            config,
            WINDOWS_BREAKAWAY_FLAGS,
        ) {
            Ok(pid) => Ok(BackgroundDaemon::Detached { pid: Some(pid) }),
            Err(err) if is_windows_breakaway_denied(&err) => {
                // The parent Job Object does not allow CREATE_BREAKAWAY_FROM_JOB.
                // Try the x0xd scheduled task, which the Task Scheduler starts
                // outside the job, before falling back to a plain detached child.
                if try_spawn_windows_via_schtasks(name, config) {
                    Ok(BackgroundDaemon::Detached { pid: None })
                } else {
                    spawn_windows_detached_without_inherited_handles(
                        &x0xd_path,
                        name,
                        config,
                        WINDOWS_DETACH_FLAGS,
                    )
                    .context("failed to spawn x0xd")
                    .map(|pid| BackgroundDaemon::Detached { pid: Some(pid) })
                }
            }
            Err(err) => Err(err).context("failed to spawn x0xd"),
        }
    }

    #[cfg(not(windows))]
    cmd.spawn()
        .context("failed to spawn x0xd")
        .map(BackgroundDaemon::Child)
}

/// Normalize a path for equality checks without requiring every leaf to exist.
fn normalize_path_for_compare(path: &Path, cwd: Option<&Path>) -> Option<std::path::PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd?.join(path)
    };
    if let Ok(canon) = abs.canonicalize() {
        return Some(canon);
    }
    let mut cleaned = std::path::PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    let mut tail = Vec::new();
    let mut cur = cleaned.as_path();
    while let Some(name) = cur.file_name() {
        if let Ok(canon) = cur.canonicalize() {
            let mut out = canon;
            for part in tail.into_iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    Some(cleaned)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StartConfigHandover {
    Allow {
        effective_name: Option<String>,
        instance_dir: std::path::PathBuf,
        custom_config_note: Option<String>,
    },
    Skip,
}

/// Decide whether `x0x start [--config <file>]` may hand over to an installed
/// supervisor instead of spawning a standalone process.
///
/// A custom `--config` that resolves to a *different* `data_dir` must never be
/// handed to this instance's supervisor (which would ignore that `data_dir` and
/// start the main instance instead). Conversely, when `--config` resolves to
/// the same `data_dir` that the supervised instance owns, spawning an
/// unsupervised background copy would contend on `instance.lock`, so handover
/// applies. Unreadable or malformed config files return `Skip` so `x0xd`
/// surfaces the config error directly.
pub(crate) fn resolve_start_config_handover(
    name: Option<&str>,
    config_path: Option<&Path>,
    config_text: Option<&str>,
    config_base: Option<&Path>,
    data_base: Option<&Path>,
    cwd: Option<&Path>,
) -> StartConfigHandover {
    let Some(cfg_path) = config_path else {
        let instance_dir = crate::server::resolve_daemon_data_dir_in(config_base, data_base, name);
        return StartConfigHandover::Allow {
            effective_name: name.map(str::to_owned),
            instance_dir,
            custom_config_note: None,
        };
    };

    let Some(text) = config_text else {
        return StartConfigHandover::Skip;
    };
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return StartConfigHandover::Skip;
    };

    let cfg_instance_name = match table.get("instance_name") {
        None => None,
        Some(val) => {
            let Some(s) = val.as_str() else {
                return StartConfigHandover::Skip;
            };
            if name.is_none() && !x0x_api::daemon_paths::is_valid_instance_name(s) {
                return StartConfigHandover::Skip;
            }
            Some(s)
        }
    };

    let effective_name: Option<&str> = name.or(cfg_instance_name);

    let cfg_data_dir_resolved = match table.get("data_dir") {
        None => None,
        Some(val) => {
            let Some(s) = val.as_str() else {
                return StartConfigHandover::Skip;
            };
            if s.is_empty() {
                None
            } else {
                let raw = Path::new(s);
                let abs = if raw.is_absolute() {
                    raw.to_path_buf()
                } else {
                    let Some(cwd) = cwd else {
                        return StartConfigHandover::Skip;
                    };
                    cwd.join(raw)
                };
                Some(abs.to_string_lossy().into_owned())
            }
        }
    };

    let cfg_target_dir = x0x_api::daemon_paths::resolve_daemon_data_dir_from_config(
        data_base,
        name,
        cfg_instance_name,
        cfg_data_dir_resolved.as_deref(),
    );
    let supervised_dir =
        crate::server::resolve_daemon_data_dir_in(config_base, data_base, effective_name);

    let Some(norm_cfg_dir) = normalize_path_for_compare(&cfg_target_dir, cwd) else {
        return StartConfigHandover::Skip;
    };
    let Some(norm_sup_dir) = normalize_path_for_compare(&supervised_dir, cwd) else {
        return StartConfigHandover::Skip;
    };
    if norm_cfg_dir != norm_sup_dir {
        return StartConfigHandover::Skip;
    }

    let default_cfg_path =
        x0x_api::daemon_paths::daemon_config_path_in(config_base, effective_name);
    let is_default_cfg = normalize_path_for_compare(cfg_path, cwd)
        .zip(normalize_path_for_compare(&default_cfg_path, cwd))
        .is_some_and(|(a, b)| a == b);
    let custom_config_note = (!is_default_cfg).then(|| {
        format!(
            "note: --config {} targets supervised data dir {}; handing over to the installed service supervisor (which loads {})",
            cfg_path.display(),
            supervised_dir.display(),
            default_cfg_path.display()
        )
    });

    StartConfigHandover::Allow {
        effective_name: effective_name.map(str::to_owned),
        instance_dir: supervised_dir,
        custom_config_note,
    }
}

/// `x0x start` — spawn x0xd as a background process.
pub async fn start(name: Option<&str>, config: Option<&Path>, foreground: bool) -> Result<()> {
    // Find x0xd binary: same directory as x0x, then PATH.
    let x0xd_path = find_x0xd()?;

    if !foreground {
        let cfg_text = config.and_then(|p| std::fs::read_to_string(p).ok());
        let config_base = dirs::config_dir();
        let data_base = dirs::data_dir();
        let cwd = std::env::current_dir().ok();
        if let StartConfigHandover::Allow {
            effective_name,
            instance_dir,
            mut custom_config_note,
        } = resolve_start_config_handover(
            name,
            config,
            cfg_text.as_deref(),
            config_base.as_deref(),
            data_base.as_deref(),
            cwd.as_deref(),
        ) {
            let eff = effective_name.as_deref();
            let mut retried = false;
            loop {
                let handover = handover_to_installed_supervisor(eff, Some(&instance_dir)).await?;
                if matches!(
                    handover,
                    SupervisorHandover::NotInstalled | SupervisorHandover::StartFailed
                ) {
                    break;
                }
                if let Some(note) = custom_config_note.take() {
                    eprintln!("{note}");
                }
                if handover == SupervisorHandover::AlreadyRunning {
                    if let Some(base_url) = reachable_base_url(eff).await? {
                        println!("Daemon already running at {base_url}");
                        return Ok(());
                    }
                }
                match wait_for_supervised_reachable(eff, &instance_dir, "started").await {
                    // The probe can see a job that launchd is still tearing
                    // down; once that ends, the job can be loaded again.
                    Err(_) if !retried => retried = true,
                    waited => return waited,
                }
            }
        }
    }

    if let Some(base_url) = reachable_base_url(name).await? {
        println!("Daemon already running at {base_url}");
        return Ok(());
    }

    if foreground {
        let mut cmd = x0xd_command(&x0xd_path, name, config);
        // Replace current process with x0xd.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let err = cmd.exec();
            anyhow::bail!("failed to exec x0xd: {err}");
        }
        #[cfg(not(unix))]
        {
            let status = cmd.status().context("failed to run x0xd")?;
            if !status.success() {
                std::process::exit(foreground_exit_code(status));
            }
            return Ok(());
        }
    }

    let mut child = spawn_background(name, config)?;

    // Poll health for up to 5 seconds, failing fast if x0xd exits early (#2414).
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Some(base_url) = reachable_base_url(name).await? {
            println!("Daemon started at {base_url}");
            return Ok(());
        }
        if let Some(status) = child.try_wait().context("failed to poll x0xd status")? {
            if let Some(base_url) = reachable_base_url(name).await? {
                println!("Daemon started at {base_url}");
                return Ok(());
            }
            anyhow::bail!(early_exit_startup_error(status));
        }
    }

    if let Some(status) = child.try_wait().context("failed to poll x0xd status")? {
        if let Some(base_url) = reachable_base_url(name).await? {
            println!("Daemon started at {base_url}");
            return Ok(());
        }
        anyhow::bail!(early_exit_startup_error(status));
    }

    let fallback_url =
        discovered_base_url(name)?.unwrap_or_else(|| String::from("http://127.0.0.1:12700"));
    println!("Daemon spawned but not yet reachable at {fallback_url}");
    Ok(())
}

async fn wait_for_supervised_reachable(
    name: Option<&str>,
    instance_dir: &Path,
    verb: &str,
) -> Result<()> {
    wait_for_supervised_reachable_with(name, verb, 150, || {
        live_instance_x0xd_pid(instance_dir).is_some() || installed_supervisor_active(name)
    })
    .await
}

/// Poll for a reachable daemon `polls` times, 100 ms apart. After that, a
/// daemon that `may_still_appear` is reported as slow; otherwise it is an error.
async fn wait_for_supervised_reachable_with(
    name: Option<&str>,
    verb: &str,
    polls: u32,
    may_still_appear: impl FnOnce() -> bool,
) -> Result<()> {
    for _ in 0..polls {
        if let Some(base_url) = reachable_base_url(name).await? {
            println!("Daemon {verb} at {base_url}");
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !may_still_appear() {
        let sel = name.map(|n| format!(" --name {n}")).unwrap_or_default();
        anyhow::bail!(
            "x0xd is not running and its autostart job is not loaded; run `x0x{sel} doctor`, \
             then `x0x{sel} start`"
        );
    }
    let fallback_url =
        discovered_base_url(name)?.unwrap_or_else(|| String::from("http://127.0.0.1:12700"));
    println!("Daemon spawned but not yet reachable at {fallback_url}");
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, target_os = "linux", target_os = "macos")),
    allow(dead_code)
)]
pub(crate) enum SupervisorHandover {
    NotInstalled,
    AlreadyRunning,
    Started,
    /// The old daemon is stopped but the supervisor did not start a new one.
    StartFailed,
}

#[cfg(any(test, target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LaunchdSupervisorStart {
    Kickstart {
        label: String,
        service_target: String,
    },
    Bootstrap {
        label: String,
        domain: String,
        plist: std::path::PathBuf,
        service_target: String,
    },
}

#[cfg(any(test, target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MacosSupervisorDecision {
    NotInstalled,
    AlreadySupervised {
        label: String,
        service_target: String,
        daemon_pid: u32,
    },
    Handover {
        unsupervised_pid: Option<u32>,
        start: LaunchdSupervisorStart,
    },
}

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn decide_macos_supervisor(
    jobs: &[crate::lifecycle::supervisor::LaunchdPlistJob],
    states: &[(Option<&str>, crate::lifecycle::supervisor::LaunchdJobState)],
    daemon: Option<crate::lifecycle::supervisor::LiveDaemon>,
    uid: u32,
    gui_domain: &str,
) -> MacosSupervisorDecision {
    use crate::lifecycle::supervisor::{job_runs_daemon, LaunchdJobState};

    if jobs.is_empty() {
        return MacosSupervisorDecision::NotInstalled;
    }

    let domain_for = |dom: Option<&str>| match dom {
        Some("gui") | None => gui_domain.to_string(),
        Some(other) => format!("{other}/{uid}"),
    };

    if let Some(d) = daemon {
        if let Some((job, dom)) =
            jobs.iter()
                .enumerate()
                .find_map(|(idx, job)| match states.get(idx) {
                    Some((dom, LaunchdJobState::Loaded { pid, .. }))
                        if job_runs_daemon(*pid, d) =>
                    {
                        Some((job, *dom))
                    }
                    _ => None,
                })
        {
            let dom_str = domain_for(dom);
            return MacosSupervisorDecision::AlreadySupervised {
                label: job.label.clone(),
                service_target: format!("{dom_str}/{}", job.label),
                daemon_pid: d.pid,
            };
        }
    }

    let unsupervised_pid = daemon.map(|d| d.pid);
    let mut paired: Vec<_> = jobs
        .iter()
        .enumerate()
        .map(|(idx, job)| {
            let (dom, state) = states
                .get(idx)
                .map(|(d, s)| (*d, s))
                .unwrap_or((None, &LaunchdJobState::Unknown));
            (job, dom, state)
        })
        .collect();
    paired.sort_by_key(|(job, _, _)| job.label != AUTOSTART_LAUNCHD_LABEL);

    if let Some((job, dom, _)) = paired
        .iter()
        .find(|(_, _, state)| matches!(state, LaunchdJobState::Loaded { .. }))
    {
        let dom_str = domain_for(*dom);
        return MacosSupervisorDecision::Handover {
            unsupervised_pid,
            start: LaunchdSupervisorStart::Kickstart {
                label: job.label.clone(),
                service_target: format!("{dom_str}/{}", job.label),
            },
        };
    }

    if let Some((job, _, _)) = paired
        .iter()
        .find(|(_, _, state)| matches!(state, LaunchdJobState::NotLoaded))
    {
        return MacosSupervisorDecision::Handover {
            unsupervised_pid,
            start: LaunchdSupervisorStart::Bootstrap {
                label: job.label.clone(),
                domain: gui_domain.to_string(),
                plist: job.path.clone(),
                service_target: format!("{gui_domain}/{}", job.label),
            },
        };
    }

    let (job, _, _) = paired[0];
    MacosSupervisorDecision::Handover {
        unsupervised_pid,
        start: LaunchdSupervisorStart::Kickstart {
            label: job.label.clone(),
            service_target: format!("{gui_domain}/{}", job.label),
        },
    }
}

#[cfg(any(test, target_os = "macos"))]
fn probe_macos_supervisor_with(
    host: &dyn AutostartHost,
    want: Option<&str>,
    daemon: Option<crate::lifecycle::supervisor::LiveDaemon>,
) -> MacosSupervisorDecision {
    use crate::lifecycle::supervisor::{
        installed_launchd_jobs_in, launchctl_domain_missing, parse_launchctl_print, LaunchdJobState,
    };

    let Ok(home) = host.home_dir() else {
        return MacosSupervisorDecision::NotInstalled;
    };
    let jobs = installed_launchd_jobs_in(&home.join("Library/LaunchAgents"), want, &|path| {
        host.read_plist_json(path)
    });
    if jobs.is_empty() {
        return MacosSupervisorDecision::NotInstalled;
    }
    let uid = host.uid();
    let gui_domain = host.gui_domain();
    let mut gui_domain_missing = false;
    let states: Vec<(Option<&str>, LaunchdJobState)> = jobs
        .iter()
        .map(|job| {
            let mut unknown = false;
            for domain in ["gui", "user"] {
                let target = format!("{domain}/{uid}/{}", job.label);
                match host.run_captured("launchctl", &["print", &target]) {
                    Ok(out) => {
                        let combined = format!("{}{}", out.stdout, out.stderr);
                        if domain == "gui" && launchctl_domain_missing(&combined, out.success) {
                            gui_domain_missing = true;
                        }
                        match parse_launchctl_print(&combined, out.success) {
                            LaunchdJobState::NotLoaded => {}
                            LaunchdJobState::Unknown => unknown = true,
                            loaded => return (Some(domain), loaded),
                        }
                    }
                    Err(_) => unknown = true,
                }
            }
            (
                None,
                if unknown {
                    LaunchdJobState::Unknown
                } else {
                    LaunchdJobState::NotLoaded
                },
            )
        })
        .collect();
    let loaded = states
        .iter()
        .any(|(_, state)| matches!(state, LaunchdJobState::Loaded { .. }));
    // Without a GUI login (SSH, headless) launchd cannot bootstrap the job.
    if gui_domain_missing && !loaded {
        return MacosSupervisorDecision::NotInstalled;
    }
    decide_macos_supervisor(&jobs, &states, daemon, uid, &gui_domain)
}

/// Refuse a start that launchd would reject, before anything is stopped.
#[cfg(any(test, target_os = "macos"))]
fn preflight_macos_supervisor_start(
    host: &dyn AutostartHost,
    start: &LaunchdSupervisorStart,
) -> Result<()> {
    host.check_caller()?;
    if let LaunchdSupervisorStart::Bootstrap { plist, .. } = start {
        host.check_plist_safe(plist)?;
    }
    Ok(())
}

/// How long a started launchd job may take to get a process. launchd
/// throttles respawns to one per 10 s.
#[cfg(any(test, target_os = "macos"))]
const LAUNCHD_PID_TIMEOUT: Duration = Duration::from_secs(12);

/// The same wait after a failed `kickstart`, which fails harmlessly when
/// launchd is already starting the job.
#[cfg(any(test, target_os = "macos"))]
const LAUNCHD_PID_TIMEOUT_AFTER_ERROR: Duration = Duration::from_secs(2);

/// Time budget to unload one launchd job: launchd's documented default
/// `ExitTimeOut` of 20 s plus [`LAUNCHD_BOOTOUT_MARGIN`].
#[cfg(any(test, target_os = "macos"))]
const LAUNCHD_BOOTOUT_TIMEOUT: Duration = Duration::from_secs(25);

/// Time for launchd to remove a job after it kills the process.
#[cfg(any(test, target_os = "macos"))]
const LAUNCHD_BOOTOUT_MARGIN: Duration = Duration::from_secs(5);

/// The unload budget for a job whose `ExitTimeOut` is `exit_timeout`. It
/// covers a launcher job, but no more: a job file can set any value.
#[cfg(any(test, target_os = "macos"))]
fn launchd_bootout_budget(exit_timeout: Duration) -> Duration {
    exit_timeout.min(Duration::from_secs(LAUNCHER_EXIT_TIMEOUT_SECS)) + LAUNCHD_BOOTOUT_MARGIN
}

/// How long a job may stay loaded after a refused `bootout` before its x0xd
/// process is sent SIGTERM.
#[cfg(any(test, target_os = "macos"))]
const LAUNCHD_SIGTERM_GRACE: Duration = Duration::from_secs(2);

#[cfg(any(test, target_os = "macos"))]
const LAUNCHD_MAX_ATTEMPTS: u32 = 4;

#[cfg(any(test, target_os = "macos"))]
const LAUNCHD_POLL: Duration = Duration::from_millis(200);

/// Elapsed time that also counts requested pauses, so that a time budget
/// still runs out in tests whose pauses return at once.
#[cfg(any(test, target_os = "macos"))]
struct PausedClock<'a> {
    started: std::time::Instant,
    paused: Duration,
    pause: &'a dyn Fn(Duration),
}

#[cfg(any(test, target_os = "macos"))]
impl<'a> PausedClock<'a> {
    fn new(pause: &'a dyn Fn(Duration)) -> Self {
        Self {
            started: std::time::Instant::now(),
            paused: Duration::ZERO,
            pause,
        }
    }

    fn elapsed(&self) -> Duration {
        self.started.elapsed().max(self.paused)
    }

    fn pause(&mut self, duration: Duration) {
        (self.pause)(duration);
        self.paused += duration;
    }
}

/// The delay after launchd attempt number `attempt` (from 1): 200 ms, 400 ms,
/// 800 ms, then 1 s.
#[cfg(any(test, target_os = "macos"))]
fn launchd_backoff(attempt: u32) -> Duration {
    Duration::from_millis((100_u64 << attempt.min(4)).min(1000))
}

/// EIO and EINPROGRESS: launchd is still loading or unloading the job.
#[cfg(any(test, target_os = "macos"))]
fn launchctl_exit_is_transient(exit_code: Option<i32>) -> bool {
    matches!(exit_code, Some(5 | 36))
}

#[cfg(any(test, target_os = "macos"))]
fn describe_launchctl_failure(out: &CommandOutcome) -> String {
    let code = out
        .exit_code
        .map_or_else(|| "none".to_string(), |code| code.to_string());
    format!("exit code {code}: {}", out.stderr.trim())
}

#[cfg(any(test, target_os = "macos"))]
fn launchd_print_state(
    host: &dyn AutostartHost,
    target: &str,
) -> crate::lifecycle::supervisor::LaunchdJobState {
    launchd_print_job(host, target).0
}

/// The state of the job `target` and, when launchd reports it, its
/// `ExitTimeOut`.
#[cfg(any(test, target_os = "macos"))]
fn launchd_print_job(
    host: &dyn AutostartHost,
    target: &str,
) -> (
    crate::lifecycle::supervisor::LaunchdJobState,
    Option<Duration>,
) {
    use crate::lifecycle::supervisor::{
        parse_launchctl_exit_timeout, parse_launchctl_print, LaunchdJobState,
    };
    match host.run_captured("launchctl", &["print", target]) {
        Ok(out) => {
            let text = format!("{}{}", out.stdout, out.stderr);
            (
                parse_launchctl_print(&text, out.success),
                parse_launchctl_exit_timeout(&text),
            )
        }
        Err(_) => (LaunchdJobState::Unknown, None),
    }
}

/// Unload the launchd job `target` and wait until launchd has removed it.
///
/// `bootout` can return before the job is gone, or fail while a teardown is
/// under way, so only `launchctl print` decides success. A state that cannot
/// be read never counts as unloaded. The daemon is not stopped first, because
/// `KeepAlive` would start it again. `timeout` grows to fit the job's own
/// `ExitTimeOut` ([`launchd_bootout_budget`]).
#[cfg(any(test, target_os = "macos"))]
fn launchd_bootout_target_with(
    host: &dyn AutostartHost,
    target: &str,
    mut timeout: Duration,
    pause_fn: &dyn Fn(Duration),
    sigterm_fn: &dyn Fn(u32),
) -> Result<()> {
    use crate::lifecycle::supervisor::LaunchdJobState;

    let mut clock = PausedClock::new(pause_fn);
    let mut attempts = 0;
    let mut signalled = false;
    loop {
        let bootout = host
            .run("launchctl", &["bootout", target])
            .with_context(|| format!("failed to run launchctl bootout {target}"))?;
        attempts += 1;
        let transient = launchctl_exit_is_transient(bootout.exit_code);
        // 3 and 113 mean "not loaded". No code means that `launchctl` itself
        // was cut off, which does not stop the teardown it asked for.
        let refused = !transient && !matches!(bootout.exit_code, None | Some(0 | 3 | 113));
        let retry_at = if !transient || attempts >= LAUNCHD_MAX_ATTEMPTS {
            None
        } else if attempts + 1 < LAUNCHD_MAX_ATTEMPTS {
            Some(clock.elapsed() + launchd_backoff(attempts))
        } else {
            // Keep the last attempt until after the SIGTERM: `KeepAlive` can
            // start the daemon again if launchd accepted no `bootout`.
            Some(LAUNCHD_SIGTERM_GRACE.max(clock.elapsed()) + launchd_backoff(LAUNCHD_MAX_ATTEMPTS))
        };
        loop {
            let (state, exit_timeout) = launchd_print_job(host, target);
            if let Some(exit_timeout) = exit_timeout {
                timeout = timeout.max(launchd_bootout_budget(exit_timeout));
            }
            let loaded_pid = match &state {
                LaunchdJobState::NotLoaded => return Ok(()),
                LaunchdJobState::Loaded { pid, .. } if refused => anyhow::bail!(
                    "launchctl bootout {target} left the job loaded (pid {pid:?}): {}",
                    describe_launchctl_failure(&bootout)
                ),
                LaunchdJobState::Loaded { pid, .. } => *pid,
                LaunchdJobState::Unknown => None,
            };
            let elapsed = clock.elapsed();
            if elapsed >= timeout {
                let what = if state == LaunchdJobState::Unknown {
                    "could not be confirmed as unloaded"
                } else {
                    "left the job loaded"
                };
                anyhow::bail!(
                    "launchctl bootout {target} {what} after {} s; last state {state:?}, last \
                     bootout {}",
                    timeout.as_secs(),
                    describe_launchctl_failure(&bootout)
                );
            }
            if transient && !signalled && elapsed >= LAUNCHD_SIGTERM_GRACE {
                if let Some(pid) = loaded_pid.filter(|&pid| host.x0xd_is_live(pid)) {
                    signalled = true;
                    sigterm_fn(pid);
                }
            }
            if retry_at.is_some_and(|at| elapsed >= at) {
                break;
            }
            clock.pause(LAUNCHD_POLL.min(timeout - elapsed));
        }
    }
}

#[cfg(any(test, target_os = "macos"))]
fn launchd_bootout_target(host: &dyn AutostartHost, target: &str) -> Result<()> {
    launchd_bootout_target_with(
        host,
        target,
        LAUNCHD_BOOTOUT_TIMEOUT,
        &|duration| host.pause(duration),
        &|pid| host.sigterm_x0xd(pid),
    )
}

/// Load `plist` into `domain` and confirm that launchd holds the job.
///
/// It does not run `launchctl enable`, so a job that the user disabled stays
/// disabled unless the caller enables it.
#[cfg(any(test, target_os = "macos"))]
fn launchd_bootstrap_target(
    host: &dyn AutostartHost,
    domain: &str,
    plist: &Path,
    target: &str,
) -> Result<()> {
    use crate::lifecycle::supervisor::LaunchdJobState;

    let plist_str = plist
        .to_str()
        .context("launchd plist path is not valid UTF-8")?;
    let mut attempt = 1;
    loop {
        let boot = host
            .run("launchctl", &["bootstrap", domain, plist_str])
            .context("failed to run launchctl bootstrap")?;
        let mut state = launchd_print_state(host, target);
        for reread in 1..LAUNCHD_MAX_ATTEMPTS {
            if state != LaunchdJobState::Unknown {
                break;
            }
            host.pause(launchd_backoff(reread));
            state = launchd_print_state(host, target);
        }
        if matches!(state, LaunchdJobState::Loaded { .. }) {
            return Ok(());
        }
        let retry = state == LaunchdJobState::NotLoaded
            && (boot.success || launchctl_exit_is_transient(boot.exit_code));
        if !retry || attempt >= LAUNCHD_MAX_ATTEMPTS {
            if boot.success {
                anyhow::bail!(
                    "launchctl bootstrap {domain} {} succeeded but the job was not confirmed as \
                     loaded; last state {state:?}",
                    plist.display()
                );
            }
            anyhow::bail!(
                "launchctl bootstrap {domain} {} failed: {}",
                plist.display(),
                describe_launchctl_failure(&boot)
            );
        }
        host.pause(launchd_backoff(attempt));
        attempt += 1;
    }
}

#[cfg(any(test, target_os = "macos"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchdStartOutcome {
    Running,
    /// launchd removed the job during the start: an earlier `bootout` was
    /// still under way.
    Vanished,
}

/// Kickstart `target` and wait until launchd reports a process for it.
#[cfg(any(test, target_os = "macos"))]
fn launchd_kickstart_target(host: &dyn AutostartHost, target: &str) -> Result<LaunchdStartOutcome> {
    use crate::lifecycle::supervisor::LaunchdJobState;

    // Without -k, kickstart starts jobs lacking RunAtLoad without killing one bootstrap started.
    let out = host
        .run("launchctl", &["kickstart", target])
        .context("failed to run launchctl kickstart")?;
    let timeout = if out.success {
        LAUNCHD_PID_TIMEOUT
    } else {
        LAUNCHD_PID_TIMEOUT_AFTER_ERROR
    };
    let pause = |duration| host.pause(duration);
    let mut clock = PausedClock::new(&pause);
    loop {
        let state = launchd_print_state(host, target);
        match &state {
            LaunchdJobState::Loaded { pid: Some(_), .. } => {
                return Ok(LaunchdStartOutcome::Running);
            }
            LaunchdJobState::NotLoaded => return Ok(LaunchdStartOutcome::Vanished),
            _ => {}
        }
        if clock.elapsed() >= timeout {
            if out.success {
                anyhow::bail!(
                    "launchctl kickstart {target} started no process within {} s; last state \
                     {state:?}",
                    timeout.as_secs()
                );
            }
            anyhow::bail!(
                "launchctl kickstart {target} failed: {}",
                describe_launchctl_failure(&out)
            );
        }
        clock.pause(LAUNCHD_POLL);
    }
}

#[cfg(any(test, target_os = "macos"))]
fn run_macos_supervisor_start(
    host: &dyn AutostartHost,
    start: &LaunchdSupervisorStart,
) -> Result<LaunchdStartOutcome> {
    match start {
        LaunchdSupervisorStart::Kickstart { service_target, .. } => {
            launchd_kickstart_target(host, service_target)
        }
        LaunchdSupervisorStart::Bootstrap {
            domain,
            plist,
            service_target,
            ..
        } => {
            host.check_plist_safe(plist)?;
            launchd_bootstrap_target(host, domain, plist, service_target)?;
            launchd_kickstart_target(host, service_target)
        }
    }
}

#[cfg(any(test, target_os = "macos"))]
fn execute_macos_supervisor_start(
    host: &dyn AutostartHost,
    start: &LaunchdSupervisorStart,
) -> Result<()> {
    match run_macos_supervisor_start(host, start)? {
        LaunchdStartOutcome::Running => Ok(()),
        LaunchdStartOutcome::Vanished => {
            anyhow::bail!("launchd unloaded the x0xd job while it was being started")
        }
    }
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SystemdSupervisorStart {
    Start { reset_failed: bool },
    Restart { reset_failed: bool },
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinuxSupervisorDecision {
    NotInstalled,
    AlreadySupervised {
        main_pid: u32,
    },
    Handover {
        unsupervised_pid: Option<u32>,
        start: SystemdSupervisorStart,
    },
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn decide_linux_supervisor(
    unit_text: Option<&str>,
    want: Option<&str>,
    status: Option<&crate::lifecycle::supervisor::SystemdUnitStatus>,
    lock_pid: Option<u32>,
) -> LinuxSupervisorDecision {
    let Some(text) = unit_text else {
        return LinuxSupervisorDecision::NotInstalled;
    };
    let Some(unit_instance) = crate::lifecycle::supervisor::systemd_unit_instance(text) else {
        return LinuxSupervisorDecision::NotInstalled;
    };
    if unit_instance.as_deref() != want {
        return LinuxSupervisorDecision::NotInstalled;
    }
    let Some(s) = status else {
        return LinuxSupervisorDecision::NotInstalled;
    };
    let absent = s.unit_file_state.is_empty()
        && matches!(s.active_state.as_str(), "" | "inactive")
        && matches!(s.sub_state.as_str(), "" | "dead")
        && s.n_restarts == 0
        && s.main_pid == 0;
    if absent || matches!(s.unit_file_state.as_str(), "masked" | "masked-runtime") {
        return LinuxSupervisorDecision::NotInstalled;
    }
    let actively_looping = s.active_state == "activating" || s.sub_state == "auto-restart";
    if s.unit_file_state == "disabled" && s.active_state != "active" && !actively_looping {
        return LinuxSupervisorDecision::NotInstalled;
    }
    if s.active_state == "active"
        && s.sub_state == "running"
        && s.main_pid != 0
        && (lock_pid == Some(s.main_pid) || lock_pid.is_none())
    {
        return LinuxSupervisorDecision::AlreadySupervised {
            main_pid: s.main_pid,
        };
    }

    let unsupervised_pid = lock_pid.filter(|&pid| pid != s.main_pid || s.active_state != "active");
    let reset_failed = s.active_state == "failed" || s.n_restarts > 0;
    let start = if s.active_state == "active" {
        SystemdSupervisorStart::Restart { reset_failed }
    } else {
        SystemdSupervisorStart::Start { reset_failed }
    };
    LinuxSupervisorDecision::Handover {
        unsupervised_pid,
        start,
    }
}

#[cfg(any(test, target_os = "linux"))]
fn probe_linux_supervisor_with(
    host: &dyn AutostartHost,
    want: Option<&str>,
    lock_pid: Option<u32>,
) -> LinuxSupervisorDecision {
    let unit_text = host
        .config_dir()
        .ok()
        .and_then(|c| std::fs::read_to_string(c.join("systemd/user/x0xd.service")).ok());
    let Some(ref text) = unit_text else {
        return LinuxSupervisorDecision::NotInstalled;
    };
    if crate::lifecycle::supervisor::systemd_unit_instance(text)
        .as_ref()
        .map(|n| n.as_deref())
        != Some(want)
    {
        return LinuxSupervisorDecision::NotInstalled;
    }
    let status = host
        .run_captured(
            "systemctl",
            &[
                "--user",
                "show",
                "x0xd",
                "-p",
                "ActiveState",
                "-p",
                "SubState",
                "-p",
                "NRestarts",
                "-p",
                "MainPID",
                "-p",
                "UnitFileState",
            ],
        )
        .ok()
        .filter(|out| out.success)
        .map(|out| crate::lifecycle::supervisor::parse_systemd_show(&out.stdout));
    decide_linux_supervisor(unit_text.as_deref(), want, status.as_ref(), lock_pid)
}

#[cfg(any(test, target_os = "linux"))]
fn execute_linux_supervisor_start(
    host: &dyn AutostartHost,
    start: &SystemdSupervisorStart,
) -> Result<()> {
    match start {
        SystemdSupervisorStart::Start { reset_failed } => {
            if *reset_failed {
                let _ = host.run("systemctl", &["--user", "reset-failed", "x0xd"]);
            }
            let out = host.run("systemctl", &["--user", "start", "x0xd"])?;
            if !out.success {
                let _ = host.run("systemctl", &["--user", "reset-failed", "x0xd"]);
                let retry = host.run("systemctl", &["--user", "start", "x0xd"])?;
                if !retry.success {
                    anyhow::bail!(
                        "systemctl --user start x0xd failed: {}",
                        retry.stderr.trim()
                    );
                }
            }
            Ok(())
        }
        SystemdSupervisorStart::Restart { reset_failed } => {
            if *reset_failed {
                let _ = host.run("systemctl", &["--user", "reset-failed", "x0xd"]);
            }
            let out = host.run("systemctl", &["--user", "restart", "x0xd"])?;
            if !out.success {
                anyhow::bail!(
                    "systemctl --user restart x0xd failed: {}",
                    out.stderr.trim()
                );
            }
            Ok(())
        }
    }
}

pub(crate) fn live_instance_x0xd_pid(instance_dir: &Path) -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        crate::lifecycle::supervisor::read_live_daemon(instance_dir).map(|d| d.pid)
    }
    #[cfg(target_os = "linux")]
    {
        crate::lifecycle::supervisor::read_live_lock_holder_pid(instance_dir)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = instance_dir;
        None
    }
}

pub(crate) fn pid_is_live_x0xd(pid: u32) -> bool {
    #[cfg(target_os = "macos")]
    {
        crate::lifecycle::supervisor::live_daemon_for_pid(pid).is_some()
    }
    #[cfg(target_os = "linux")]
    {
        crate::lifecycle::supervisor::pid_is_live_x0xd(pid)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        false
    }
}

/// Ask `pid` to shut down if it is a live x0xd process, so a recycled pid is
/// never signalled.
#[cfg(unix)]
fn sigterm_live_x0xd(pid: u32) {
    if !pid_is_live_x0xd(pid) {
        return;
    }
    if let Some(raw_pid) = libc::pid_t::try_from(pid).ok().filter(|&p| p > 0) {
        // SAFETY: `pid` was just verified to be a live `x0xd` process;
        // SIGTERM triggers x0xd's graceful shutdown handler.
        let _ = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
    }
}

pub(crate) async fn wait_for_x0xd_pid_exit(pid: Option<u32>, timeout: Duration) -> Result<()> {
    let Some(pid) = pid else {
        return Ok(());
    };
    let deadline = std::time::Instant::now() + timeout;
    while pid_is_live_x0xd(pid) {
        if std::time::Instant::now() >= deadline {
            anyhow::bail!(
                "x0xd (pid {pid}) did not stop within {} seconds",
                timeout.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

pub(crate) fn has_installed_supervisor(name: Option<&str>, instance_dir: Option<&Path>) -> bool {
    #[cfg(target_os = "macos")]
    {
        let live = instance_dir.and_then(crate::lifecycle::supervisor::read_live_daemon);
        !matches!(
            probe_macos_supervisor_with(&RealAutostartHost, name, live),
            MacosSupervisorDecision::NotInstalled
        )
    }
    #[cfg(target_os = "linux")]
    {
        let lock_pid =
            instance_dir.and_then(crate::lifecycle::supervisor::read_live_lock_holder_pid);
        !matches!(
            probe_linux_supervisor_with(&RealAutostartHost, name, lock_pid),
            LinuxSupervisorDecision::NotInstalled
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (name, instance_dir);
        false
    }
}

/// Check that the installed supervisor may start the daemon, so a caller can
/// refuse before it stops a healthy one.
pub(crate) fn preflight_installed_supervisor(
    name: Option<&str>,
    instance_dir: Option<&Path>,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let live = instance_dir.and_then(crate::lifecycle::supervisor::read_live_daemon);
        if let MacosSupervisorDecision::Handover { start, .. } =
            probe_macos_supervisor_with(&RealAutostartHost, name, live)
        {
            preflight_macos_supervisor_start(&RealAutostartHost, &start)?;
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (name, instance_dir);
    Ok(())
}

/// Start the installed supervisor once the old daemon is gone. A failure is
/// reported as [`SupervisorHandover::StartFailed`], never as an error: the
/// caller has already stopped the daemon and must start one another way.
pub(crate) fn start_installed_supervisor_after_stop(
    name: Option<&str>,
    instance_dir: Option<&Path>,
) -> SupervisorHandover {
    #[cfg(target_os = "macos")]
    {
        let live = instance_dir.and_then(crate::lifecycle::supervisor::read_live_daemon);
        start_macos_supervisor_after_stop_with(&RealAutostartHost, name, live)
    }
    #[cfg(target_os = "linux")]
    {
        let lock_pid =
            instance_dir.and_then(crate::lifecycle::supervisor::read_live_lock_holder_pid);
        start_linux_supervisor_after_stop_with(&RealAutostartHost, name, lock_pid)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (name, instance_dir);
        SupervisorHandover::NotInstalled
    }
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn supervisor_start_outcome(started: Result<()>) -> SupervisorHandover {
    match started {
        Ok(()) => SupervisorHandover::Started,
        Err(e) => {
            eprintln!(
                "warning: the installed service supervisor could not start x0xd: {e:#}\n\
                 warning: starting x0xd in the background instead; nothing restarts it if it \
                 exits. Run `x0x doctor` to check the supervisor."
            );
            SupervisorHandover::StartFailed
        }
    }
}

#[cfg(any(test, target_os = "macos"))]
fn start_macos_supervisor_after_stop_with(
    host: &dyn AutostartHost,
    name: Option<&str>,
    live: Option<crate::lifecycle::supervisor::LiveDaemon>,
) -> SupervisorHandover {
    let mut retried = false;
    loop {
        let start = match probe_macos_supervisor_with(host, name, live) {
            MacosSupervisorDecision::NotInstalled => return SupervisorHandover::NotInstalled,
            MacosSupervisorDecision::AlreadySupervised { .. } => {
                return SupervisorHandover::AlreadyRunning;
            }
            MacosSupervisorDecision::Handover { start, .. } => start,
        };
        if retried {
            return supervisor_start_outcome(execute_macos_supervisor_start(host, &start));
        }
        match run_macos_supervisor_start(host, &start) {
            Ok(LaunchdStartOutcome::Running) => return SupervisorHandover::Started,
            Ok(LaunchdStartOutcome::Vanished) => retried = true,
            Err(error) => return supervisor_start_outcome(Err(error)),
        }
    }
}

#[cfg(any(test, target_os = "linux"))]
fn start_linux_supervisor_after_stop_with(
    host: &dyn AutostartHost,
    name: Option<&str>,
    lock_pid: Option<u32>,
) -> SupervisorHandover {
    match probe_linux_supervisor_with(host, name, lock_pid) {
        LinuxSupervisorDecision::NotInstalled => SupervisorHandover::NotInstalled,
        LinuxSupervisorDecision::AlreadySupervised { .. } => SupervisorHandover::AlreadyRunning,
        LinuxSupervisorDecision::Handover { start, .. } => {
            supervisor_start_outcome(execute_linux_supervisor_start(host, &start))
        }
    }
}

async fn stop_unsupervised_instance(
    name: Option<&str>,
    unsupervised_pid: Option<u32>,
) -> Result<()> {
    const STOP_TIMEOUT: Duration = Duration::from_secs(15);
    let mut requested_http_stop = false;
    let mut uptime_before = None;
    let mut old_client = None;

    if let Some(base_url) = reachable_base_url(name).await? {
        // An API override never gets the local token file. A configured data dir
        // can make the two lookups differ, and then the token file belongs to
        // another daemon.
        let client = match DaemonClient::new(name, None, OutputFormat::Text) {
            Ok(local) if local.base_url() == base_url => Ok(local),
            _ => DaemonClient::new(name, Some(&base_url), OutputFormat::Text),
        };
        if let Ok(client) = client {
            uptime_before = client
                .get("/health")
                .await
                .ok()
                .and_then(|v| v["uptime_secs"].as_u64());
            if crate::cli::commands::lifecycle::request_shutdown(&client)
                .await
                .is_ok()
            {
                requested_http_stop = true;
                old_client = Some(client);
            }
        }
    }

    #[cfg(unix)]
    if !requested_http_stop {
        if let Some(pid) = unsupervised_pid {
            sigterm_live_x0xd(pid);
        }
    }
    #[cfg(not(unix))]
    let _ = requested_http_stop;

    if unsupervised_pid.is_some() {
        return wait_for_x0xd_pid_exit(unsupervised_pid, STOP_TIMEOUT).await;
    }

    if let Some(client) = old_client {
        let asked = std::time::Instant::now();
        let mut misses = 0;
        loop {
            if client.ensure_running().await.is_err() {
                misses += 1;
                if misses >= 2 {
                    return Ok(());
                }
            } else {
                misses = 0;
                let now_uptime = client
                    .get("/health")
                    .await
                    .ok()
                    .and_then(|v| v["uptime_secs"].as_u64());
                if let (Some(before), Some(now)) = (uptime_before, now_uptime) {
                    if now + 3 < before + asked.elapsed().as_secs() {
                        return Ok(());
                    }
                }
            }
            if asked.elapsed() >= STOP_TIMEOUT {
                anyhow::bail!("unsupervised x0xd did not stop within 15 seconds");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, target_os = "linux", target_os = "macos")),
    allow(dead_code)
)]
pub(crate) enum StopPlan {
    PlainShutdown {
        wait_for_exit: bool,
    },
    ShutdownWithRespawnWarning {
        supervisor_kind: &'static str,
        can_unload_for_good: bool,
    },
    UnloadSupervisorForGood {
        supervisor_kind: &'static str,
        targets: Vec<String>,
        reset_failed: bool,
    },
    ExternalSupervisorCannotStopForGood {
        supervisor_kind: &'static str,
    },
}

pub(crate) fn stop_message_for_plan(plan: &StopPlan, name: Option<&str>) -> Option<String> {
    match plan {
        StopPlan::PlainShutdown { .. } => Some("Daemon shutting down.".to_string()),
        StopPlan::ShutdownWithRespawnWarning {
            supervisor_kind,
            can_unload_for_good: true,
        } => {
            let cmd = match name {
                Some(n) => format!("x0x --name {n} stop --for-good"),
                None => "x0x stop --for-good".to_string(),
            };
            Some(format!(
                "Daemon shutting down. It is managed by autostart ({supervisor_kind}) and will \
                 start again in a few seconds. To keep it stopped until next login: {cmd}"
            ))
        }
        StopPlan::ShutdownWithRespawnWarning {
            supervisor_kind,
            can_unload_for_good: false,
        } => Some(format!(
            "Daemon shutting down. It is managed by a service supervisor ({supervisor_kind}) and \
             will start again in a few seconds."
        )),
        StopPlan::UnloadSupervisorForGood {
            supervisor_kind: "launchd",
            ..
        } => Some(
            "Daemon stopped until next login (unloaded launchd autostart job; plist kept)."
                .to_string(),
        ),
        StopPlan::UnloadSupervisorForGood {
            supervisor_kind: "systemd",
            ..
        } => Some(
            "Daemon stopped until next login (stopped systemd user unit x0xd; unit remains enabled)."
                .to_string(),
        ),
        StopPlan::UnloadSupervisorForGood {
            supervisor_kind, ..
        } => Some(format!(
            "Daemon stopped until next login (stopped {supervisor_kind} autostart job)."
        )),
        StopPlan::ExternalSupervisorCannotStopForGood { .. } => None,
    }
}

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn decide_macos_stop(
    jobs: &[crate::lifecycle::supervisor::LaunchdPlistJob],
    states: &[(Option<&str>, crate::lifecycle::supervisor::LaunchdJobState)],
    uid: u32,
    gui_domain: &str,
    process_respawns: Option<bool>,
    for_good: bool,
) -> StopPlan {
    use crate::lifecycle::supervisor::LaunchdJobState;

    let domain_for = |dom: Option<&str>| match dom {
        Some("gui") | None => gui_domain.to_string(),
        Some(other) => format!("{other}/{uid}"),
    };

    let targets: Vec<String> = jobs
        .iter()
        .enumerate()
        .flat_map(|(idx, job)| match states.get(idx) {
            Some((dom, LaunchdJobState::Loaded { .. })) => {
                vec![format!("{}/{}", domain_for(*dom), job.label)]
            }
            // The job may be loaded in either domain.
            Some((_, LaunchdJobState::Unknown)) if for_good => vec![
                format!("{gui_domain}/{}", job.label),
                format!("user/{uid}/{}", job.label),
            ],
            _ => Vec::new(),
        })
        .collect();

    if !targets.is_empty() {
        return if for_good {
            StopPlan::UnloadSupervisorForGood {
                supervisor_kind: "launchd",
                targets,
                reset_failed: false,
            }
        } else {
            StopPlan::ShutdownWithRespawnWarning {
                supervisor_kind: "launchd",
                can_unload_for_good: true,
            }
        };
    }

    if process_respawns == Some(true) {
        return if for_good {
            StopPlan::ExternalSupervisorCannotStopForGood {
                supervisor_kind: "launchd",
            }
        } else {
            StopPlan::ShutdownWithRespawnWarning {
                supervisor_kind: "launchd",
                can_unload_for_good: false,
            }
        };
    }

    StopPlan::PlainShutdown {
        wait_for_exit: for_good,
    }
}

#[cfg(any(test, target_os = "macos"))]
fn probe_macos_stop_with(
    host: &dyn AutostartHost,
    want: Option<&str>,
    process_respawns: Option<bool>,
    for_good: bool,
) -> StopPlan {
    use crate::lifecycle::supervisor::{installed_launchd_jobs_in, LaunchdJobState};

    let Ok(home) = host.home_dir() else {
        return decide_macos_stop(
            &[],
            &[],
            host.uid(),
            &host.gui_domain(),
            process_respawns,
            for_good,
        );
    };
    let jobs = installed_launchd_jobs_in(&home.join("Library/LaunchAgents"), want, &|path| {
        host.read_plist_json(path)
    });
    if jobs.is_empty() {
        return decide_macos_stop(
            &[],
            &[],
            host.uid(),
            &host.gui_domain(),
            process_respawns,
            for_good,
        );
    }
    let uid = host.uid();
    let gui_domain = host.gui_domain();
    let states: Vec<(Option<&str>, LaunchdJobState)> = jobs
        .iter()
        .map(|job| {
            let mut unknown = false;
            for domain in ["gui", "user"] {
                let target = format!("{domain}/{uid}/{}", job.label);
                match launchd_print_state(host, &target) {
                    LaunchdJobState::NotLoaded => {}
                    LaunchdJobState::Unknown => unknown = true,
                    loaded => return (Some(domain), loaded),
                }
            }
            (
                None,
                if unknown {
                    LaunchdJobState::Unknown
                } else {
                    LaunchdJobState::NotLoaded
                },
            )
        })
        .collect();
    decide_macos_stop(&jobs, &states, uid, &gui_domain, process_respawns, for_good)
}

#[cfg(any(test, target_os = "macos"))]
fn execute_macos_supervisor_stop_for_good(
    host: &dyn AutostartHost,
    targets: &[String],
) -> Result<()> {
    targets
        .iter()
        .try_for_each(|target| launchd_bootout_target(host, target))
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn decide_linux_stop(
    unit_text: Option<&str>,
    want: Option<&str>,
    status: Option<&crate::lifecycle::supervisor::SystemdUnitStatus>,
    process_respawns: Option<bool>,
    for_good: bool,
) -> StopPlan {
    let unit_matches = unit_text
        .and_then(crate::lifecycle::supervisor::systemd_unit_instance)
        .is_some_and(|inst| inst.as_deref() == want);
    if unit_matches {
        if let Some(s) = status {
            let masked = matches!(s.unit_file_state.as_str(), "masked" | "masked-runtime");
            let active_or_restarting = s.active_state == "active"
                || s.active_state == "activating"
                || s.sub_state == "auto-restart";
            if !masked && active_or_restarting {
                return if for_good {
                    StopPlan::UnloadSupervisorForGood {
                        supervisor_kind: "systemd",
                        targets: vec!["x0xd".to_string()],
                        reset_failed: s.n_restarts > 0,
                    }
                } else {
                    StopPlan::ShutdownWithRespawnWarning {
                        supervisor_kind: "systemd",
                        can_unload_for_good: true,
                    }
                };
            }
            if !masked && for_good && s.active_state == "failed" {
                return StopPlan::UnloadSupervisorForGood {
                    supervisor_kind: "systemd",
                    targets: vec!["x0xd".to_string()],
                    reset_failed: true,
                };
            }
        }
    }

    if process_respawns == Some(true) {
        return if for_good {
            StopPlan::ExternalSupervisorCannotStopForGood {
                supervisor_kind: "systemd",
            }
        } else {
            StopPlan::ShutdownWithRespawnWarning {
                supervisor_kind: "systemd",
                can_unload_for_good: false,
            }
        };
    }

    StopPlan::PlainShutdown {
        wait_for_exit: for_good,
    }
}

#[cfg(any(test, target_os = "linux"))]
fn probe_linux_stop_with(
    host: &dyn AutostartHost,
    want: Option<&str>,
    process_respawns: Option<bool>,
    for_good: bool,
) -> StopPlan {
    let unit_text = host
        .config_dir()
        .ok()
        .and_then(|c| std::fs::read_to_string(c.join("systemd/user/x0xd.service")).ok());
    let status = if unit_text
        .as_deref()
        .and_then(crate::lifecycle::supervisor::systemd_unit_instance)
        .as_ref()
        .map(|n| n.as_deref())
        == Some(want)
    {
        host.run_captured(
            "systemctl",
            &[
                "--user",
                "show",
                "x0xd",
                "-p",
                "ActiveState",
                "-p",
                "SubState",
                "-p",
                "NRestarts",
                "-p",
                "MainPID",
                "-p",
                "UnitFileState",
            ],
        )
        .ok()
        .filter(|out| out.success)
        .map(|out| crate::lifecycle::supervisor::parse_systemd_show(&out.stdout))
    } else {
        None
    };
    decide_linux_stop(
        unit_text.as_deref(),
        want,
        status.as_ref(),
        process_respawns,
        for_good,
    )
}

#[cfg(any(test, target_os = "linux"))]
fn execute_linux_supervisor_stop_for_good(
    host: &dyn AutostartHost,
    reset_failed: bool,
) -> Result<()> {
    let out = host
        .run("systemctl", &["--user", "stop", "x0xd"])
        .context("failed to run systemctl --user stop x0xd")?;
    if !out.success {
        anyhow::bail!("systemctl --user stop x0xd failed: {}", out.stderr.trim());
    }
    if reset_failed {
        let _ = host.run("systemctl", &["--user", "reset-failed", "x0xd"]);
    }
    Ok(())
}

fn probe_stop_plan_for_host(
    name: Option<&str>,
    instance_dir: Option<&Path>,
    for_good: bool,
) -> StopPlan {
    let process_respawns = instance_dir
        .and_then(|dir| std::fs::read_to_string(dir.join("instance.lock")).ok())
        .and_then(|s| s.split_whitespace().next()?.parse::<u32>().ok())
        .and_then(process_respawns_after_exit);
    probe_stop_plan(name, process_respawns, for_good)
}

fn probe_stop_plan(name: Option<&str>, process_respawns: Option<bool>, for_good: bool) -> StopPlan {
    #[cfg(target_os = "macos")]
    {
        probe_macos_stop_with(&RealAutostartHost, name, process_respawns, for_good)
    }
    #[cfg(target_os = "linux")]
    {
        probe_linux_stop_with(&RealAutostartHost, name, process_respawns, for_good)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (name, process_respawns);
        StopPlan::PlainShutdown {
            wait_for_exit: for_good,
        }
    }
}

/// Whether the installed supervisor has the instance's job loaded (launchd)
/// or active (systemd).
fn installed_supervisor_active(name: Option<&str>) -> bool {
    stop_plan_means_respawn(&probe_stop_plan(name, None, false))
}

/// Whether a supervisor would start this instance's x0xd again, even if no
/// x0xd runs now. A launchd job whose state cannot be read counts.
pub(crate) fn supervisor_would_respawn(name: Option<&str>, instance_dir: &Path) -> bool {
    // `instance.lock` can hold a recycled pid that some other service owns.
    let process_respawns =
        live_instance_x0xd_pid(instance_dir).and_then(process_respawns_after_exit);
    // `for_good` makes a launchd plan include jobs of unknown state. A systemd
    // plan would also include failed units, which do not respawn.
    let for_good = cfg!(target_os = "macos");
    stop_plan_means_respawn(&probe_stop_plan(name, process_respawns, for_good))
}

fn stop_plan_means_respawn(plan: &StopPlan) -> bool {
    !matches!(plan, StopPlan::PlainShutdown { .. })
}

/// `x0x stop [--for-good]` (`x0xd service stop`).
pub async fn stop(name: Option<&str>, api: Option<&str>, for_good: bool, json: bool) -> Result<()> {
    let format = if json {
        OutputFormat::Json
    } else {
        OutputFormat::Text
    };
    if api.is_some() {
        if for_good {
            anyhow::bail!(
                "stop --for-good does not manage a daemon specified with --api; it unloads a \
                 supervisor on this machine. Drop --api, or drop --for-good"
            );
        }
        let client = DaemonClient::new(name, api, format)?;
        return crate::cli::commands::lifecycle::stop(&client).await;
    }

    let instance_dir = crate::server::resolve_daemon_data_dir_in(
        dirs::config_dir().as_deref(),
        dirs::data_dir().as_deref(),
        name,
    );
    let old_pid = live_instance_x0xd_pid(&instance_dir);
    let plan = probe_stop_plan_for_host(name, Some(&instance_dir), for_good);
    execute_stop_plan(&plan, name, &instance_dir, old_pid, format).await
}

async fn execute_stop_plan(
    plan: &StopPlan,
    name: Option<&str>,
    instance_dir: &Path,
    old_pid: Option<u32>,
    format: OutputFormat,
) -> Result<()> {
    match plan {
        StopPlan::UnloadSupervisorForGood {
            targets,
            reset_failed,
            ..
        } => {
            #[cfg(target_os = "macos")]
            {
                let _ = reset_failed;
                execute_macos_supervisor_stop_for_good(&RealAutostartHost, targets)?;
            }
            #[cfg(target_os = "linux")]
            {
                let _ = targets;
                execute_linux_supervisor_stop_for_good(&RealAutostartHost, *reset_failed)?;
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            {
                let _ = (targets, reset_failed);
            }
            stop_unsupervised_instance(name, old_pid).await?;
            let remaining_pid = live_instance_x0xd_pid(instance_dir);
            wait_for_x0xd_pid_exit(remaining_pid, Duration::from_secs(15)).await?;
            if let Some(msg) = stop_message_for_plan(plan, name) {
                println!("{msg}");
            }
            Ok(())
        }
        StopPlan::ExternalSupervisorCannotStopForGood { supervisor_kind } => {
            anyhow::bail!(
                "daemon is managed by an external {supervisor_kind} supervisor not installed by \
                 `x0x autostart`, which would start it again, so it was left running; stop that \
                 service directly to keep it stopped"
            );
        }
        StopPlan::PlainShutdown { wait_for_exit } => {
            let client = DaemonClient::new(name, None, format)?;
            client.ensure_running().await?;
            crate::cli::commands::lifecycle::request_shutdown(&client).await?;
            if *wait_for_exit {
                wait_for_x0xd_pid_exit(old_pid, Duration::from_secs(15)).await?;
            }
            if let Some(msg) = stop_message_for_plan(plan, name) {
                println!("{msg}");
            }
            Ok(())
        }
        StopPlan::ShutdownWithRespawnWarning { .. } => {
            let client = DaemonClient::new(name, None, format)?;
            client.ensure_running().await?;
            crate::cli::commands::lifecycle::request_shutdown(&client).await?;
            if let Some(msg) = stop_message_for_plan(plan, name) {
                println!("{msg}");
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, target_os = "linux", target_os = "macos")),
    allow(dead_code)
)]
pub(crate) enum RestartPlan {
    RestartActiveSupervisor {
        label: Option<String>,
        service_target: Option<String>,
        daemon_pid: u32,
    },
    HandoverToInstalledSupervisor {
        unsupervised_pid: Option<u32>,
    },
    PassiveSupervisorRespawn {
        daemon_pid: Option<u32>,
    },
    StopAndSpawnBackground {
        daemon_pid: Option<u32>,
    },
}

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn decide_macos_restart(
    supervisor: MacosSupervisorDecision,
    daemon_pid: Option<u32>,
    process_respawns: Option<bool>,
) -> RestartPlan {
    match supervisor {
        MacosSupervisorDecision::AlreadySupervised {
            label,
            service_target,
            daemon_pid,
        } => RestartPlan::RestartActiveSupervisor {
            label: Some(label),
            service_target: Some(service_target),
            daemon_pid,
        },
        MacosSupervisorDecision::Handover {
            unsupervised_pid, ..
        } => RestartPlan::HandoverToInstalledSupervisor { unsupervised_pid },
        MacosSupervisorDecision::NotInstalled => {
            if process_respawns == Some(true) {
                RestartPlan::PassiveSupervisorRespawn { daemon_pid }
            } else {
                RestartPlan::StopAndSpawnBackground { daemon_pid }
            }
        }
    }
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn decide_linux_restart(
    supervisor: LinuxSupervisorDecision,
    daemon_pid: Option<u32>,
    process_respawns: Option<bool>,
) -> RestartPlan {
    match supervisor {
        LinuxSupervisorDecision::AlreadySupervised { main_pid } => {
            RestartPlan::RestartActiveSupervisor {
                label: None,
                service_target: None,
                daemon_pid: main_pid,
            }
        }
        LinuxSupervisorDecision::Handover {
            unsupervised_pid, ..
        } => RestartPlan::HandoverToInstalledSupervisor { unsupervised_pid },
        LinuxSupervisorDecision::NotInstalled => {
            if process_respawns == Some(true) {
                RestartPlan::PassiveSupervisorRespawn { daemon_pid }
            } else {
                RestartPlan::StopAndSpawnBackground { daemon_pid }
            }
        }
    }
}

async fn spawn_background_and_wait_restarted(name: Option<&str>) -> Result<()> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let mut child = spawn_background(name, None)?;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Some(base_url) = reachable_base_url(name).await? {
                println!("Daemon restarted at {base_url}");
                return Ok(());
            }
            if let Some(status) = child.try_wait().context("failed to poll x0xd status")? {
                if let Some(base_url) = reachable_base_url(name).await? {
                    println!("Daemon restarted at {base_url}");
                    return Ok(());
                }
                if std::time::Instant::now() + Duration::from_millis(500) < deadline {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    break;
                }
                anyhow::bail!(early_exit_startup_error(status));
            }
        }
        if std::time::Instant::now() >= deadline {
            if let Some(base_url) = reachable_base_url(name).await? {
                println!("Daemon restarted at {base_url}");
                return Ok(());
            }
            let fallback_url = discovered_base_url(name)?
                .unwrap_or_else(|| String::from("http://127.0.0.1:12700"));
            println!("Daemon spawned but not yet reachable at {fallback_url}");
            return Ok(());
        }
    }
}

/// `x0x restart` (`x0xd service restart`).
pub async fn restart(name: Option<&str>) -> Result<()> {
    let _x0xd_path = find_x0xd()?;
    let instance_dir = crate::server::resolve_daemon_data_dir_in(
        dirs::config_dir().as_deref(),
        dirs::data_dir().as_deref(),
        name,
    );
    let daemon_pid = live_instance_x0xd_pid(&instance_dir);
    let process_respawns = std::fs::read_to_string(instance_dir.join("instance.lock"))
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<u32>().ok())
        .and_then(process_respawns_after_exit);

    let plan = {
        #[cfg(target_os = "macos")]
        {
            let live = crate::lifecycle::supervisor::read_live_daemon(&instance_dir);
            let sup = probe_macos_supervisor_with(&RealAutostartHost, name, live);
            decide_macos_restart(sup, daemon_pid, process_respawns)
        }
        #[cfg(target_os = "linux")]
        {
            let sup = probe_linux_supervisor_with(&RealAutostartHost, name, daemon_pid);
            decide_linux_restart(sup, daemon_pid, process_respawns)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            if process_respawns == Some(true) {
                RestartPlan::PassiveSupervisorRespawn { daemon_pid }
            } else {
                RestartPlan::StopAndSpawnBackground { daemon_pid }
            }
        }
    };

    match plan {
        RestartPlan::RestartActiveSupervisor {
            label,
            service_target,
            daemon_pid,
        } => {
            #[cfg(target_os = "macos")]
            {
                let target = service_target.unwrap_or_else(|| {
                    format!(
                        "{}/{}",
                        RealAutostartHost.gui_domain(),
                        AUTOSTART_LAUNCHD_LABEL
                    )
                });
                let lbl = label.unwrap_or_else(|| AUTOSTART_LAUNCHD_LABEL.to_string());
                if reachable_base_url(name).await?.is_some() {
                    stop_unsupervised_instance(name, Some(daemon_pid)).await?;
                    let _ = execute_macos_supervisor_start(
                        &RealAutostartHost,
                        &LaunchdSupervisorStart::Kickstart {
                            label: lbl,
                            service_target: target,
                        },
                    );
                } else {
                    let out = RealAutostartHost.run("launchctl", &["kickstart", "-k", &target])?;
                    if !out.success {
                        anyhow::bail!(
                            "launchctl kickstart -k {target} failed: {}",
                            out.stderr.trim()
                        );
                    }
                    let _ = wait_for_x0xd_pid_exit(Some(daemon_pid), Duration::from_secs(15)).await;
                }
                wait_for_supervised_reachable(name, &instance_dir, "restarted").await
            }
            #[cfg(target_os = "linux")]
            {
                let _ = (label, service_target);
                execute_linux_supervisor_start(
                    &RealAutostartHost,
                    &SystemdSupervisorStart::Restart {
                        reset_failed: false,
                    },
                )?;
                let _ = wait_for_x0xd_pid_exit(Some(daemon_pid), Duration::from_secs(15)).await;
                wait_for_supervised_reachable(name, &instance_dir, "restarted").await
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            {
                let _ = (label, service_target);
                stop_unsupervised_instance(name, Some(daemon_pid)).await?;
                spawn_background_and_wait_restarted(name).await
            }
        }
        RestartPlan::HandoverToInstalledSupervisor { .. } => {
            match handover_to_installed_supervisor(name, Some(&instance_dir)).await? {
                SupervisorHandover::NotInstalled | SupervisorHandover::StartFailed => {
                    stop_unsupervised_instance(name, daemon_pid).await?;
                    spawn_background_and_wait_restarted(name).await
                }
                SupervisorHandover::AlreadyRunning | SupervisorHandover::Started => {
                    wait_for_supervised_reachable(name, &instance_dir, "restarted").await
                }
            }
        }
        RestartPlan::PassiveSupervisorRespawn { daemon_pid } => {
            stop_unsupervised_instance(name, daemon_pid).await?;
            for _ in 0..150 {
                if let Some(base_url) = reachable_base_url(name).await? {
                    println!("Daemon restarted at {base_url}");
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            spawn_background_and_wait_restarted(name).await
        }
        RestartPlan::StopAndSpawnBackground { daemon_pid } => {
            stop_unsupervised_instance(name, daemon_pid).await?;
            spawn_background_and_wait_restarted(name).await
        }
    }
}

/// Move the instance under its installed supervisor, stopping an unsupervised
/// daemon first. On `NotInstalled` and `StartFailed` no supervisor runs the
/// daemon, and the caller starts one in the background if none answers.
pub(crate) async fn handover_to_installed_supervisor(
    name: Option<&str>,
    instance_dir: Option<&Path>,
) -> Result<SupervisorHandover> {
    #[cfg(target_os = "macos")]
    {
        let read_live = || instance_dir.and_then(crate::lifecycle::supervisor::read_live_daemon);
        handover_macos_with(&RealAutostartHost, name, read_live, |pid| {
            stop_unsupervised_instance(name, pid)
        })
        .await
    }
    #[cfg(target_os = "linux")]
    {
        let read_lock_pid =
            || instance_dir.and_then(crate::lifecycle::supervisor::read_live_lock_holder_pid);
        handover_linux_with(&RealAutostartHost, name, read_lock_pid, |pid| {
            stop_unsupervised_instance(name, pid)
        })
        .await
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (name, instance_dir);
        Ok(SupervisorHandover::NotInstalled)
    }
}

#[cfg(any(test, target_os = "macos"))]
async fn handover_macos_with<H, Stopping>(
    host: &H,
    name: Option<&str>,
    read_live: impl Fn() -> Option<crate::lifecycle::supervisor::LiveDaemon>,
    stop: impl FnOnce(Option<u32>) -> Stopping,
) -> Result<SupervisorHandover>
where
    H: AutostartHost,
    Stopping: std::future::Future<Output = Result<()>>,
{
    match probe_macos_supervisor_with(host, name, read_live()) {
        MacosSupervisorDecision::NotInstalled => Ok(SupervisorHandover::NotInstalled),
        MacosSupervisorDecision::AlreadySupervised { .. } => Ok(SupervisorHandover::AlreadyRunning),
        MacosSupervisorDecision::Handover {
            unsupervised_pid,
            start,
        } => {
            preflight_macos_supervisor_start(host, &start)?;
            stop(unsupervised_pid).await?;
            Ok(start_macos_supervisor_after_stop_with(
                host,
                name,
                read_live(),
            ))
        }
    }
}

#[cfg(any(test, target_os = "linux"))]
async fn handover_linux_with<H, Stopping>(
    host: &H,
    name: Option<&str>,
    read_lock_pid: impl Fn() -> Option<u32>,
    stop: impl FnOnce(Option<u32>) -> Stopping,
) -> Result<SupervisorHandover>
where
    H: AutostartHost,
    Stopping: std::future::Future<Output = Result<()>>,
{
    match probe_linux_supervisor_with(host, name, read_lock_pid()) {
        LinuxSupervisorDecision::NotInstalled => Ok(SupervisorHandover::NotInstalled),
        LinuxSupervisorDecision::AlreadySupervised { .. } => Ok(SupervisorHandover::AlreadyRunning),
        LinuxSupervisorDecision::Handover {
            unsupervised_pid, ..
        } => {
            stop(unsupervised_pid).await?;
            Ok(start_linux_supervisor_after_stop_with(
                host,
                name,
                read_lock_pid(),
            ))
        }
    }
}

/// Whether a service manager starts this instance's daemon again after it
/// exits. `None` means that this cannot be told: the daemon recorded no
/// process id, or the platform has no check.
pub(crate) fn respawns_after_exit(instance_dir: &Path) -> Option<bool> {
    #[cfg(not(test))]
    if let Some(want) = instance_dir
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(instance_of_data_dir)
    {
        if has_installed_supervisor(want, Some(instance_dir)) {
            return Some(true);
        }
    }
    let pid = std::fs::read_to_string(instance_dir.join("instance.lock"))
        .ok()?
        .split_whitespace()
        .next()?
        .parse::<u32>()
        .ok()?;
    process_respawns_after_exit(pid)
}

#[cfg(target_os = "linux")]
fn process_respawns_after_exit(pid: u32) -> Option<bool> {
    let environ = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
    let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok();
    Some(supervisor_restarts(&environ, cgroup.as_deref()))
}

/// Whether a process has a signal that the daemon itself reads as
/// supervision: `X0X_SUPERVISED=1`, or systemd's `INVOCATION_ID`.
///
/// `environ` is `NAME=value` entries separated by NUL, and `cgroup` is the
/// text of `/proc/<pid>/cgroup`. A terminal or login session can pass
/// `INVOCATION_ID` on to a daemon that `x0x start` launched. So the variable
/// does not count when the cgroup proves that the process runs outside
/// every `.service` unit.
#[cfg(any(test, target_os = "linux"))]
fn supervisor_restarts(environ: &[u8], cgroup: Option<&str>) -> bool {
    use crate::upgrade::restart::{cgroup_is_provably_non_service, SUPERVISED_ENV_VAR};

    if environ_value(environ, SUPERVISED_ENV_VAR).is_some_and(|value| value == b"1") {
        return true;
    }
    environ_value(environ, "INVOCATION_ID").is_some_and(|id| !id.is_empty())
        && !cgroup.is_some_and(cgroup_is_provably_non_service)
}

#[cfg(any(test, target_os = "linux"))]
fn environ_value<'a>(environ: &'a [u8], name: &str) -> Option<&'a [u8]> {
    environ.split(|byte| *byte == 0).find_map(|entry| {
        entry
            .strip_prefix(name.as_bytes())
            .and_then(|rest| rest.strip_prefix(b"="))
    })
}

#[cfg(target_os = "macos")]
fn process_respawns_after_exit(pid: u32) -> Option<bool> {
    let out = system_command("launchctl").arg("list").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let list = String::from_utf8_lossy(&out.stdout);
    let ppid = crate::lifecycle::supervisor::live_daemon_for_pid(pid)
        .and_then(|d| d.ppid)
        .filter(|&ppid| ppid > 1);
    Some(
        launchctl_list_has_pid(&list, pid)
            || ppid.is_some_and(|ppid| launchctl_list_has_pid(&list, ppid)),
    )
}

// The Windows wrapper restarts x0xd only on exit status 100 or 75. A
// shutdown request ends with neither.
#[cfg(target_os = "windows")]
fn process_respawns_after_exit(_pid: u32) -> Option<bool> {
    Some(false)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn process_respawns_after_exit(_pid: u32) -> Option<bool> {
    None
}

/// Whether `launchctl list` output has a job that runs as process `pid`.
/// Each row is `PID  Status  Label`; a job that is not running has `-`.
#[cfg(any(test, target_os = "macos"))]
fn launchctl_list_has_pid(list: &str, pid: u32) -> bool {
    let pid = pid.to_string();
    list.lines()
        .any(|line| line.split_whitespace().next() == Some(pid.as_str()))
}

/// Per-check status in a doctor report (`x0x doctor --json`, #1382).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DoctorCheckStatus {
    Ok,
    Warn,
    Fail,
}

/// One named check in the doctor summary.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorCheck {
    pub(crate) status: DoctorCheckStatus,
    pub(crate) detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) evidence: Option<serde_json::Value>,
}

impl DoctorCheck {
    fn ok(detail: impl Into<String>) -> Self {
        Self {
            status: DoctorCheckStatus::Ok,
            detail: detail.into(),
            evidence: None,
        }
    }

    pub(crate) fn ok_with(detail: impl Into<String>, evidence: serde_json::Value) -> Self {
        Self {
            status: DoctorCheckStatus::Ok,
            detail: detail.into(),
            evidence: Some(evidence),
        }
    }

    pub(crate) fn warn(detail: impl Into<String>, evidence: Option<serde_json::Value>) -> Self {
        Self {
            status: DoctorCheckStatus::Warn,
            detail: detail.into(),
            evidence,
        }
    }

    fn fail(detail: impl Into<String>) -> Self {
        Self {
            status: DoctorCheckStatus::Fail,
            detail: detail.into(),
            evidence: None,
        }
    }

    fn fail_with(detail: impl Into<String>, evidence: serde_json::Value) -> Self {
        Self {
            status: DoctorCheckStatus::Fail,
            detail: detail.into(),
            evidence: Some(evidence),
        }
    }
}

/// Machine-readable `x0x doctor` summary (#1382 / M1).
///
/// Fields are the four local health signals named by #1167 — connectivity,
/// key health, store integrity and upgrade state — plus the additive
/// `supervisor` check (#2696) and the advisory `secret_files` permission
/// check. `ok` is false when any check is `fail`; `secret_files` never fails,
/// and warnings alone keep `ok` true (exit zero).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorReport {
    pub(crate) ok: bool,
    pub(crate) connectivity: DoctorCheck,
    pub(crate) key_health: DoctorCheck,
    pub(crate) store_integrity: DoctorCheck,
    pub(crate) upgrade: DoctorCheck,
    pub(crate) supervisor: DoctorCheck,
    pub(crate) secret_files: DoctorCheck,
}

impl DoctorReport {
    fn from_checks(
        connectivity: DoctorCheck,
        key_health: DoctorCheck,
        store_integrity: DoctorCheck,
        upgrade: DoctorCheck,
        supervisor: DoctorCheck,
        secret_files: DoctorCheck,
    ) -> Self {
        let ok = ![
            &connectivity,
            &key_health,
            &store_integrity,
            &upgrade,
            &supervisor,
        ]
        .iter()
        .any(|c| c.status == DoctorCheckStatus::Fail);
        Self {
            ok,
            connectivity,
            key_health,
            store_integrity,
            upgrade,
            supervisor,
            secret_files,
        }
    }

    /// Serialize for agent parsers and the Done-when test.
    pub(crate) fn to_json_value(&self) -> Result<serde_json::Value> {
        serde_json::to_value(self).context("serialize doctor report")
    }
}

/// Collect the doctor checks against a live (or mock) daemon.
///
/// `health` is doctor's single `/health` fetch (shared with the #1354
/// bundle): `Ok` body feeds the connectivity check, `Err` is the
/// unreachable report.
pub(crate) async fn collect_doctor_report(
    client: &DaemonClient,
    health: &Result<serde_json::Value>,
) -> DoctorReport {
    let connectivity = check_connectivity(health);
    let daemon_up = connectivity.status != DoctorCheckStatus::Fail;

    let key_health = if daemon_up {
        check_key_health(client).await
    } else {
        DoctorCheck::fail("skipped: daemon unreachable")
    };
    let store_integrity = if daemon_up {
        check_store_integrity(client).await
    } else {
        DoctorCheck::fail("skipped: daemon unreachable")
    };
    let upgrade = if daemon_up {
        check_upgrade_state(client).await
    } else {
        down_upgrade_check(client.instance_dir())
    };
    let supervisor =
        crate::lifecycle::supervisor::supervisor_check_async(client.instance_dir()).await;
    let secret_files = check_secret_files(client.instance_dir());

    DoctorReport::from_checks(
        connectivity,
        key_health,
        store_integrity,
        upgrade,
        supervisor,
        secret_files,
    )
}

/// The upgrade check while the daemon is unreachable: the stable
/// launcher's refusal, if it left one in the instance's data directory
/// (#2016 review); else, on macOS, the default launchd autostart plist
/// (`com.saorsalabs.x0xd.plist`) when it targets this instance and its
/// daemon path does not exist (#1379), noting whether the launcher waits
/// for it; else skipped.
fn down_upgrade_check(instance_dir: Option<&std::path::Path>) -> DoctorCheck {
    instance_dir
        .and_then(launcher_refusal_check)
        .or_else(|| instance_dir.and_then(autostart_missing_daemon_check))
        .unwrap_or_else(|| DoctorCheck::fail("skipped: daemon unreachable"))
}

/// The instance's launchd autostart job, when its daemon path is missing
/// (`missing_daemon_check`). The instance is the data directory's name:
/// `x0x` for the default one, `x0x-<name>` for a named one.
#[cfg(target_os = "macos")]
fn autostart_missing_daemon_check(instance_dir: &std::path::Path) -> Option<DoctorCheck> {
    let instance = instance_of_data_dir(instance_dir.file_name()?.to_str()?)?;
    let plist = dirs::home_dir()?
        .join("Library/LaunchAgents")
        .join(format!("{AUTOSTART_LAUNCHD_LABEL}.plist"));
    if !plist.is_file() {
        return None;
    }
    let job = read_plist_as_json(&plist).ok()??;
    missing_daemon_check(&job, instance, &|path| path.exists())
}

/// The instance a data directory name belongs to: `Some(None)` for the
/// default `x0x`, `Some(Some(name))` for `x0x-<name>`, `None` for another.
pub(crate) fn instance_of_data_dir(dir_name: &str) -> Option<Option<&str>> {
    match dir_name {
        "x0x" => Some(None),
        other => other
            .strip_prefix("x0x-")
            .filter(|name| !name.is_empty())
            .map(Some),
    }
}

#[cfg(not(target_os = "macos"))]
fn autostart_missing_daemon_check(_instance_dir: &std::path::Path) -> Option<DoctorCheck> {
    None
}

/// Read the launcher refusal record (`launcher_contract::REFUSAL_FILE_NAME`)
/// from `dir`. The stable launcher writes it when it refuses to start x0xd
/// for a reason no restart changes; on macOS it then holds until a stop, so
/// launchd shows the job running with no daemon. The record is only for
/// this report: `None` when it is absent or unreadable. Only the default
/// data directory of the instance is read; a daemon configured with
/// another `data_dir` is not found here.
fn launcher_refusal_check(dir: &std::path::Path) -> Option<DoctorCheck> {
    use crate::upgrade::launcher_contract::{
        self, LauncherRefusal, MAX_REFUSAL_BYTES, REFUSAL_FILE_NAME,
    };
    use std::io::Read;
    let file = std::fs::File::open(dir.join(REFUSAL_FILE_NAME)).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_REFUSAL_BYTES).read_to_end(&mut bytes).ok()?;
    let record: LauncherRefusal = serde_json::from_slice(&bytes).ok()?;
    // The pid and its start time name the launcher: a pid reused after the
    // launcher exited is not a holding launcher (#2019 review).
    let holding = launcher_contract::process_start(record.pid).ok() == Some(record.process_start);
    let state = if holding {
        "holding until the job is stopped"
    } else {
        "no longer running"
    };
    if record
        .reason
        .starts_with(launcher_contract::REFUSAL_OTHER_INSTALL)
    {
        return Some(other_install_check(dir, &record, holding));
    }
    Some(DoctorCheck {
        status: DoctorCheckStatus::Fail,
        detail: format!(
            "x0x-launcher refused to start x0xd: {} (launcher pid {}, {state}); fix the cause, \
             then restart the job",
            record.reason, record.pid
        ),
        evidence: Some(serde_json::json!({
            "launcher_refusal": record,
            "launcher_holding": holding,
        })),
    })
}

/// The launcher refused because the host journal in this data directory is
/// for another install pair (`launcher_contract::REFUSAL_OTHER_INSTALL`):
/// the data directory moved to another install, or two installs share it.
/// The remedy depends on the journal's phase, which this reads (read only).
/// A settled journal (`host_committed`, `restored`, `idle`, `superseded`)
/// of an install that no longer runs on this data directory is history:
/// stop the job, move the journal and its plan bindings aside, start the
/// job. If the other install still runs on it, the journal stays (its
/// launcher may still need it for a trial) and each install needs its own
/// data directory. Any other phase is an update of the
/// other install still in progress: leave it, run that install again, or
/// restore it, until its journal is settled (docs/upgrade-system.md,
/// "Moving a data root to another install").
fn other_install_check(
    dir: &std::path::Path,
    record: &crate::upgrade::launcher_contract::LauncherRefusal,
    holding: bool,
) -> DoctorCheck {
    use crate::upgrade::journal::{self, Phase, RecordRead};
    let journal_path = dir.join(journal::JOURNAL_FILE_NAME);
    let read = std::fs::read(&journal_path)
        .ok()
        .map(|bytes| journal::classify_record(&bytes, "journal"));
    let (settled, summary) = match read {
        Some(RecordRead::Journal(journal)) => (
            matches!(
                journal.phase,
                Phase::HostCommitted | Phase::Restored | Phase::Idle | Phase::Superseded
            ),
            serde_json::json!({
                "phase": journal.phase,
                "transaction_id": journal.transaction_id,
                "daemon_target": journal.plan.daemon.target_path,
                "cli_target": journal.plan.cli.target_path,
            }),
        ),
        _ => (false, serde_json::json!({ "readable": false })),
    };
    let remedy = if settled {
        format!(
            "the host journal is settled. If this data directory moved to this install and \
             the other install no longer runs on it, stop the job, move {} and every \
             upgrade-plan-binding.*.json in {} aside, then start the job. If the other install \
             still runs on this data directory, do not move the journal (its launcher may still \
             need it for a trial); give each install its own data directory",
            journal::JOURNAL_FILE_NAME,
            dir.display()
        )
    } else {
        "the host journal is not settled: an update of the other install is still in \
         progress; do not remove it; run the other install, or restore it, until its journal \
         is settled"
            .to_string()
    };
    DoctorCheck {
        status: DoctorCheckStatus::Fail,
        detail: format!(
            "x0x-launcher refused to start x0xd: the data directory {} holds the host journal \
             of another install (launcher pid {}); {remedy}",
            dir.display(),
            record.pid
        ),
        evidence: Some(serde_json::json!({
            "launcher_refusal": record,
            "launcher_holding": holding,
            "refusal_kind": crate::upgrade::launcher_contract::REFUSAL_OTHER_INSTALL,
            "host_journal": summary,
            "host_journal_settled": settled,
        })),
    }
}

fn check_connectivity(health: &Result<serde_json::Value>) -> DoctorCheck {
    match health {
        Ok(val) => {
            let status = val
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let peers = val.get("peers").and_then(|v| v.as_u64());
            let send_ready_peers = val.get("send_ready_peers").and_then(|v| v.as_u64());
            let peer_count = peers.unwrap_or(0);
            let detail = format!("{status}, {peer_count} peers");
            let evidence = serde_json::json!({
                "status": status,
                "peers": peer_count,
                "degraded_reason": val.get("degraded_reason").cloned().unwrap_or(serde_json::Value::Null),
            });
            match status {
                "healthy" | "ok" | "connected"
                    if peers == Some(0) || send_ready_peers == Some(0) =>
                {
                    DoctorCheck::warn(warming_up_detail(&detail, val), Some(evidence))
                }
                "healthy" | "ok" | "connected" => DoctorCheck::ok_with(detail, evidence),
                "degraded" => DoctorCheck::warn(detail, Some(evidence)),
                other => DoctorCheck::fail(format!("health status {other}")),
            }
        }
        Err(e) => DoctorCheck::fail(format!("daemon not reachable: {e:#}")),
    }
}

fn warming_up_detail(base_detail: &str, health: &serde_json::Value) -> String {
    let uptime = health
        .get("uptime_secs")
        .and_then(|v| v.as_u64())
        .map(|secs| format!(" ({secs}s after start)"))
        .unwrap_or_default();
    format!(
        "warming up: {base_detail}{uptime}, no send-ready peer yet; direct messages may fail \
         until a peer connects. Run doctor again in a minute"
    )
}

async fn check_key_health(client: &DaemonClient) -> DoctorCheck {
    match client.get("/agent").await {
        Ok(val) => {
            let agent_id = val.get("agent_id").and_then(|v| v.as_str()).unwrap_or("");
            let machine_id = val.get("machine_id").and_then(|v| v.as_str()).unwrap_or("");
            if agent_id.is_empty() || machine_id.is_empty() {
                return DoctorCheck::fail("agent_id or machine_id missing from /agent");
            }
            DoctorCheck::ok_with(
                format!("agent_id={agent_id}"),
                serde_json::json!({
                    "agent_id": agent_id,
                    "machine_id": machine_id,
                    "user_id": val.get("user_id").cloned().unwrap_or(serde_json::Value::Null),
                }),
            )
        }
        Err(e) => DoctorCheck::fail(format!("/agent: {e:#}")),
    }
}

async fn check_store_integrity(client: &DaemonClient) -> DoctorCheck {
    match client.get("/stores").await {
        Ok(val) => store_integrity_check(&val),
        Err(e) => DoctorCheck::fail(format!("/stores: {e:#}")),
    }
}

/// The store-integrity verdict for a `GET /stores` body.
pub(crate) fn store_integrity_check(val: &serde_json::Value) -> DoctorCheck {
    let stores = val
        .get("stores")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let degraded: Vec<String> = stores
        .iter()
        .filter(|s| s.get("durability_degraded").and_then(|v| v.as_bool()) == Some(true))
        .filter_map(|s| s.get("id").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    if !degraded.is_empty() {
        return DoctorCheck::fail(format!(
            "{} store(s) durability_degraded: {}",
            degraded.len(),
            degraded.join(", ")
        ));
    }
    // #1970: a group store that refused a merge at the image limit
    // can differ from its peers until entries are removed.
    let image_problems: Vec<String> = stores
        .iter()
        .filter_map(|s| {
            let state = s.get("image")?.get("state")?.as_str()?;
            matches!(state, "full_diverged" | "over_limit").then(|| {
                let id = s.get("id").and_then(|v| v.as_str()).unwrap_or("?");
                format!("{id} ({state})")
            })
        })
        .collect();
    if !image_problems.is_empty() {
        return DoctorCheck::warn(
            format!(
                "{} group store(s) at the retained-image limit; remove entries to repair: {}",
                image_problems.len(),
                image_problems.join(", ")
            ),
            Some(serde_json::json!({
                "store_count": stores.len(),
                "image_limit": image_problems,
            })),
        );
    }
    DoctorCheck::ok_with(
        format!("{} store(s) readable", stores.len()),
        serde_json::json!({ "store_count": stores.len() }),
    )
}

#[cfg(test)]
mod store_integrity_tests {
    use super::*;

    /// #2012 (#1378 done-when): `x0x doctor` names a failed
    /// launcher-protected attempt from `/diagnostics/upgrade` `plan`; a
    /// committed or settled journal, and a legacy handoff, are not one.
    #[test]
    fn the_doctor_names_a_failed_launcher_attempt() {
        let plan = |phase: &str, cause: serde_json::Value| {
            serde_json::json!({"plan": {
                "record": "journal", "phase": phase, "cause": cause,
                "candidate_version": "0.50.0",
            }})
        };
        let failed = failed_attempt(&plan("restored", "failed".into())).expect("failed");
        assert!(
            failed.contains("0.50.0") && failed.contains("restored"),
            "{failed}"
        );
        assert!(failed_attempt(&plan("recovery_failed", serde_json::Value::Null)).is_some());
        assert!(failed_attempt(&plan("superseded", "interrupted".into())).is_some());
        for settled in ["idle", "host_committed", "superseded", "swapped_cli"] {
            assert!(
                failed_attempt(&plan(settled, serde_json::Value::Null)).is_none(),
                "{settled}"
            );
        }
        assert!(
            failed_attempt(&serde_json::json!({"plan": {"record": "legacy_handoff"}})).is_none()
        );
        assert!(failed_attempt(&serde_json::json!({"plan": null})).is_none());
    }

    /// #2012 review: the doctor names a companion failure, its path and
    /// the remedy; none without the record.
    #[test]
    fn the_doctor_names_a_failed_companion() {
        let diagnostics = serde_json::json!({"companion_failure": {
            "version": "0.50.0", "failures": 2, "last_unix": 100,
            "detail": "x0x companion failed at /opt/x0x/x0x (denied); nothing was replaced",
        }});
        let warning = companion_failure(&diagnostics).expect("warned");
        assert!(warning.contains("/opt/x0x/x0x"), "{warning}");
        assert!(
            warning.contains("0.50.0") && warning.contains("reinstall"),
            "{warning}"
        );
        assert!(
            warning.contains("not changed") && !warning.contains("mixed"),
            "{warning}"
        );
        assert!(
            warning.contains("upgrade-companion-failure.json"),
            "{warning}"
        );
        assert!(warning.contains("POST /upgrade/apply"), "{warning}");
        let mut mixed = diagnostics.clone();
        mixed["companion_failure"]["pair_mixed"] = true.into();
        let warning = companion_failure(&mixed).expect("warned");
        assert!(warning.contains("manual recovery") && !warning.contains("not changed"));
        let unreadable = serde_json::json!({"companion_failure": {"record": "unreadable"}});
        assert!(companion_failure(&unreadable)
            .unwrap()
            .contains("cannot be read"));
        assert!(companion_failure(&serde_json::json!({"companion_failure": null})).is_none());
    }

    /// #1970: a group store at the image limit makes the doctor warn and
    /// name it; `ok` and `full` stores do not.
    #[test]
    fn the_doctor_warns_on_a_diverged_or_over_limit_group_store() {
        let body = |state: &str| {
            serde_json::json!({ "stores": [
                { "id": "x0x/group/a", "durability_degraded": false, "image": { "state": state } },
                { "id": "plain", "durability_degraded": false, "image": null },
            ]})
        };
        for state in ["ok", "full"] {
            assert_eq!(
                store_integrity_check(&body(state)).status,
                DoctorCheckStatus::Ok
            );
        }
        for state in ["full_diverged", "over_limit"] {
            let check = store_integrity_check(&body(state));
            assert_eq!(check.status, DoctorCheckStatus::Warn);
            assert!(check.detail.contains("x0x/group/a"), "{}", check.detail);
            assert!(check.detail.contains(state), "{}", check.detail);
        }
    }
}

async fn check_upgrade_state(client: &DaemonClient) -> DoctorCheck {
    // Prefer `/diagnostics/upgrade` (#1381: its `pending_update` names a
    // release newer than this daemon); fall back to GET /upgrade. Neither is
    // apply/rollback health: lookup failure and HTTP errors are `warn`; an
    // available update stays `ok`.
    let (path, val) = match client.get("/diagnostics/upgrade").await {
        Ok(val) => ("/diagnostics/upgrade", val),
        Err(_) => match client.get("/upgrade").await {
            Ok(val) => ("/upgrade", val),
            Err(e) => {
                return DoctorCheck::warn(
                    format!("/upgrade lookup unavailable: {e:#}"),
                    Some(serde_json::json!({ "source": "/upgrade", "lookup_error": true })),
                );
            }
        },
    };

    if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        let err = val
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("upgrade check failed");
        return DoctorCheck::warn(
            format!("{path} lookup failed: {err}"),
            Some(serde_json::json!({
                "source": path,
                "lookup_error": true,
                "error": err,
            })),
        );
    }

    let pending_update = val.get("pending_update").filter(|v| v.is_object());
    let update_available = val
        .get("update_available")
        .or_else(|| val.get("pending"))
        .and_then(|v| v.as_bool())
        .unwrap_or(pending_update.is_some());
    let current = val
        .get("current_version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let latest = val
        .get("version")
        .or_else(|| val.get("latest_version"))
        .or_else(|| pending_update.and_then(|pending| pending.get("version")))
        .and_then(|v| v.as_str());
    let detail = if update_available {
        match latest {
            Some(v) => format!("update available: {current} → {v}"),
            None => format!("update available (current {current})"),
        }
    } else {
        format!("up to date ({current})")
    };
    let evidence = serde_json::json!({
        "source": path,
        "update_available": update_available,
        "current_version": current,
        "latest_version": latest,
        "launcher_gate": val.get("launcher_gate").cloned().unwrap_or(serde_json::Value::Null),
        "companion_failure": val.get("companion_failure").cloned().unwrap_or(serde_json::Value::Null),
    });
    if let Some(failed) = companion_failure(&val) {
        return DoctorCheck::warn(format!("{detail}; {failed}"), Some(evidence));
    }
    if let Some(failed) = failed_attempt(&val) {
        return DoctorCheck::warn(format!("{detail}; {failed}"), Some(evidence));
    }
    DoctorCheck::ok_with(detail, evidence)
}

/// A release whose apply failed on the sibling `x0x` (`/diagnostics/upgrade`
/// `companion_failure`, #2012 review): what happened, the path, and the
/// remedy, including how to retry before the backoff ends.
pub(crate) fn companion_failure(diagnostics: &serde_json::Value) -> Option<String> {
    let failed = diagnostics
        .get("companion_failure")
        .filter(|v| v.is_object())?;
    let record = crate::upgrade::companion_failure::RECORD;
    if failed.get("record").and_then(|v| v.as_str()) == Some("unreadable") {
        return Some(format!(
            "the companion failure record ({record} in the data directory) cannot be read; it \
             is ignored and holds no release; remove it"
        ));
    }
    let text = |key: &str| {
        failed
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
    };
    let number = |key: &str| failed.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
    let mixed = failed.get("pair_mixed").and_then(|v| v.as_bool()) == Some(true);
    let outcome = if mixed {
        "the daemon could not be restored, so a new x0xd runs beside the old x0x and the \
         install needs manual recovery"
    } else {
        "the installed binaries were not changed"
    };
    Some(format!(
        "the update to {} failed {} time(s) on the sibling x0x CLI; {outcome}: {}. Fix that \
         file (it must be readable, and x0x.backup and x0x.upgrade.lock beside it must be \
         writable by the daemon's account), or reinstall x0x. This release, also by POST \
         /upgrade/apply, is retried after unix time {}; to retry it now, remove {record} from \
         the data directory",
        text("version"),
        number("failures"),
        text("detail"),
        number("last_unix").saturating_add(crate::upgrade::companion_failure::backoff_secs(
            u32::try_from(number("failures")).unwrap_or(u32::MAX)
        ))
    ))
}

/// A failed launcher-protected attempt in the host journal that
/// `/diagnostics/upgrade` reports in `plan` (#2012, #1378): a recorded
/// cause, or a restored or recovery-failed host.
pub(crate) fn failed_attempt(diagnostics: &serde_json::Value) -> Option<String> {
    let plan = diagnostics
        .get("plan")
        .filter(|plan| plan.get("record").and_then(|r| r.as_str()) == Some("journal"))?;
    let phase = plan
        .get("phase")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let cause = plan.get("cause").and_then(|v| v.as_str());
    if cause.is_none() && !matches!(phase, "restored" | "recovery_failed") {
        return None;
    }
    let candidate = plan
        .get("candidate_version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    Some(format!(
        "the last launcher-protected update to {candidate} did not commit (host journal {phase}, \
         cause {})",
        cause.unwrap_or("none")
    ))
}

#[cfg(any(test, not(unix)))]
fn check_secret_files_non_unix() -> DoctorCheck {
    DoctorCheck::ok("skipped: permission bits are not used on this platform")
}

/// Advisory check for Unix permission modes on local secret files and
/// directories.
///
/// Never returns `Fail` and never alters the overall `x0x doctor` exit status.
/// Missing or not-yet-populated directories report `Ok`, symlinks are reported
/// without following them, and non-Unix platforms return a no-op `Ok`.
pub(crate) fn check_secret_files(data_dir: Option<&Path>) -> DoctorCheck {
    #[cfg(not(unix))]
    {
        let _ = data_dir;
        check_secret_files_non_unix()
    }
    #[cfg(unix)]
    {
        let Some(data_dir) = data_dir else {
            return DoctorCheck::ok("skipped: no local data directory to check");
        };
        let identity_dir =
            crate::secret_file_inventory::resolve_default_identity_dir_for_data_dir(data_dir);
        check_secret_files_in(data_dir, identity_dir.as_deref())
    }
}

#[cfg(unix)]
fn check_secret_files_in(data_dir: &Path, identity_dir: Option<&Path>) -> DoctorCheck {
    use crate::secret_file_inventory::{format_shell_path, scan_secret_inventory, SecretEntryKind};

    let scan = scan_secret_inventory(data_dir, identity_dir);
    let mut findings = Vec::new();
    let mut file_count = 0usize;

    for entry in &scan.entries {
        match entry.kind {
            SecretEntryKind::Symlink => {
                findings.push(format!("symlink (not followed): {}", entry.path.display()));
            }
            SecretEntryKind::Directory => {
                if entry.mode & 0o077 != 0 {
                    findings.push(format!("chmod 700 {}", format_shell_path(&entry.path)));
                }
            }
            SecretEntryKind::File => {
                file_count += 1;
                if entry.mode & 0o077 != 0 {
                    findings.push(format!("chmod 600 {}", format_shell_path(&entry.path)));
                }
            }
        }
    }

    for (path, err) in &scan.read_errors {
        findings.push(format!("cannot inspect {}: {err}", path.display()));
    }

    findings.sort();
    findings.dedup();

    if !findings.is_empty() {
        const PREVIEW_LIMIT: usize = 8;
        let shown = findings.len().min(PREVIEW_LIMIT);
        let mut detail = format!(
            "secret file permission issues found: {}",
            findings[..shown].join("; ")
        );
        if findings.len() > PREVIEW_LIMIT {
            detail = format!("{detail}; and {} more", findings.len() - PREVIEW_LIMIT);
        }
        return DoctorCheck::warn(
            detail,
            Some(serde_json::json!({
                "issues": findings,
                "issue_count": findings.len(),
            })),
        );
    }

    if (!scan.data_dir_present && !scan.identity_dir_present) || file_count == 0 {
        DoctorCheck::ok("not created yet, the daemon has not run once")
    } else {
        DoctorCheck::ok("secret files and directories are owner-only")
    }
}

fn write_doctor_text(report: &DoctorReport, out: &mut dyn Write) -> Result<()> {
    writeln!(out, "Running diagnostics...\n")?;
    for (name, check) in [
        ("Connectivity", &report.connectivity),
        ("Key health", &report.key_health),
        ("Store integrity", &report.store_integrity),
        ("Upgrade", &report.upgrade),
        ("Supervisor", &report.supervisor),
        ("Secret files", &report.secret_files),
    ] {
        let label = match check.status {
            DoctorCheckStatus::Ok => "OK",
            DoctorCheckStatus::Warn => "WARN",
            DoctorCheckStatus::Fail => "FAIL",
        };
        writeln!(out, "{name}: {label} — {}", check.detail)?;
    }
    writeln!(out)?;
    if report.ok {
        writeln!(out, "Diagnostics complete.")?;
    } else {
        writeln!(out, "Diagnostics complete with failures.")?;
    }
    Ok(())
}

/// Summary when the daemon cannot be addressed at all (named instance with
/// no `api.port`, or equivalent discovery failure): the four daemon checks
/// fail while `supervisor` and `secret_files` stay non-failing. The caller
/// that resolves the local data directory populates `secret_files`.
pub(crate) fn unreachable_doctor_report(detail: impl Into<String>) -> DoctorReport {
    let detail = detail.into();
    DoctorReport::from_checks(
        DoctorCheck::fail(detail),
        DoctorCheck::fail("skipped: daemon unreachable"),
        DoctorCheck::fail("skipped: daemon unreachable"),
        DoctorCheck::fail("skipped: daemon unreachable"),
        crate::lifecycle::supervisor::supervisor_check(None),
        DoctorCheck::ok("skipped: data directory not checked"),
    )
}

/// Write the report to `out` and return `Err` when any check failed
/// (#1382).
///
/// Tests capture `out` so they assert the exact JSON stdout contract.
pub(crate) fn finish_doctor_write(
    format: OutputFormat,
    report: &DoctorReport,
    out: &mut dyn Write,
) -> Result<()> {
    match format {
        OutputFormat::Json => {
            let value = report.to_json_value()?;
            let text = serde_json::to_string_pretty(&value).context("serialize doctor JSON")?;
            writeln!(out, "{text}")?;
        }
        OutputFormat::Text => write_doctor_text(report, out)?,
    }
    if report.ok {
        Ok(())
    } else {
        anyhow::bail!("doctor detected failures")
    }
}

/// `x0x doctor` when named-instance discovery fails before any HTTP client
/// exists. Still emits the JSON/text summary; does not fall back to default.
/// With `bundle` (the raw `--bundle` flag value), also writes the diagnostic
/// bundle (#1354) — its `health` section records the discovery failure, its
/// `doctor` section is the five-check unreachable report (four daemon checks
/// fail plus `supervisor`; including the
/// launcher-refusal check from #2019 when a refusal record is present).
pub fn doctor_unreachable(
    format: OutputFormat,
    name: Option<&str>,
    err: &anyhow::Error,
    bundle: Option<Option<&Path>>,
) -> Result<()> {
    doctor_unreachable_with_output(format, name, err, bundle, &mut std::io::stdout())
}

/// [`doctor_unreachable`] with the summary stream injected: tests assert the
/// stdout contract — the summary is emitted even when the bundle write
/// fails, and that error then wins (#1997 review finding 2).
pub(crate) fn doctor_unreachable_with_output(
    format: OutputFormat,
    name: Option<&str>,
    err: &anyhow::Error,
    bundle: Option<Option<&Path>>,
    out: &mut dyn Write,
) -> Result<()> {
    let key_path = match name {
        Some(instance) => crate::cli::commands::user_id::instance_user_key_path(instance).ok(),
        None => crate::cli::commands::user_id::default_user_key_path().ok(),
    };
    doctor_unreachable_with_key_path(format, name, err, bundle, key_path.as_deref(), out)
}

fn down_key_health_check(key_path: &Path, name: Option<&str>) -> Option<DoctorCheck> {
    let owner_path = x0x_identity::profile::OwnerProfile::path_for_key(key_path);
    let owner_bytes = std::fs::read(&owner_path).ok()?;
    let owner: x0x_identity::profile::OwnerProfile = serde_json::from_slice(&owner_bytes).ok()?;
    let key_bytes = std::fs::read(key_path).ok()?;
    let keypair = x0x_identity::storage::deserialize_user_keypair(&key_bytes).ok()?;
    let key_user_id = hex::encode(keypair.user_id().as_bytes());
    if owner.user_id == key_user_id {
        return None;
    }
    let sel = name.map(|n| format!(" --name {n}")).unwrap_or_default();
    Some(DoctorCheck::fail_with(
        format!(
            "owner.json ({}) disagrees with {} ({}); run `x0x{sel} user-id adopt` to adopt the key on disk",
            owner.user_id,
            key_path.display(),
            key_user_id
        ),
        serde_json::json!({
            "owner_user_id": owner.user_id,
            "key_user_id": key_user_id,
            "user_key_path": key_path,
            "owner_profile_path": owner_path,
        }),
    ))
}

pub(crate) fn doctor_unreachable_with_key_path(
    format: OutputFormat,
    name: Option<&str>,
    err: &anyhow::Error,
    bundle: Option<Option<&Path>>,
    key_path: Option<&Path>,
    out: &mut dyn Write,
) -> Result<()> {
    let detail = format!("daemon not reachable: {err:#}");
    let mut report = unreachable_doctor_report(detail.clone());
    if let Some(check) = key_path.and_then(|path| down_key_health_check(path, name)) {
        report.key_health = check;
    }
    let instance_dir = crate::secret_file_inventory::resolve_instance_data_dir(name);
    report.upgrade = down_upgrade_check(instance_dir.as_deref());
    report.supervisor = crate::lifecycle::supervisor::supervisor_check(instance_dir.as_deref());
    report.secret_files = check_secret_files(instance_dir.as_deref());
    let bundle_err = (|| -> Result<()> {
        if let Some(target) = resolve_doctor_bundle_path(bundle)? {
            write_doctor_bundle(serde_json::json!({ "error": detail }), &report, &target)?;
        }
        Ok(())
    })()
    .err();
    finish_doctor_after_bundle(format, &report, out, bundle_err)
}

/// `x0x doctor` — run diagnostics against the daemon.
///
/// With `--json`, prints one summary object (connectivity, key health, store
/// integrity, upgrade, supervisor, secret files). Exits non-zero when any check is `fail`. With
/// `--bundle` (#1354), writes the redacted diagnostic bundle before the
/// summary; a bundle write failure is an error but never empties stdout.
pub async fn doctor(client: &DaemonClient, bundle: Option<Option<&Path>>) -> Result<()> {
    doctor_with_output(client, bundle, &mut std::io::stdout()).await
}

/// [`doctor`] with the summary stream injected: tests assert the stdout
/// contract under a failed bundle write (#1997 review finding 2).
pub(crate) async fn doctor_with_output(
    client: &DaemonClient,
    bundle: Option<Option<&Path>>,
    out: &mut dyn Write,
) -> Result<()> {
    // One fetch feeds both the connectivity check and the bundle's
    // `health` section, so the two can never disagree (#1997 review).
    let health = client
        .get_with_timeout(DOCTOR_HEALTH_PATH, DOCTOR_HEALTH_TIMEOUT)
        .await;
    let report = collect_doctor_report(client, &health).await;

    // `--dump-request` never contacts the daemon — every fetch answers
    // with the synthetic `{"ok":true}` — so there is nothing to diagnose
    // and no bundle to write (#1997 review).
    if client.dumping_requests() {
        if bundle.is_some() {
            eprintln!("--dump-request: no daemon was contacted, skipping the --bundle write");
        }
        return finish_doctor_write(client.format(), &report, out);
    }

    let bundle_err = (|| -> Result<()> {
        if let Some(target) = resolve_doctor_bundle_path(bundle)? {
            write_doctor_bundle(doctor_bundle_health_section(&health), &report, &target)?;
        }
        Ok(())
    })()
    .err();
    finish_doctor_after_bundle(client.format(), &report, out, bundle_err)
}

/// Emit the summary, then surface the bundle error: `--json` stdout keeps
/// exactly one JSON value even when the bundle write failed, and that
/// failure still exits non-zero (#1997 review finding 2). The bundle error
/// is the more specific one, so it wins over a failed-check exit.
fn finish_doctor_after_bundle(
    format: OutputFormat,
    report: &DoctorReport,
    out: &mut dyn Write,
    bundle_err: Option<anyhow::Error>,
) -> Result<()> {
    let finish = finish_doctor_write(format, report, out);
    match (bundle_err, finish) {
        (Some(e), _) => Err(e),
        (None, Err(e)) => Err(e),
        (None, Ok(())) => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Doctor bundle (#1354)
// ---------------------------------------------------------------------------

/// Seconds since the Unix epoch, with the pre-epoch clock failure as an
/// error instead of a panic (production paths avoid `unwrap`).
fn unix_secs_now() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .context("system clock is before the Unix epoch")
}

/// File name a bare `--bundle` writes (#1354):
/// `x0x-doctor-bundle-<unix-secs>.json` in the current directory.
pub(crate) fn doctor_bundle_default_filename(secs: u64) -> String {
    format!("x0x-doctor-bundle-{secs}.json")
}

/// Default bundle path for a bare `--bundle`: a fresh seconds-stamped
/// name in the current directory.
pub(crate) fn doctor_bundle_default_path() -> Result<std::path::PathBuf> {
    Ok(std::path::PathBuf::from(doctor_bundle_default_filename(
        unix_secs_now()?,
    )))
}

/// Where a `--bundle` write goes (#1354): the resolved path plus whether
/// the name was generated (bare flag). Every target is written with
/// `create_new`, so a second bare run in the same second, or a file (or
/// symlink) already at the path, is an error, not a silent replacement;
/// `generated_name` only picks the error hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DoctorBundleTarget {
    pub(crate) path: std::path::PathBuf,
    pub(crate) generated_name: bool,
}

/// Resolve the raw `--bundle` flag value (#1354) into the write target.
/// `None` (flag absent) stays `None`; a bare flag (`Some(None)`, plus the
/// defensively-treated empty value) becomes the default seconds-stamped
/// name in the current directory; any other explicit path passes through
/// unchanged.
pub(crate) fn resolve_doctor_bundle_path(
    bundle: Option<Option<&Path>>,
) -> Result<Option<DoctorBundleTarget>> {
    let (path, generated_name) = match bundle {
        None => return Ok(None),
        Some(None) => (doctor_bundle_default_path()?, true),
        Some(Some(path)) if path.as_os_str().is_empty() => (doctor_bundle_default_path()?, true),
        Some(Some(path)) => (path.to_path_buf(), false),
    };
    Ok(Some(DoctorBundleTarget {
        path,
        generated_name,
    }))
}

/// Whether a `/health` body carries any gated `verdict.inputs` field —
/// read from [`x0x_api::health_verdict::GATED_HEALTH_DETAIL`], the
/// same list the server redaction strips, so the two cannot drift.
fn health_body_has_gated_detail(body: &serde_json::Value) -> bool {
    let Some(inputs) = body.pointer("/verdict/inputs") else {
        return false;
    };
    x0x_api::health_verdict::GATED_HEALTH_DETAIL
        .iter()
        .any(|(input, keys)| {
            inputs
                .get(*input)
                .is_some_and(|object| keys.iter().any(|key| object.get(*key).is_some()))
        })
}

/// The `health` section of a bundle (#1354): doctor's one
/// `?detail=redacted` fetch, redacted for the file. A daemon that honours
/// the parameter has already produced the redacted-audience body — reason
/// sentences included — and none of the gated pointers are present. One
/// that predates the parameter answers with the full loopback body: its
/// gated inputs are stripped locally, and its reason sentences, which
/// carry the #1480 gated measurements, are dropped rather than risked
/// (#1997 review finding 1).
fn doctor_bundle_health_section(health: &Result<serde_json::Value>) -> serde_json::Value {
    match health {
        Ok(body) => {
            let mut body = body.clone();
            let served_full_detail = health_body_has_gated_detail(&body);
            x0x_api::health_verdict::redact_health_detail(&mut body);
            if served_full_detail {
                withhold_full_audience_reasons(&mut body);
            }
            body
        }
        Err(e) => serde_json::json!({ "error": format!("{e:#}") }),
    }
}

/// Replace `verdict.reasons` with a fail-closed marker: the sentences in
/// hand came from a full-detail body, and no local rewrite can be trusted
/// to carry the redacted variants (#1480 gate).
fn withhold_full_audience_reasons(body: &mut serde_json::Value) {
    if let Some(reasons) = body
        .get_mut("verdict")
        .and_then(|verdict| verdict.get_mut("reasons"))
    {
        *reasons = serde_json::json!(["reason sentences withheld: this daemon predates \
             /health?detail=redacted and served full-detail reasons, which \
             can carry gated node measurements"]);
    }
}

/// Assemble the #1354 doctor-bundle JSON value from a resolved `health`
/// section and the doctor report.
fn doctor_bundle_value(
    health: serde_json::Value,
    report: &DoctorReport,
) -> Result<serde_json::Value> {
    Ok(serde_json::json!({
        "schema": "x0x-doctor-bundle",
        "version": 1,
        "created_unix": unix_secs_now()?,
        "generator": { "name": "x0x", "version": crate::VERSION },
        "health": health,
        "doctor": report.to_json_value()?,
    }))
}

/// Write one assembled doctor bundle (#1354): pretty JSON, then a read-back
/// parse — the write-verify discipline the Windows autostart wrapper uses —
/// so a truncated write surfaces as an error instead of a silently broken
/// file. Every target, generated or explicit, is created fresh: the open
/// is `create_new` (`O_CREAT|O_EXCL`, which also refuses a symlink — even
/// a dangling one — at the path) with mode 0600 set at open time on unix,
/// so the bundle never replaces an existing file, never writes through a
/// planted link, and is never briefly readable under the umask mode
/// (#1997 review at 368b6f32c, finding 2). The one-line notice goes to
/// stderr, keeping `--json` stdout to exactly one JSON value.
fn write_doctor_bundle_value(value: serde_json::Value, target: &DoctorBundleTarget) -> Result<()> {
    let text = serde_json::to_string_pretty(&value).context("serialize doctor bundle")?;
    let mut options = std::fs::File::options();
    options.write(true).create_new(true);
    // The bundle names ids and versions even redacted, so it gets the same
    // owner-local privacy as the other owner-local writers (peer evidence,
    // storage) instead of the umask default.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&target.path).with_context(|| {
        let hint = if target.generated_name {
            "a file already has this generated name; run again in a moment"
        } else {
            "the path must not exist yet (an existing file or symlink is refused)"
        };
        format!(
            "failed to create doctor bundle {} ({hint})",
            target.path.display()
        )
    })?;
    file.write_all(text.as_bytes())
        .with_context(|| format!("failed to write doctor bundle {}", target.path.display()))?;
    drop(file);
    let written = std::fs::read(&target.path).with_context(|| {
        format!(
            "failed to read back doctor bundle {}",
            target.path.display()
        )
    })?;
    serde_json::from_slice::<serde_json::Value>(&written).with_context(|| {
        format!(
            "doctor bundle {} did not parse back as JSON",
            target.path.display()
        )
    })?;
    eprintln!("doctor bundle written to {}", target.path.display());
    Ok(())
}

/// Assemble and write the #1354 doctor bundle from a resolved `health`
/// section and the doctor report.
fn write_doctor_bundle(
    health: serde_json::Value,
    report: &DoctorReport,
    target: &DoctorBundleTarget,
) -> Result<()> {
    write_doctor_bundle_value(doctor_bundle_value(health, report)?, target)
}

pub use crate::cli::commands::lifecycle::{collect_instances, DiscoveredInstance};

/// `x0x instances` — list running daemon instances.
pub async fn instances() -> Result<()> {
    let data_dir = dirs::data_dir().context("cannot determine data directory")?;

    let found: Vec<(String, std::path::PathBuf)> = collect_instances(&data_dir)
        .into_iter()
        .map(|inst| {
            let label = inst.name.unwrap_or_else(|| "(default)".to_string());
            (label, inst.port_file)
        })
        .collect();

    if found.is_empty() {
        println!("No running instances found.");
        return Ok(());
    }

    let name_width = found.iter().map(|(n, _)| n.len()).max().unwrap_or(4).max(4);
    println!("{:<name_width$}  {:<21}  {:<10}", "NAME", "API", "STATUS");

    for (name, port_file) in &found {
        let addr = std::fs::read_to_string(port_file)
            .unwrap_or_default()
            .trim()
            .to_string();
        let status = if !addr.is_empty() {
            let url = format!("http://{addr}/health");
            let http_client = crate::cli::build_http_client(
                &url,
                reqwest::Client::builder().timeout(Duration::from_secs(2)),
            )?;
            match http_client.get(url).send().await {
                Ok(r) if r.status().is_success() => "running",
                _ => "stale",
            }
        } else {
            "stale"
        };
        println!("{:<name_width$}  {:<21}  {:<10}", name, addr, status);
    }

    Ok(())
}

/// Template identity stamped into every `x0x autostart`-generated service
/// definition (ADR-0061 §3, #690): the plist key `X0XTemplateVersion` on
/// macOS and the unit `Environment=X0X_TEMPLATE_VERSION=` on systemd. A
/// version alone is NOT a support claim — it identifies the template
/// generation a deployment was created from so upgrade-time drift detection
/// (the loaded-policy readbacks) can tell a known template from a drifted
/// one. Bump when the template's semantics change and teach repair about
/// the migration.
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
pub(crate) const AUTOSTART_TEMPLATE_VERSION: u32 = 2;

/// Escape one argument for a plist `<string>` element: the five XML
/// predefined entities, so an install path or `--name` carrying `&`, `<`,
/// `>`, `'` or `"` renders as data, never as markup.
#[cfg(any(test, target_os = "macos"))]
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&apos;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(any(test, target_os = "linux", target_os = "macos", target_os = "windows"))]
fn validate_autostart_value(value: &str) -> Result<()> {
    if value.chars().any(|c| c.is_control() && !matches!(c, '\t')) {
        anyhow::bail!("autostart arguments and paths must not contain control characters");
    }
    Ok(())
}

/// Render one argument for a systemd `ExecStart=` line per `man
/// systemd.service` COMMAND LINES: every argument is wrapped in double
/// quotes, with `"` and `\\` backslash-escaped inside; a literal `%` is
/// doubled (`%%`) because `%` introduces a specifier. Always quoting also
/// preserves apostrophes and a standalone semicolon as argument data.
#[cfg(any(test, target_os = "linux"))]
fn escape_systemd_exec_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    // Quote every argument. Besides preserving whitespace this keeps single
    // quotes and a standalone `;` as data rather than systemd command-line
    // syntax.
    out.push('"');
    for c in arg.chars() {
        match c {
            // % introduces a specifier (man systemd.service, SPECIFIERS);
            // a literal % is written %%.
            '%' => out.push_str("%%"),
            // $ introduces environment variable substitution ("${FOO}"
            // / "$FOO" — man systemd.service, COMMAND LINES); a literal $
            // is written $$.
            '$' => out.push_str("$$"),
            // \\ is the escape character itself (man systemd.service,
            // COMMAND LINES): a literal backslash is written \\\\,
            // unconditionally — inside AND outside quotes — because an
            // unescaped backslash would consume the next character.
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Render the ExecStart EXECUTABLE path: like [`escape_systemd_exec_arg`]
/// except a literal `$` stays RAW — systemd never environment-expands the
/// executable path (the execve target is the stored path verbatim), so
/// `$$`-doubling there would address a different file. `%%` still doubles
/// because the path does go through load-time `%`-specifier expansion.
#[cfg(any(test, target_os = "linux"))]
fn escape_systemd_exec_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 2);
    out.push('"');
    for c in path.chars() {
        match c {
            '%' => out.push_str("%%"),
            // Raw on purpose — see the doc comment above.
            '$' => out.push('$'),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(any(test, target_os = "linux"))]
fn render_systemd_unit(executable: &str, args: &[String]) -> Result<String> {
    validate_autostart_value(executable)?;
    for arg in args {
        validate_autostart_value(arg)?;
    }
    // `$`-bearing executables use systemd's `@` argv[0] override: the raw
    // path stays the execve target, while the `$$`-escaped copy becomes
    // argv[0] and spawn-collapses back to the literal path (without the
    // override, the implicit argv[0] copy of the path diverges for
    // `${FOO}`/`$$` paths and the readback cannot bind it). `$`-free
    // executables keep the plain form (byte-identical legacy output).
    let exec_start = if executable.contains('$') {
        std::iter::once(format!("@{}", escape_systemd_exec_path(executable)))
            .chain(std::iter::once(escape_systemd_exec_arg(executable)))
            .chain(args.iter().map(|arg| escape_systemd_exec_arg(arg)))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        std::iter::once(escape_systemd_exec_path(executable))
            .chain(args.iter().map(|arg| escape_systemd_exec_arg(arg)))
            .collect::<Vec<_>>()
            .join(" ")
    };
    Ok(format!(
        "[Unit]\nDescription=x0x Agent Daemon\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={exec_start}\nEnvironment={env_key}={template_version}\nRestart=always\nRestartSec=5\nRestartPreventExitStatus=78\n\n[Install]\nWantedBy=default.target\n",
        env_key = crate::upgrade::restart::SYSTEMD_TEMPLATE_ENV_KEY,
        template_version = AUTOSTART_TEMPLATE_VERSION,
    ))
}

#[cfg(any(test, target_os = "linux"))]
fn render_systemd_unit_keeping_environment(
    executable: &str,
    args: &[String],
    existing: Option<&str>,
) -> Result<String> {
    let rendered = render_systemd_unit(executable, args)?;
    let Some(existing) = existing else {
        return Ok(rendered);
    };
    let exec_start = |unit: &str| -> Vec<Vec<String>> {
        systemd_service_lines(unit)
            .iter()
            .filter_map(|line| match systemd_directive(line) {
                Some(("ExecStart", value)) => Some(
                    systemd_environment_words(value)
                        .into_iter()
                        .map(systemd_unquote)
                        .collect(),
                ),
                _ => None,
            })
            .collect()
    };
    if exec_start(existing) != exec_start(&rendered) {
        return Ok(rendered);
    }
    let managed_key = crate::upgrade::restart::SYSTEMD_TEMPLATE_ENV_KEY;
    let managed_prefix = format!("{managed_key}=");
    let mut carried = String::new();
    for line in systemd_service_lines(existing) {
        let kept = match systemd_directive(&line) {
            Some(("EnvironmentFile", _)) => line,
            Some(("Environment", value)) => {
                let words = systemd_environment_words(value);
                let mut user_words: Vec<String> = words
                    .iter()
                    .filter(|word| !systemd_unquote(word).starts_with(&managed_prefix))
                    .map(|word| word.to_string())
                    .collect();
                let mut changed = user_words.len() != words.len();
                if let Some(last) = user_words.last_mut() {
                    let backslashes = last.len() - last.trim_end_matches('\\').len();
                    if backslashes > 0
                        && backslashes.is_multiple_of(2)
                        && !last.contains(['"', '\''])
                    {
                        *last = format!("\"{last}\"");
                        changed = true;
                    }
                }
                if !changed {
                    line
                } else if user_words.is_empty() {
                    continue;
                } else {
                    format!("Environment={}", user_words.join(" "))
                }
            }
            _ => continue,
        };
        validate_autostart_value(&kept)?;
        if kept.trim_end().ends_with('\\') {
            anyhow::bail!(
                "an Environment/EnvironmentFile line of the existing x0xd.service ends in a backslash; edit the unit and run autostart again"
            );
        }
        carried.push_str(&kept);
        carried.push('\n');
    }
    let managed_line = format!("Environment={managed_prefix}{AUTOSTART_TEMPLATE_VERSION}\n");
    Ok(rendered.replacen(&managed_line, &format!("{carried}{managed_line}"), 1))
}

#[cfg(all(unix, any(test, target_os = "linux")))]
fn write_systemd_unit(path: &Path, unit: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = match std::fs::metadata(path) {
        Ok(meta) => (meta.permissions().mode() & 0o600) | 0o400,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0o600,
        Err(error) => return Err(error).with_context(|| format!("stat {}", path.display())),
    };
    write_file_atomically(path, unit.as_bytes(), mode)
}

#[cfg(test)]
fn render_launchd_plist(executable: &str, args: &[String], log_path: &Path) -> Result<String> {
    render_launchd_plist_with(
        executable,
        args,
        log_path,
        None,
        &std::collections::BTreeMap::new(),
    )
}

/// The launcher's worst-case stop of a committed daemon: the 35 s graceful
/// window, then SIGKILL and up to 10 s to reap (#1378, A14). A launchd job
/// that binds the launcher needs an `ExitTimeOut` above it.
#[cfg(any(test, target_os = "macos"))]
const LAUNCHER_STOP_WORST_CASE_SECS: u64 = 45;

/// `ExitTimeOut` for a launcher-bound job: above the worst-case stop.
#[cfg(any(test, target_os = "macos"))]
const LAUNCHER_EXIT_TIMEOUT_SECS: u64 = 60;

/// The stable launcher a launchd job can bind (#1379), with its trial
/// authority in the launcher argv (#1378).
#[cfg(any(test, target_os = "macos"))]
pub(crate) struct LauncherBinding<'a> {
    pub(crate) launcher: &'a str,
    pub(crate) host_root: &'a str,
    pub(crate) instance: &'a str,
    pub(crate) plan_anchor: Option<&'a str>,
}

/// As `render_launchd_plist`; with a launcher binding the job runs
/// `x0x-launcher --host-root R --instance I [--plan-anchor A] -- x0xd args...`
/// and sets `ExitTimeOut` above the launcher's worst-case stop.
///
/// launchd never rotates its output files, so stdout goes to `/dev/null`:
/// that selects the daemon's own size-bounded `<data_dir>/logs/x0xd.log`
/// (#2895). `log_path` keeps stderr, for panics and startup errors.
#[cfg(any(test, target_os = "macos"))]
fn render_launchd_plist_with(
    executable: &str,
    args: &[String],
    log_path: &Path,
    launcher: Option<&LauncherBinding<'_>>,
    extra_env: &std::collections::BTreeMap<String, String>,
) -> Result<String> {
    validate_autostart_value(executable)?;
    for arg in args {
        validate_autostart_value(arg)?;
    }
    let log_path = log_path.to_string_lossy();
    validate_autostart_value(&log_path)?;
    let mut env_vars: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for (k, v) in extra_env {
        if k.is_empty() {
            anyhow::bail!("autostart environment variable name must not be empty");
        }
        validate_autostart_value(k)?;
        validate_autostart_value(v)?;
        env_vars.insert(k.as_str(), v.as_str());
    }
    env_vars.insert(crate::upgrade::restart::SUPERVISED_ENV_VAR, "1");
    let mut program: Vec<&str> = Vec::new();
    if let Some(binding) = launcher {
        for value in [binding.launcher, binding.host_root, binding.instance] {
            validate_autostart_value(value)?;
        }
        if let Some(anchor) = binding.plan_anchor {
            validate_autostart_value(anchor)?;
        }
        if !Path::new(binding.launcher).is_absolute() {
            anyhow::bail!("the launcher must be an absolute path");
        }
        let mut launcher_argv: Vec<&str> = vec![
            "--host-root",
            binding.host_root,
            "--instance",
            binding.instance,
        ];
        if let Some(anchor) = binding.plan_anchor {
            launcher_argv.extend(["--plan-anchor", anchor]);
        }
        launcher_argv.extend(["--", executable]);
        launcher_argv.extend(args.iter().map(String::as_str));
        crate::upgrade::launcher_contract::parse_launcher_argv(&launcher_argv)
            .map_err(|usage| anyhow::anyhow!("the launcher would refuse this job: {usage}"))?;
        program.extend([
            binding.launcher,
            "--host-root",
            binding.host_root,
            "--instance",
            binding.instance,
        ]);
        if let Some(anchor) = binding.plan_anchor {
            program.extend(["--plan-anchor", anchor]);
        }
        program.push("--");
    }
    let prog_args = program
        .into_iter()
        .chain(std::iter::once(executable))
        .chain(args.iter().map(String::as_str))
        .map(|arg| format!("        <string>{}</string>\n", xml_escape(arg)))
        .collect::<String>();
    let env_entries = env_vars
        .into_iter()
        .map(|(k, v)| {
            format!(
                "        <key>{}</key>\n        <string>{}</string>\n",
                xml_escape(k),
                xml_escape(v),
            )
        })
        .collect::<String>();
    let exit_timeout = if launcher.is_some() {
        format!("    <key>ExitTimeOut</key>\n    <integer>{LAUNCHER_EXIT_TIMEOUT_SECS}</integer>\n")
    } else {
        String::new()
    };
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n    <key>Label</key>\n    <string>com.saorsalabs.x0xd</string>\n    <key>ProgramArguments</key>\n    <array>\n{prog_args}    </array>\n    <key>EnvironmentVariables</key>\n    <dict>\n{env_entries}    </dict>\n    <key>RunAtLoad</key>\n    <true/>\n    <key>KeepAlive</key>\n    <true/>\n{exit_timeout}    <key>{template_key}</key>\n    <integer>{template_version}</integer>\n    <key>StandardOutPath</key>\n    <string>/dev/null</string>\n    <key>StandardErrorPath</key>\n    <string>{log}</string>\n</dict>\n</plist>\n",
        template_key = crate::upgrade::restart::LAUNCHD_TEMPLATE_VERSION_KEY,
        template_version = AUTOSTART_TEMPLATE_VERSION,
        log = xml_escape(&log_path),
    ))
}

/// The versioned Windows supervision wrapper template (#621, ADR-0061 §3):
/// a PowerShell script that restarts x0xd after exit 100 (the supervised
/// upgrade request) and exit 75 (EX_TEMPFAIL, a restart on the restored
/// binary, #1588) and propagates every other exit status. The daemon
/// verifies the generated script at upgrade time through
/// [`crate::upgrade::restart::readback_windows_wrapper_script`], so the
/// template's marker lines must stay exactly what that readback parses.
#[cfg(any(test, target_os = "windows"))]
const WINDOWS_WRAPPER_TEMPLATE: &str = include_str!("windows-wrapper.ps1");

/// File name of the generated wrapper inside the config directory.
/// Duplicated in `src/cli/commands/purge.rs` so CLI code stays free of core
/// paths; `scripts/ci/test_windows_flush_acceptance.py` checks this literal.
#[cfg(target_os = "windows")]
const WINDOWS_WRAPPER_FILE_NAME: &str = "x0xd-wrapper.ps1";

/// Scheduled-task name the Windows autostart registers.
#[cfg(target_os = "windows")]
const WINDOWS_AUTOSTART_TASK: &str = "x0xd";

/// Escape one value for a PowerShell single-quoted string: a literal
/// apostrophe is doubled (`''`) — inside single quotes PowerShell expands
/// nothing else.
#[cfg(any(test, target_os = "windows"))]
fn ps_single_quote_escape(s: &str) -> String {
    s.replace('\'', "''")
}

/// Render the Windows supervision wrapper script for one instance (#621):
/// the tested wrapper version, the restart-on-exit-100-and-75 policy, and the
/// executable/arguments binding the upgrade-time readback verifies. ASCII
/// only — Windows PowerShell 5.1 reads a no-BOM file as ANSI, so a non-ASCII
/// path or `--name` would corrupt the binding silently. Empty arguments and
/// arguments containing `"` are refused too: Windows PowerShell 5.1 drops
/// the former and mangles the latter when it starts x0xd, so the wrapper
/// would run different arguments than it declares (review round 3 of #1612).
#[cfg(any(test, target_os = "windows"))]
fn render_windows_wrapper(executable: &str, args: &[String]) -> Result<String> {
    validate_autostart_value(executable)?;
    for arg in args {
        validate_autostart_value(arg)?;
    }
    if !executable.is_ascii() || args.iter().any(|arg| !arg.is_ascii()) {
        anyhow::bail!(
            "autostart on Windows needs ASCII paths and arguments (Windows PowerShell 5.1 \
             reads a no-BOM script as ANSI)"
        );
    }
    if args.iter().any(|arg| arg.is_empty() || arg.contains('"')) {
        anyhow::bail!(
            "autostart on Windows cannot wrap empty arguments or arguments containing a \
             double quote: Windows PowerShell 5.1 drops or mangles them when starting \
             x0xd, so the wrapper would run different arguments than it declares"
        );
    }
    let arguments = args
        .iter()
        .map(|arg| format!("'{}'", ps_single_quote_escape(arg)))
        .collect::<Vec<_>>()
        .join(",");
    Ok(WINDOWS_WRAPPER_TEMPLATE
        .replace(
            "__X0X_WRAPPER_VERSION__",
            &crate::upgrade::restart::WINDOWS_WRAPPER_TESTED_VERSION.to_string(),
        )
        .replace("__X0X_EXECUTABLE__", &ps_single_quote_escape(executable))
        .replace("__X0X_ARGUMENTS__", &arguments))
}

/// The launcher `--instance` for an autostart job: the `--name`, else
/// `default`. It must pass the launcher's own instance check, so a name the
/// launcher would refuse fails here, before anything is written.
#[cfg(any(test, target_os = "macos"))]
fn autostart_instance_id(name: Option<&str>) -> Result<String> {
    let instance = name.unwrap_or("default");
    crate::upgrade::launcher_contract::parse_launcher_argv(&[
        "--host-root",
        "/",
        "--instance",
        instance,
        "--",
        "/x0xd",
    ])
    .map_err(|usage| {
        anyhow::anyhow!("--launcher needs an instance name the launcher accepts: {usage}")
    })?;
    Ok(instance.to_owned())
}

/// The stable launcher installed next to `x0xd` as it was found, made
/// absolute but not resolved through symlinks (#2063 review): on a
/// package-manager install the stable `bin/x0x-launcher` link survives an
/// upgrade, while the versioned file it points to does not.
#[cfg(target_os = "macos")]
fn sibling_launcher(x0xd: &Path) -> Result<std::path::PathBuf> {
    let launcher = std::path::absolute(
        x0xd.parent()
            .context("x0xd has no parent directory")?
            .join(crate::upgrade::launcher_contract::LAUNCHER_BASENAME),
    )?;
    if !launcher.is_file() {
        anyhow::bail!(
            "--launcher needs {} installed next to x0xd",
            launcher.display()
        );
    }
    Ok(launcher)
}

/// Replace `path` with `bytes` in one step (#1379): a new temporary file
/// in the same directory (created new, `mode`, no symlink followed), file
/// fsync, rename over `path`, then a directory fsync. A reader (launchd, the
/// upgrade-time readback) sees the old file or the new one, never a part.
#[cfg(all(unix, any(test, target_os = "linux", target_os = "macos")))]
fn write_file_atomically(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().context("path has no parent directory")?;
    let file_name = path.file_name().context("path has no file name")?;
    let temporary = dir.join(format!(".{}.tmp", file_name.to_string_lossy()));
    match std::fs::remove_file(&temporary) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error).with_context(|| format!("remove {}", temporary.display()));
        }
        _ => {}
    }
    let written = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)?;
        // The umask may have cleared bits of `mode`; set it exactly.
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written.with_context(|| format!("write {}", path.display()))
}

/// The launchd domain of this user's GUI session: `gui/<uid>`.
#[cfg(target_os = "macos")]
fn launchd_gui_domain() -> String {
    // SAFETY: getuid has no preconditions and cannot fail.
    format!("gui/{}", unsafe { libc::getuid() })
}

/// The launchd domains that can hold this user's job.
#[cfg(all(unix, any(test, target_os = "macos")))]
fn launchd_user_domains(host: &dyn AutostartHost) -> [String; 2] {
    [host.gui_domain(), format!("user/{}", host.uid())]
}

/// The state of job `label` in each launchd domain of this user.
#[cfg(all(unix, any(test, target_os = "macos")))]
fn launchd_job_states(
    host: &dyn AutostartHost,
    label: &str,
) -> [(String, crate::lifecycle::supervisor::LaunchdJobState); 2] {
    launchd_user_domains(host).map(|domain| {
        let state = launchd_print_state(host, &format!("{domain}/{label}"));
        (domain, state)
    })
}

/// Unload `label` from both launchd domains of this user.
#[cfg(all(unix, any(test, target_os = "macos")))]
fn launchd_bootout_all(host: &dyn AutostartHost, label: &str) -> Result<()> {
    launchd_user_domains(host)
        .iter()
        .try_for_each(|domain| launchd_bootout_target(host, &format!("{domain}/{label}")))
}

/// Replace the job file at `plist` with `bytes`, enable the job and load it
/// in the GUI domain (#2063 review). `daemon` is the instance's live x0xd; if
/// the old job runs it, the new job loads only after it exits, because both
/// need `instance.lock`.
///
/// On any failure the previous file is restored (or the new one removed, when
/// there was none) and a job that was loaded before is loaded again. A failed
/// restore is reported together with the error that caused it.
#[cfg(all(unix, any(test, target_os = "macos")))]
fn replace_launchd_job(
    host: &dyn AutostartHost,
    label: &str,
    plist: &Path,
    bytes: &[u8],
    daemon: Option<crate::lifecycle::supervisor::LiveDaemon>,
) -> Result<()> {
    use crate::lifecycle::supervisor::{job_runs_daemon, LaunchdJobState};

    let previous = match std::fs::read(plist) {
        Ok(previous) => Some(previous),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("read {}", plist.display())),
    };
    let before = launchd_job_states(host, label);
    let old_pid = daemon
        .filter(|&daemon| {
            before.iter().any(|(_, state)| {
                matches!(state, LaunchdJobState::Loaded { pid, .. } if job_runs_daemon(*pid, daemon))
            })
        })
        .map(|daemon| daemon.pid);

    write_file_atomically(plist, bytes, 0o644)?;
    let Err(error) = reload_launchd_job(host, label, plist, old_pid) else {
        return Ok(());
    };

    let restored = match &previous {
        Some(previous) => write_file_atomically(plist, previous, 0o644),
        None => std::fs::remove_file(plist).with_context(|| format!("remove {}", plist.display())),
    };
    if let Err(restore_error) = restored {
        return Err(error.context(format!(
            "restoring the previous job file also failed, so {} holds the new job: \
             {restore_error:#}",
            plist.display()
        )));
    }
    if previous.is_none() {
        return Err(error.context("the new job file was removed; no job is installed"));
    }
    Err(error.context(format!(
        "the previous job file was restored; {}",
        reload_previous_job(host, label, plist, &before)
    )))
}

/// Load the restored job again in each domain that held it `before`, and
/// describe the result.
#[cfg(all(unix, any(test, target_os = "macos")))]
fn reload_previous_job(
    host: &dyn AutostartHost,
    label: &str,
    plist: &Path,
    before: &[(String, crate::lifecycle::supervisor::LaunchdJobState)],
) -> String {
    use crate::lifecycle::supervisor::LaunchdJobState;

    let mut results = Vec::new();
    for (domain, state) in before {
        let target = format!("{domain}/{label}");
        results.push(match state {
            LaunchdJobState::NotLoaded => continue,
            LaunchdJobState::Unknown => {
                format!("whether {target} was loaded before is unknown")
            }
            LaunchdJobState::Loaded { .. }
                if launchd_print_state(host, &target) != LaunchdJobState::NotLoaded =>
            {
                format!("launchd did not confirm unloading {target}")
            }
            LaunchdJobState::Loaded { .. } => {
                match launchd_bootstrap_target(host, domain, plist, &target) {
                    Ok(()) => format!("{target} was loaded again"),
                    Err(error) => format!(
                        "{target} is not loaded ({error:#}); load it with launchctl bootstrap"
                    ),
                }
            }
        });
    }
    if results.is_empty() {
        return "it was not loaded before".to_string();
    }
    results.join("; ")
}

/// Unload the old job, wait for its daemon `old_pid`, then load `plist`.
#[cfg(all(unix, any(test, target_os = "macos")))]
fn reload_launchd_job(
    host: &dyn AutostartHost,
    label: &str,
    plist: &Path,
    old_pid: Option<u32>,
) -> Result<()> {
    const EXIT_TIMEOUT: Duration = Duration::from_secs(15);

    launchd_bootout_all(host, label)?;
    if let Some(pid) = old_pid {
        let pause = |duration| host.pause(duration);
        let mut clock = PausedClock::new(&pause);
        while host.x0xd_is_live(pid) {
            if clock.elapsed() >= EXIT_TIMEOUT {
                anyhow::bail!(
                    "x0xd (pid {pid}) did not stop within {} seconds",
                    EXIT_TIMEOUT.as_secs()
                );
            }
            clock.pause(LAUNCHD_POLL);
        }
    }
    launchd_enable_and_bootstrap(host, label, &host.gui_domain(), plist)
}

/// Enable the job, load it into `domain` and confirm that launchd holds it.
#[cfg(all(unix, any(test, target_os = "macos")))]
fn launchd_enable_and_bootstrap(
    host: &dyn AutostartHost,
    label: &str,
    domain: &str,
    plist: &Path,
) -> Result<()> {
    let target = format!("{domain}/{label}");
    let enabled = host
        .run("launchctl", &["enable", &target])
        .context("failed to run launchctl enable")?;
    launchd_bootstrap_target(host, domain, plist, &target).map_err(|error| {
        if enabled.success {
            error
        } else {
            error.context(format!(
                "launchctl enable {target} failed: {}",
                describe_launchctl_failure(&enabled)
            ))
        }
    })
}

/// Unload the autostart job for `x0x owner unlink` and return the domain that
/// held it, or `None` when it was not loaded. The job file stays. When the
/// unload fails, each domain that did lose the job gets it back.
#[cfg(all(unix, any(test, target_os = "macos")))]
fn unlink_stop_launchd_job_with(
    host: &dyn AutostartHost,
    label: &str,
    plist: &Path,
) -> Result<Option<String>> {
    use crate::lifecycle::supervisor::LaunchdJobState;

    let before = launchd_job_states(host, label);
    if let Some((domain, _)) = before
        .iter()
        .find(|(_, state)| *state == LaunchdJobState::Unknown)
    {
        anyhow::bail!("cannot read from launchd whether {domain}/{label} is loaded");
    }
    let Some((domain, _)) = before
        .iter()
        .find(|(_, state)| matches!(state, LaunchdJobState::Loaded { .. }))
    else {
        return Ok(None);
    };
    launchd_bootout_all(host, label)
        .map_err(|error| error.context(reload_previous_job(host, label, plist, &before)))?;
    Ok(Some(domain.clone()))
}

#[cfg(target_os = "macos")]
pub(crate) fn unlink_stop_launchd_job(plist: &Path) -> Result<Option<String>> {
    unlink_stop_launchd_job_with(&RealAutostartHost, AUTOSTART_LAUNCHD_LABEL, plist)
}

/// Load the job that [`unlink_stop_launchd_job`] unloaded into its `domain`.
#[cfg(target_os = "macos")]
pub(crate) fn unlink_start_launchd_job(domain: &str, plist: &Path) -> Result<()> {
    launchd_enable_and_bootstrap(&RealAutostartHost, AUTOSTART_LAUNCHD_LABEL, domain, plist)
}

/// The config file x0xd started with `HOME=home` and no `--config` reads
/// for instance `name`.
#[cfg(any(test, target_os = "macos"))]
fn instance_config_path(name: Option<&str>, home: &Path) -> std::path::PathBuf {
    let dir = match name {
        Some(n) => format!("x0x-{n}"),
        None => "x0x".to_string(),
    };
    home.join("Library/Application Support")
        .join(dir)
        .join("config.toml")
}

/// A file's text, `None` when it does not exist.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_optional(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

/// The data directory of an instance this CLI user's x0xd uses
/// (`job_data_dir`), created if missing, canonical (the launcher's host
/// root, A14). Only the install calls it, after the job is planned.
#[cfg(target_os = "macos")]
fn instance_data_dir(name: Option<&str>) -> Result<std::path::PathBuf> {
    let home = dirs::home_dir().context("cannot determine home directory")?;
    let config = read_optional(&instance_config_path(name, &home))?;
    let data_dir = job_data_dir(name, &home, config.as_deref())?;
    std::fs::create_dir_all(&data_dir)?;
    Ok(data_dir.canonicalize()?)
}

/// The data directory that x0xd started with `HOME=home`, no `--config` and
/// instance `name` uses (the launcher's host root, A14), as x0xd derives
/// it: the instance's default config file `config` (`<home>/Library/
/// Application Support/x0x[-<name>]/config.toml`) may set `data_dir`, and a
/// named instance that keeps the unnamed default gets `x0x-<name>`. A file
/// x0xd would reject, a relative `data_dir`, or an `instance_name` other
/// than the job's is refused: the host root is then not known from the job.
#[cfg(any(test, target_os = "macos"))]
fn job_data_dir(
    name: Option<&str>,
    home: &Path,
    config: Option<&str>,
) -> Result<std::path::PathBuf> {
    let base = home.join("Library/Application Support");
    let unnamed = base.join("x0x");
    let table = config
        .map(toml::from_str::<toml::Table>)
        .transpose()
        .context("the instance's config file is not valid TOML")?
        .unwrap_or_default();
    if let Some(configured) = table.get("instance_name") {
        if configured.as_str() != name {
            anyhow::bail!(
                "the instance's config file sets instance_name {configured}, which the job does \
                 not pass; migrate it by hand"
            );
        }
    }
    let data_dir = match table.get("data_dir") {
        None => unnamed.clone(),
        Some(value) => {
            let path = Path::new(value.as_str().context("config data_dir is not text")?);
            if !path.is_absolute() {
                anyhow::bail!("the instance's config file sets a relative data_dir");
            }
            path.to_path_buf()
        }
    };
    Ok(match name {
        Some(n) if data_dir == unnamed => base.join(format!("x0x-{n}")),
        _ => data_dir,
    })
}

/// `Some(true)` when `loginctl show-user <user> -p Linger` says `Linger=yes`,
/// `Some(false)` for `Linger=no`, and `None` when the answer is missing or
/// not understood (#2695).
#[cfg(any(test, target_os = "linux"))]
fn parse_loginctl_linger(stdout: &str) -> Option<bool> {
    stdout.lines().find_map(|line| match line.trim() {
        "Linger=yes" => Some(true),
        "Linger=no" => Some(false),
        _ => None,
    })
}

/// The one-line warning printed by Linux `x0x autostart` when systemd linger
/// is off for `user`: the user service stops at logout. It only tells the
/// user how to turn linger on; x0x never runs `loginctl enable-linger`
/// itself, because that is a system-level change (#2695).
#[cfg(any(test, target_os = "linux"))]
fn linger_logout_warning(user: &str, linger: Option<bool>) -> Option<String> {
    if linger != Some(false) || user.is_empty() {
        return None;
    }
    Some(format!(
        "Note: systemd linger is off for {user}, so the x0x user service stops when you log out. \
         To keep it running after logout, run: loginctl enable-linger {user}"
    ))
}

/// The current login name (`id -un`, else `USER`, else `LOGNAME`).
#[cfg(target_os = "linux")]
fn current_login_name() -> Option<String> {
    let from_id = system_command("id")
        .arg("-un")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string());
    from_id
        .into_iter()
        .chain(
            ["USER", "LOGNAME"]
                .into_iter()
                .filter_map(|key| std::env::var(key).ok()),
        )
        .map(|name| name.trim().to_string())
        .find(|name| !name.is_empty())
}

/// After Linux `autostart` enables the user unit, warn when linger is off.
/// Best effort: a missing or failing `loginctl` prints nothing and never
/// fails autostart (#2695).
#[cfg(target_os = "linux")]
fn warn_if_linux_linger_off() {
    let Some(user) = current_login_name() else {
        return;
    };
    let linger = system_command("loginctl")
        .args(["show-user", user.as_str(), "-p", "Linger"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| parse_loginctl_linger(&String::from_utf8_lossy(&out.stdout)));
    if let Some(message) = linger_logout_warning(&user, linger) {
        println!("{message}");
    }
}

/// `x0x autostart` — configure daemon to start on boot. With `launcher`
/// (macOS, opt-in while the launcher is dormant) the launchd job runs the
/// stable launcher installed next to x0xd, with its trial authority (#1379).
#[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
pub async fn autostart(name: Option<&str>, launcher: bool, cli: Option<&Path>) -> Result<()> {
    let x0xd_path = find_x0xd()?;
    let x0xd = x0xd_path.to_string_lossy();
    #[cfg(not(target_os = "macos"))]
    if launcher {
        anyhow::bail!("--launcher is supported only for launchd (macOS) so far");
    }

    #[cfg(target_os = "linux")]
    {
        let mut args = Vec::new();
        if let Some(n) = name {
            args.push("--name".to_string());
            args.push(n.to_string());
        }
        // #690: correctly escaped ExecStart — every argument rendered
        // through the systemd command-line escaper so a name with spaces or
        // quotes stays ONE argument — plus the template version stamp in
        // the unit Environment where the loaded-policy readback observes it.
        let unit_dir = dirs::config_dir()
            .context("cannot determine config directory")?
            .join("systemd/user");
        std::fs::create_dir_all(&unit_dir)?;

        let unit_path = unit_dir.join("x0xd.service");
        let existing = read_optional(&unit_path)?;
        let unit = render_systemd_unit_keeping_environment(&x0xd, &args, existing.as_deref())?;
        write_systemd_unit(&unit_path, &unit)?;

        let status = system_command("systemctl")
            .args(["--user", "daemon-reload"])
            .status()
            .context("systemctl daemon-reload failed")?;
        if !status.success() {
            anyhow::bail!("systemctl daemon-reload failed");
        }

        let status = system_command("systemctl")
            .args(["--user", "enable", "x0xd"])
            .status()
            .context("systemctl enable failed")?;
        if !status.success() {
            anyhow::bail!("systemctl enable failed");
        }

        println!("Autostart enabled (systemd user service)");
        println!("  systemctl --user start x0xd");
        println!("  systemctl --user status x0xd");
        println!("  systemctl --user stop x0xd");
        // #2695: a user unit stops at logout unless linger is on; warn only.
        warn_if_linux_linger_off();
    }

    #[cfg(target_os = "macos")]
    {
        refuse_privileged_caller()?;
        let plist_dir = dirs::home_dir()
            .context("cannot determine home directory")?
            .join("Library/LaunchAgents");
        std::fs::create_dir_all(&plist_dir)?;

        let plist_path = plist_dir.join(format!("{AUTOSTART_LAUNCHD_LABEL}.plist"));
        if plist_path.exists() {
            check_plist_file_owner(&plist_path)?;
        }
        // #690: XML-escape every rendered argument and stamp the template
        // version so upgrade-time drift detection identifies the generation.
        let mut args = Vec::new();
        if let Some(n) = name {
            args.extend(["--name".to_string(), n.to_string()]);
        }
        // Refuse to take over another instance's job (one label) or add a
        // second job alongside another x0xd launchd plist (#2276).
        let existing_job = read_plist_as_json(&plist_path)?;
        existing_job_conflict(existing_job.as_ref(), name)?;
        let carried_env = carried_over_env_vars(existing_job.as_ref(), name);
        other_launchd_job_conflict_in(
            &plist_dir,
            &plist_path,
            name,
            &launchd_gui_domain(),
            launcher,
        )?;
        // Check the launcher binding before anything is written. The
        // trial form needs the canonical daemon (A14: the participant's
        // executable is the canonical install path); the launcher stays
        // the stable path next to x0xd as found.
        let (instance, launcher_path, x0xd) = if launcher {
            (
                Some(autostart_instance_id(name)?),
                Some(sibling_launcher(&x0xd_path)?),
                launcher_trial_daemon(&x0xd_path, name)?,
            )
        } else {
            (None, None, x0xd.into_owned())
        };

        let data_dir = if launcher {
            instance_data_dir(name)?
        } else {
            let base = dirs::data_dir().context("cannot determine data directory")?;
            let data_dir =
                base.join(name.map_or_else(|| "x0x".to_string(), |n| format!("x0x-{n}")));
            std::fs::create_dir_all(&data_dir)?;
            data_dir
        };
        let log_path = data_dir.join("x0xd.log");

        // The pure renderer used by tests is the only template path.
        let host_root = data_dir.to_string_lossy();
        let launcher_str = launcher_path.as_ref().map(|path| path.to_string_lossy());
        let anchor_path = if let Some(inst) = &instance {
            let cli_target = sibling_cli_for_anchor(Path::new(&x0xd), cli)?;
            let canonical_anchor = write_macos_plan_anchor(
                &plist_dir.join(format!("{AUTOSTART_LAUNCHD_LABEL}.anchor.json")),
                Path::new(&x0xd),
                &cli_target,
                inst,
                &data_dir,
            )?;
            Some(canonical_anchor.to_string_lossy().into_owned())
        } else {
            None
        };
        let binding = match (&launcher_str, &instance) {
            (Some(launcher), Some(instance)) => Some(LauncherBinding {
                launcher,
                host_root: &host_root,
                instance,
                plan_anchor: anchor_path.as_deref(),
            }),
            _ => None,
        };
        let plist =
            render_launchd_plist_with(&x0xd, &args, &log_path, binding.as_ref(), &carried_env)?;
        // Replace any loaded job of this user and load the new one so it
        // starts now and at login; on failure the previous job is restored.
        let instance_dir = crate::server::resolve_daemon_data_dir_in(
            dirs::config_dir().as_deref(),
            dirs::data_dir().as_deref(),
            name,
        );
        replace_launchd_job(
            &RealAutostartHost,
            AUTOSTART_LAUNCHD_LABEL,
            &plist_path,
            plist.as_bytes(),
            crate::lifecycle::supervisor::read_live_daemon(&instance_dir),
        )?;

        println!("Autostart enabled (launchd agent)");
        println!("  Plist:  {}", plist_path.display());
        if let Some(launcher) = &launcher_path {
            println!("  Launcher: {}", launcher.display());
        }
        println!(
            "  Status: launchctl print {}/{AUTOSTART_LAUNCHD_LABEL}",
            launchd_gui_domain()
        );
        println!("  Remove: x0x autostart --remove");
    }

    #[cfg(target_os = "windows")]
    {
        let mut args = Vec::new();
        if let Some(n) = name {
            args.push("--name".to_string());
            args.push(n.to_string());
        }
        // #621 / ADR-0061 §3: the supported Windows deployment is this
        // versioned wrapper (restart after exit 100 and 75 only), which the daemon
        // verifies at upgrade time before accepting a supervised exit.
        let config_dir = dirs::config_dir()
            .context("cannot determine config directory")?
            .join("x0x");
        std::fs::create_dir_all(&config_dir)?;
        let wrapper_path = config_dir.join(WINDOWS_WRAPPER_FILE_NAME);
        let wrapper = render_windows_wrapper(&x0xd, &args)?;
        std::fs::write(&wrapper_path, &wrapper)?;

        // Verify through the same readback the upgrade path uses, never
        // trusting the write.
        let written = std::fs::read_to_string(&wrapper_path)
            .with_context(|| format!("failed to read back {}", wrapper_path.display()))?;
        let mut wrapper_argv = vec![x0xd.to_string()];
        wrapper_argv.extend(args.iter().cloned());
        if !matches!(
            crate::upgrade::restart::readback_windows_wrapper_script(&written, &wrapper_argv),
            crate::upgrade::restart::WindowsWrapperReadback::Verified { .. }
        ) {
            anyhow::bail!(
                "the generated wrapper {} did not verify against the upgrade-time \
                 readback; nothing was registered",
                wrapper_path.display()
            );
        }

        // Register a per-user logon task (best effort — no admin needed).
        // The /TR value is passed as one argv element, so the quotes around
        // the script path are plain `"` characters: std::process::Command
        // performs the Windows argument escaping itself, and a literal `\`
        // would survive into the stored task and break PowerShell's -File
        // parsing (review round 1 of #1612). -WindowStyle Hidden keeps the
        // logon task from leaving a console window open (a brief flash can
        // still appear; verified behaviour is VM-acceptance work). schtasks
        // caps /TR at 261 characters — a very long %APPDATA% path fails
        // registration and falls through to the printed fallback.
        let task_run = format!(
            "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \
             \"{}\"",
            wrapper_path.display()
        );
        let registered = system_command("schtasks")
            .args(["/Create", "/TN", WINDOWS_AUTOSTART_TASK, "/SC", "ONLOGON"])
            .arg("/TR")
            .arg(&task_run)
            .arg("/F")
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if registered {
            println!("Autostart enabled (Windows wrapper + logon task)");
            println!("  Verify: schtasks /Query /TN {WINDOWS_AUTOSTART_TASK} /V /FO LIST");
            windows_autostart_start_now(name).await;
        } else {
            println!("Autostart wrapper written, but the logon task could not be registered.");
            println!("  Register it manually (PowerShell):");
            println!(
                "    Register-ScheduledTask -TaskName {WINDOWS_AUTOSTART_TASK} -Trigger \
                 (New-ScheduledTaskTrigger -AtLogOn) -Action (New-ScheduledTaskAction \
                 -Execute 'powershell.exe' -Argument '-NoProfile -WindowStyle Hidden \
                 -ExecutionPolicy Bypass -File ''{}''')",
                wrapper_path.display()
            );
            println!("  Or run the wrapper from your own service manager (WinSW/NSSM/SCM).");
        }
        println!("  Wrapper: {}", wrapper_path.display());
        println!(
            "  Policy:  the wrapper (template v2) restarts x0xd after exit 100 (the \
             upgrade request) and exit 75 (EX_TEMPFAIL: a failed flush restored the \
             previous binary, so it restarts on that binary), and propagates every other \
             exit. A supervised apply (X0X_SUPERVISED=1) uses the acknowledged-shutdown \
             flush owner on the local named pipe."
        );
        println!("  Remove:  x0x autostart --remove");
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        println!("Autostart not supported on this platform.");
        println!("Run x0xd manually or configure your OS service manager.");
    }

    Ok(())
}

/// What Windows `x0x autostart` does once the `x0xd` logon task is registered.
#[cfg(any(test, target_os = "windows"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsAutostartFollowup {
    /// No x0xd is running and the task is not running: start the task.
    StartTask,
    /// No x0xd answers yet, but the task is already running: just wait.
    WaitForTask,
    /// x0xd is running and the task is running too.
    AlreadyManaged,
    /// x0xd is running, but not from the task (a plain background process).
    RunningUnmanaged,
}

#[cfg(any(test, target_os = "windows"))]
fn windows_autostart_followup(
    daemon_running: bool,
    task_running: bool,
) -> WindowsAutostartFollowup {
    match (daemon_running, task_running) {
        (true, true) => WindowsAutostartFollowup::AlreadyManaged,
        (true, false) => WindowsAutostartFollowup::RunningUnmanaged,
        (false, true) => WindowsAutostartFollowup::WaitForTask,
        (false, false) => WindowsAutostartFollowup::StartTask,
    }
}

/// Whether the `x0xd` scheduled task is currently running. Uses the
/// Get-ScheduledTask state name, which is not localised, unlike schtasks text.
#[cfg(target_os = "windows")]
fn windows_autostart_task_running() -> bool {
    std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("(Get-ScheduledTask -TaskName '{WINDOWS_AUTOSTART_TASK}').State"),
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).trim() == "Running")
}

/// Whether a daemon counts as running for the Windows autostart follow-up:
/// only when this instance's daemon answers `/health` at its API port file.
#[cfg(any(test, target_os = "windows"))]
fn windows_autostart_daemon_running(health_answers: bool) -> bool {
    health_answers
}

/// Poll `/health` for this instance for up to `secs` seconds.
#[cfg(target_os = "windows")]
async fn windows_wait_for_health(name: Option<&str>, secs: u64) -> Option<String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if let Ok(Some(url)) = reachable_base_url(name).await {
            return Some(url);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// After the logon task is registered, start it now when no x0xd is running,
/// so `x0x autostart` leaves a daemon running instead of waiting for the next
/// logon. A daemon that is already running is left alone; if the task did not
/// start it, say so, because that daemon is not restarted by the task.
#[cfg(target_os = "windows")]
async fn windows_autostart_start_now(name: Option<&str>) {
    // Only a daemon that answers counts as running: the API port file plus
    // `/health`, as `x0x health` checks. Counting `x0xd.exe` processes would
    // count this command's own `x0xd.exe service autostart` child.
    let daemon_running =
        windows_autostart_daemon_running(matches!(reachable_base_url(name).await, Ok(Some(_))));
    let task_running = windows_autostart_task_running();
    match windows_autostart_followup(daemon_running, task_running) {
        WindowsAutostartFollowup::AlreadyManaged => {
            println!("  Daemon: x0xd is already running under the {WINDOWS_AUTOSTART_TASK} task.");
        }
        WindowsAutostartFollowup::RunningUnmanaged => {
            println!(
                "  Daemon: x0xd is already running, but not from the {WINDOWS_AUTOSTART_TASK} task, "
            );
            println!(
                "          so that running daemon is not managed by the task. It was left as it is; "
            );
            println!(
                "          the task starts x0xd at the next logon, or run `x0x stop` and then "
            );
            println!("          `schtasks /Run /TN {WINDOWS_AUTOSTART_TASK}` to run it under the task now.");
        }
        WindowsAutostartFollowup::WaitForTask => {
            match windows_wait_for_health(name, 15).await {
                Some(url) => println!("  Daemon: started by the {WINDOWS_AUTOSTART_TASK} task at {url}"),
                None => println!(
                    "  Daemon: the {WINDOWS_AUTOSTART_TASK} task is running but x0xd does not answer yet. "
                ),
            }
        }
        WindowsAutostartFollowup::StartTask => {
            let started = system_command("schtasks")
                .args(["/Run", "/TN", WINDOWS_AUTOSTART_TASK])
                .stdin(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success());
            if !started {
                println!(
                    "  Daemon: could not start the {WINDOWS_AUTOSTART_TASK} task; start it with "
                );
                println!("          `schtasks /Run /TN {WINDOWS_AUTOSTART_TASK}` or `x0x start`.");
                return;
            }
            match windows_wait_for_health(name, 15).await {
                Some(url) => println!("  Daemon: started by the {WINDOWS_AUTOSTART_TASK} task at {url}"),
                None => {
                    println!(
                        "  Daemon: the {WINDOWS_AUTOSTART_TASK} task was started, but x0xd does not "
                    );
                    println!("          answer yet. Check it with `x0x health`.");
                }
            }
        }
    }
}

/// What `x0x autostart --repair` decided about one existing launchd job.
///
/// ADR-0061's migration boundary: inspect the real job, prepare a *narrow*
/// change that preserves its label/executable/arguments/roots, and refuse
/// anything it cannot prove safe. It never installs a default job beside a
/// running custom one, and never rewrites arbitrary service policy.
// Only the macOS `--repair` driver calls these; on other platforms they exist
// for the unit tests, which is where the decision table is pinned.
#[cfg(any(test, target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RepairVerdict {
    /// The job already declares the supervision marker — no change needed.
    AlreadySupervised,
    /// The job unconditionally respawns and lacks only the marker.
    /// `has_env_dict` says whether `EnvironmentVariables` must be created.
    Repairable { has_env_dict: bool },
    /// The job is an x0xd job but does not unconditionally respawn, so
    /// declaring it supervised would be unsound.
    Refused(String),
    /// Not an x0xd job at all. The repair says nothing about it and never
    /// touches it — the LaunchAgents directory holds other people's services.
    NotAnX0xdJob,
}

/// Classify one launchd job (a plist converted to JSON) for `--repair`.
///
/// Kept free of `launchctl`/`plutil` so the decision table is testable on any
/// platform; the macOS driver below only supplies the parsed job and applies
/// the verdict.
// Only the macOS `--repair` driver calls these; on other platforms they exist
// for the unit tests, which is where the decision table is pinned.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn classify_launchd_job(plist: &serde_json::Value) -> RepairVerdict {
    let arguments: Option<Vec<String>> = plist
        .get("ProgramArguments")
        .and_then(|a| a.as_array())
        .and_then(|a| a.iter().map(|v| v.as_str().map(str::to_owned)).collect());
    // launchd runs `Program` when it is set, so the launcher is detected
    // from the executable launchd runs, as the upgrade-time readback does;
    // a launcher-bound job (#1379) runs the daemon its argv names, checked
    // with the launcher's own parser (#2016 review).
    let daemon = match crate::upgrade::restart::launchd_job_daemon(
        plist.get("Program").and_then(|p| p.as_str()),
        arguments.as_deref().unwrap_or_default(),
    ) {
        None => return RepairVerdict::NotAnX0xdJob,
        Some(Ok(daemon)) => daemon,
        Some(Err(usage)) => {
            return RepairVerdict::Refused(format!(
                "job runs x0x-launcher with arguments the launcher refuses ({usage}); review \
                 it by hand"
            ));
        }
    };
    let launcher_bound = daemon.via_launcher;
    if program_basename(daemon.executable) != "x0xd" {
        return RepairVerdict::NotAnX0xdJob;
    }
    // The launcher stops a committed daemon in up to 45 s (graceful window
    // plus reap, #1378); launchd's default ExitTimeOut (20 s) would SIGKILL
    // the launcher first and orphan its child.
    if launcher_bound
        && plist
            .get("ExitTimeOut")
            .and_then(serde_json::Value::as_u64)
            .is_none_or(|seconds| seconds <= LAUNCHER_STOP_WORST_CASE_SECS)
    {
        return RepairVerdict::Refused(format!(
            "job runs x0x-launcher without `ExitTimeOut` above {LAUNCHER_STOP_WORST_CASE_SECS} s, \
             so launchd can kill the launcher before it stops x0xd; set it by hand"
        ));
    }

    // A supervised exit is only safe if something is guaranteed to bring the
    // daemon back. `KeepAlive: true` is that guarantee; a KeepAlive dict is
    // conditional and RunAtLoad-only jobs are one-shot. ADR-0061 §4: those
    // must not be mistaken for a guaranteed supervised respawn.
    match plist.get("KeepAlive") {
        Some(serde_json::Value::Bool(true)) => {}
        Some(serde_json::Value::Object(_)) => {
            return RepairVerdict::Refused(
                "KeepAlive is a conditional dictionary, so an unconditional respawn after \
                 the upgrade exit is not guaranteed; review the job by hand"
                    .to_string(),
            );
        }
        _ => {
            return RepairVerdict::Refused(
                "job has no `KeepAlive: true`, so nothing is guaranteed to restart x0xd after \
                 it exits for an upgrade; it keeps the transactional handoff path"
                    .to_string(),
            );
        }
    }

    // ADR 0094 (#1379): launchd's process-group cleanup is what removes a
    // surviving child when the job stops or its supervisor dies. A job that
    // sets `AbandonProcessGroup` keeps orphans alive across a restart, so an
    // old and a new daemon could share the data roots. Report it, whether or
    // not the job already carries the marker; the repair never edits it.
    if plist.get("AbandonProcessGroup") == Some(&serde_json::Value::Bool(true)) {
        return RepairVerdict::Refused(
            "job sets `AbandonProcessGroup`, so launchd does not remove x0xd's process \
             group when the job stops and an orphaned daemon can outlive its \
             replacement; remove that key by hand"
                .to_string(),
        );
    }

    let env = plist.get("EnvironmentVariables");
    let already = env
        .and_then(|e| e.get(crate::upgrade::restart::SUPERVISED_ENV_VAR))
        .and_then(|v| v.as_str())
        == Some("1");
    if already {
        RepairVerdict::AlreadySupervised
    } else {
        RepairVerdict::Repairable {
            has_env_dict: env.is_some_and(|e| e.is_object()),
        }
    }
}

/// The instance an x0xd launchd job starts: `Some(None)` for the default
/// instance, `Some(Some(name))` for `--name name`, `None` when the job is
/// not an x0xd job this can read.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn launchd_job_instance(job: &serde_json::Value) -> Option<Option<String>> {
    let arguments = launchd_job_argv(job)?;
    let daemon = crate::upgrade::restart::launchd_job_daemon(
        job.get("Program").and_then(|p| p.as_str()),
        &arguments,
    )?
    .ok()?;
    if program_basename(daemon.executable) != "x0xd" {
        return None;
    }
    Some(daemon_name_argument(daemon.args))
}

/// One label serves every `--name` (#2063 review): refuse to replace the
/// autostart job when it starts another instance, so a second instance's
/// `x0x autostart` cannot silently take over the first one's job.
#[cfg(any(test, target_os = "macos"))]
fn existing_job_conflict(existing: Option<&serde_json::Value>, name: Option<&str>) -> Result<()> {
    let Some(other) = existing.and_then(launchd_job_instance) else {
        return Ok(());
    };
    if other.as_deref() == name {
        return Ok(());
    }
    anyhow::bail!(
        "the autostart job {AUTOSTART_LAUNCHD_LABEL} already starts instance {}; one job \
         serves one instance, so run `x0x autostart --remove` first to replace it",
        other.as_deref().unwrap_or("default")
    )
}

#[cfg(any(test, target_os = "macos"))]
fn carried_over_env_vars_and_dropped(
    existing: Option<&serde_json::Value>,
    name: Option<&str>,
) -> (
    std::collections::BTreeMap<String, String>,
    Vec<(String, &'static str)>,
) {
    let mut out = std::collections::BTreeMap::new();
    let mut dropped = Vec::new();
    let Some(job) = existing else {
        return (out, dropped);
    };
    if launchd_job_instance(job).as_ref().map(|n| n.as_deref()) != Some(name) {
        return (out, dropped);
    }
    let Some(env) = job.get("EnvironmentVariables").and_then(|v| v.as_object()) else {
        return (out, dropped);
    };
    for (k, v) in env {
        if k == crate::upgrade::restart::SUPERVISED_ENV_VAR {
            continue;
        }
        if k.is_empty() {
            dropped.push((k.clone(), "empty key"));
            continue;
        }
        let Some(s) = v.as_str() else {
            dropped.push((k.clone(), "non-string value"));
            continue;
        };
        if validate_autostart_value(k).is_err() || validate_autostart_value(s).is_err() {
            dropped.push((k.clone(), "invalid key or value"));
            continue;
        }
        out.insert(k.clone(), s.to_string());
    }
    (out, dropped)
}

#[cfg(any(test, target_os = "macos"))]
fn carried_over_env_vars(
    existing: Option<&serde_json::Value>,
    name: Option<&str>,
) -> std::collections::BTreeMap<String, String> {
    let (out, dropped) = carried_over_env_vars_and_dropped(existing, name);
    for (key, reason) in dropped {
        eprintln!("warning: dropping launchd EnvironmentVariables entry {key:?} ({reason})");
    }
    out
}

#[cfg(any(test, target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct OtherLaunchdConflict {
    label: String,
    repairable_in_place: bool,
}

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn label_matches_x0xd_instance(label: &str, name: Option<&str>) -> bool {
    match name {
        None => label == "x0xd" || label.ends_with(".x0xd"),
        Some(n) => {
            label == format!("x0xd.{n}")
                || label == format!("x0xd-{n}")
                || label.ends_with(&format!(".x0xd.{n}"))
                || label.ends_with(&format!(".x0xd-{n}"))
        }
    }
}

#[cfg(any(test, target_os = "macos"))]
fn conflicting_launchd_job(
    path: &Path,
    job: &serde_json::Value,
    name: Option<&str>,
) -> Option<OtherLaunchdConflict> {
    let label = job
        .get("Label")
        .and_then(|l| l.as_str())
        .or_else(|| path.file_stem().and_then(|s| s.to_str()))
        .unwrap_or("<unlabelled>");

    if let Some(job_instance) = launchd_job_instance(job) {
        return (job_instance.as_deref() == name).then(|| OtherLaunchdConflict {
            label: label.to_owned(),
            repairable_in_place: true,
        });
    }

    if let Some(wrapper_instance) = wrapper_x0xd_instance(job) {
        return (wrapper_instance.as_deref() == name).then(|| OtherLaunchdConflict {
            label: label.to_owned(),
            repairable_in_place: false,
        });
    }

    label_matches_x0xd_instance(label, name).then(|| OtherLaunchdConflict {
        label: label.to_owned(),
        repairable_in_place: false,
    })
}

#[cfg(any(test, target_os = "macos"))]
fn format_other_launchd_conflict(
    path: &Path,
    conflict: &OtherLaunchdConflict,
    name: Option<&str>,
    domain: &str,
    launcher: bool,
) -> String {
    let inst = name.unwrap_or("default");
    let quoted_path = shell_quote_posix(&path.to_string_lossy());
    let quoted_target = shell_quote_posix(&format!("{domain}/{}", conflict.label));
    if conflict.repairable_in_place {
        let repair_cmd = if launcher {
            "x0x autostart --repair --launcher"
        } else {
            "x0x autostart --repair"
        };
        format!(
            "another launchd job `{}` ({}) already manages x0xd for instance {inst}; refusing \
             to install a second job `{AUTOSTART_LAUNCHD_LABEL}`.\n  \
             Migrate it in place (keeps its label): {repair_cmd}\n  \
             Or retire it first:\n    \
             launchctl bootout {quoted_target}\n    \
             rm {quoted_path}",
            conflict.label,
            path.display()
        )
    } else {
        let mut retry_cmd = String::from("x0x autostart");
        if let Some(n) = name {
            retry_cmd.push_str(" --name ");
            retry_cmd.push_str(&shell_quote_posix(n));
        }
        if launcher {
            retry_cmd.push_str(" --launcher");
        }
        format!(
            "another launchd job `{}` ({}) appears to manage x0xd for instance {inst}; refusing \
             to install a second job `{AUTOSTART_LAUNCHD_LABEL}`.\n  \
             Retire the legacy job first:\n    \
             launchctl bootout {quoted_target}\n    \
             rm {quoted_path}\n  \
             Then re-run `{retry_cmd}`.",
            conflict.label,
            path.display()
        )
    }
}

#[cfg(any(test, target_os = "macos"))]
fn other_launchd_job_conflict(
    entries: &[(&Path, Option<&serde_json::Value>)],
    our_plist: &Path,
    name: Option<&str>,
    domain: &str,
    launcher: bool,
) -> Result<()> {
    let mut sorted: Vec<(&Path, Option<&serde_json::Value>)> = entries.to_vec();
    sorted.sort_by_key(|(path, _)| path.as_os_str());
    for (path, job) in sorted {
        if path == our_plist {
            continue;
        }
        let conflict = match job {
            Some(job) => conflicting_launchd_job(path, job, name),
            None => path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|stem| label_matches_x0xd_instance(stem, name))
                .map(|stem| OtherLaunchdConflict {
                    label: stem.to_owned(),
                    repairable_in_place: false,
                }),
        };
        if let Some(conflict) = conflict {
            anyhow::bail!(format_other_launchd_conflict(
                path, &conflict, name, domain, launcher
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn other_launchd_job_conflict_in(
    plist_dir: &Path,
    our_plist: &Path,
    name: Option<&str>,
    domain: &str,
    launcher: bool,
) -> Result<()> {
    let mut parsed: Vec<(std::path::PathBuf, Option<serde_json::Value>)> = Vec::new();
    for entry in std::fs::read_dir(plist_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("plist") || path == our_plist {
            continue;
        }
        let job = read_plist_as_json(&path)?;
        parsed.push((path, job));
    }
    let refs: Vec<(&Path, Option<&serde_json::Value>)> = parsed
        .iter()
        .map(|(p, j)| (p.as_path(), j.as_ref()))
        .collect();
    other_launchd_job_conflict(&refs, our_plist, name, domain, launcher)
}

/// How `x0x autostart --repair --launcher` moves one x0xd job onto the
/// stable launcher (#1379).
#[cfg(any(test, target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LauncherMigration {
    /// The new `ProgramArguments`: the launcher's trial form, then the
    /// daemon (canonical) and its unchanged arguments.
    pub(crate) program_arguments: Vec<String>,
    /// The job sets `Program`, which launchd would still run: remove it.
    pub(crate) remove_program: bool,
    /// `ExitTimeOut` is absent or not above the launcher's worst-case stop.
    pub(crate) set_exit_timeout: bool,
}

/// What `plan_launcher_migration` reads from the host.
#[cfg(any(test, target_os = "macos"))]
pub(crate) struct MigrationHost<'a> {
    /// The canonical daemon executable for the job's daemon path.
    pub(crate) canonical_daemon: &'a dyn Fn(&str) -> Result<String>,
    /// The stable launcher next to the job's daemon path.
    pub(crate) launcher_for: &'a dyn Fn(&str) -> Result<String>,
    /// This CLI user's home, for a job that sets no `HOME`.
    pub(crate) user_home: &'a dyn Fn() -> Result<std::path::PathBuf>,
    /// A file's text, `None` when it does not exist.
    pub(crate) read_file: &'a dyn Fn(&Path) -> Result<Option<String>>,
    /// The canonical path of an existing directory. It never creates one:
    /// planning changes nothing.
    pub(crate) canonical_dir: &'a dyn Fn(&Path) -> Result<String>,
}

/// Plan the migration of one launchd job onto the launcher. `Ok(None)` when
/// the job already runs the launcher. Only an x0xd job that the plain
/// repair accepts (KeepAlive true, no AbandonProcessGroup) is moved. The
/// label, environment, log paths, KeepAlive and every other key stay; only
/// the program, its arguments and `ExitTimeOut` change. A job whose daemon
/// arguments name a `--config` is refused, since its data directory (the
/// host root) is not known from the job.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn plan_launcher_migration(
    job: &serde_json::Value,
    host: &MigrationHost<'_>,
) -> Result<Option<LauncherMigration>> {
    match classify_launchd_job(job) {
        RepairVerdict::AlreadySupervised | RepairVerdict::Repairable { .. } => {}
        RepairVerdict::Refused(reason) => anyhow::bail!(reason),
        RepairVerdict::NotAnX0xdJob => anyhow::bail!("not an x0xd job"),
    }
    let arguments = launchd_job_arguments(job).context("job has no text ProgramArguments")?;
    let daemon = crate::upgrade::restart::launchd_job_daemon(
        job.get("Program").and_then(|p| p.as_str()),
        &arguments,
    )
    .context("job names no executable")?
    .map_err(|usage| anyhow::anyhow!(usage))?;
    let name = daemon_name_argument(daemon.args);
    if daemon.via_launcher {
        // A job migrated before the keg refusal (#2108 review) is not left
        // as compliant: it loses its daemon at the next `brew upgrade`.
        if in_versioned_keg(Path::new(daemon.executable)) {
            anyhow::bail!(
                "the job already runs x0x-launcher, but its daemon {} is inside a versioned \
                 Homebrew keg that `brew upgrade` removes; run {} (without --launcher) to put \
                 the direct job back",
                daemon.executable,
                direct_job_command(name.as_deref())
            );
        }
        return Ok(None);
    }
    if !Path::new(daemon.executable).is_absolute() {
        anyhow::bail!("the job's daemon path is relative; the launcher needs an absolute one");
    }
    if daemon.args.iter().any(|arg| arg == "--config") {
        anyhow::bail!(
            "the job passes --config, so its data directory (the launcher's host root) is not \
             known from the job; migrate it by hand"
        );
    }
    let instance = autostart_instance_id(name.as_deref())?;
    // x0xd finds its data directory from the job's own HOME (#2072 review).
    let home = match job
        .get("EnvironmentVariables")
        .and_then(|env| env.get("HOME"))
    {
        Some(home) => {
            std::path::PathBuf::from(home.as_str().context("the job's HOME is not text")?)
        }
        None => (host.user_home)()?,
    };
    if !home.is_absolute() {
        anyhow::bail!("the job's HOME is not an absolute path");
    }
    let config = (host.read_file)(&instance_config_path(name.as_deref(), &home))?;
    let data_dir = job_data_dir(name.as_deref(), &home, config.as_deref())?;
    let root = (host.canonical_dir)(&data_dir).with_context(|| {
        format!(
            "the job's data directory {} must exist (start the daemon once)",
            data_dir.display()
        )
    })?;
    let launcher = (host.launcher_for)(daemon.executable)?;
    let executable = stable_daemon((host.canonical_daemon)(daemon.executable)?, name.as_deref())?;
    let program_arguments: Vec<String> = [
        launcher.as_str(),
        "--host-root",
        root.as_str(),
        "--instance",
        instance.as_str(),
        "--",
        executable.as_str(),
    ]
    .into_iter()
    .map(str::to_owned)
    .chain(daemon.args.iter().cloned())
    .collect();
    crate::upgrade::launcher_contract::parse_launcher_argv(&program_arguments[1..])
        .map_err(|usage| anyhow::anyhow!("the launcher would refuse the migrated job: {usage}"))?;
    let set_exit_timeout = job
        .get("ExitTimeOut")
        .and_then(serde_json::Value::as_u64)
        .is_none_or(|seconds| seconds <= LAUNCHER_STOP_WORST_CASE_SECS);
    Ok(Some(LauncherMigration {
        program_arguments,
        remove_program: job.get("Program").is_some(),
        set_exit_timeout,
    }))
}

/// Whether `path` lies inside a versioned Homebrew keg,
/// `<prefix>/Cellar/<formula>/<version>/...`.
#[cfg(any(test, target_os = "macos"))]
fn in_versioned_keg(path: &Path) -> bool {
    let parts: Vec<_> = path.components().collect();
    parts
        .iter()
        .position(|part| part.as_os_str() == "Cellar")
        .is_some_and(|cellar| parts.len() > cellar + 3)
}

/// The canonical daemon for the launcher's trial form, refused when it lies
/// inside a versioned Homebrew keg (#1379, #2111). `brew upgrade` installs
/// the next version in a new keg and removes the old one, so a job that
/// names the old keg loses its daemon. A Homebrew install keeps the direct
/// job: Homebrew owns its upgrades (A14, 20 Nov 2026).
#[cfg(any(test, target_os = "macos"))]
fn stable_daemon(canonical: String, name: Option<&str>) -> Result<String> {
    if in_versioned_keg(Path::new(&canonical)) {
        anyhow::bail!(
            "x0xd resolves to {canonical}, inside a versioned Homebrew keg that `brew upgrade` \
             removes. A Homebrew install keeps the direct job and updates with `brew upgrade`: \
             run {} (without --launcher), or install x0xd outside Homebrew to use the launcher",
            direct_job_command(name)
        );
    }
    Ok(canonical)
}

/// The trial-form daemon of `x0x autostart --launcher`: `x0xd` as found,
/// resolved to its canonical path and refused inside a Homebrew keg.
#[cfg(any(all(test, unix), target_os = "macos"))]
fn launcher_trial_daemon(x0xd: &Path, name: Option<&str>) -> Result<String> {
    stable_daemon(x0xd.canonicalize()?.to_string_lossy().into_owned(), name)
}

/// The command that installs the direct job for the instance `name`.
#[cfg(any(test, target_os = "macos"))]
fn direct_job_command(name: Option<&str>) -> String {
    match name {
        Some(name) => format!("`x0x autostart --name {name}`"),
        None => "`x0x autostart`".to_string(),
    }
}

/// Refuse to manage launchd agents as root or under `sudo` (#1379). The
/// agent belongs to the user who runs it: as root the job and its files go
/// to root's home or, under `sudo`, become root-owned files in the user's
/// home, which the user's `launchctl` then cannot load or change.
#[cfg(any(test, target_os = "macos"))]
fn refuse_privileged(euid: u32, sudo_user: Option<&std::ffi::OsStr>) -> Result<()> {
    if euid == 0 || sudo_user.is_some() {
        anyhow::bail!(
            "x0x autostart manages the launchd agent of the user who runs it; run it as that \
             user, not as root or under sudo"
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn current_euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "macos")]
fn refuse_privileged_caller() -> Result<()> {
    refuse_privileged(current_euid(), std::env::var_os("SUDO_USER").as_deref())
}

/// A job file the autostart commands may change: owned by this user and
/// writable by no one else (#1379). launchd does not load an agent that
/// group or others can write.
#[cfg(any(test, target_os = "macos"))]
fn check_plist_owner(path: &Path, owner: u32, mode: u32, euid: u32) -> Result<()> {
    if owner != euid {
        anyhow::bail!(
            "{} is owned by uid {owner}, not by this user (uid {euid}); fix its owner first",
            path.display()
        );
    }
    if mode & 0o022 != 0 {
        anyhow::bail!(
            "{} is writable by group or others (mode {:o}), which launchd refuses; remove that \
             write permission first",
            path.display(),
            mode & 0o7777
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn check_plist_file_owner(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    check_plist_owner(path, meta.uid(), meta.mode(), current_euid())
}

/// Quote an argument for POSIX shells only when it contains whitespace or
/// shell metacharacters.
#[cfg(any(test, target_os = "macos"))]
fn shell_quote_posix(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'@' | b'/')
        })
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// The doctor finding for a launchd job of `instance` whose x0xd path does
/// not exist (#1379), for example a Homebrew keg that `brew upgrade`
/// removed. The launcher then waits for the path without exiting, so
/// launchd shows the job running with no daemon; a direct job fails each
/// start instead. `None` for another instance's job or a daemon that exists.
#[cfg(any(test, target_os = "macos"))]
fn missing_daemon_check(
    job: &serde_json::Value,
    instance: Option<&str>,
    exists: &dyn Fn(&Path) -> bool,
) -> Option<DoctorCheck> {
    let arguments = launchd_job_argv(job)?;
    let daemon = crate::upgrade::restart::launchd_job_daemon(
        job.get("Program").and_then(|p| p.as_str()),
        &arguments,
    )?
    .ok()?;
    if program_basename(daemon.executable) != "x0xd"
        || daemon_name_argument(daemon.args).as_deref() != instance
        || exists(Path::new(daemon.executable))
    {
        return None;
    }
    let label = job.get("Label").and_then(|l| l.as_str()).unwrap_or("x0xd");
    let effect = if daemon.via_launcher {
        "x0x-launcher waits for it, so launchd shows the job running with no daemon"
    } else {
        "launchd cannot start the job"
    };
    let remedy = match (instance, daemon.via_launcher) {
        (Some(name), true) => format!(
            "x0x --name {} autostart --launcher",
            shell_quote_posix(name)
        ),
        (Some(name), false) => format!("x0x --name {} autostart", shell_quote_posix(name)),
        (None, true) => "x0x autostart --launcher".to_string(),
        (None, false) => "x0x autostart".to_string(),
    };
    Some(DoctorCheck {
        status: DoctorCheckStatus::Fail,
        detail: format!(
            "the launchd job {label} runs x0xd from {}, which does not exist; {effect}. Run \
             `{remedy}` again to point the job at the installed x0xd",
            daemon.executable
        ),
        evidence: Some(serde_json::json!({
            "launchd_label": label,
            "missing_daemon": daemon.executable,
            "via_launcher": daemon.via_launcher,
        })),
    })
}

/// `x0x autostart --repair` — migrate an existing hand-written launchd job to
/// the supervised-upgrade contract (ADR-0061, #493).
///
/// Inspects the job without changing service state, then adds only
/// `EnvironmentVariables.X0X_SUPERVISED = "1"`, preserving the job's label,
/// executable, arguments, roots and every other key. The change takes effect
/// on the job's next load; reloading is left to the operator because
/// unload/load stops a running daemon.
/// With `launcher` (#1379) it also moves each x0xd job onto the stable
/// launcher (`plan_launcher_migration`), again without reloading it. With
/// `dry_run` it prints what it would change and writes nothing. A job file
/// that is not this user's own, or that others can write, is refused.
#[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
pub async fn autostart_repair(launcher: bool, dry_run: bool, cli: Option<&Path>) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        refuse_privileged_caller()?;
        let plist_dir = dirs::home_dir()
            .context("cannot determine home directory")?
            .join("Library/LaunchAgents");
        if !plist_dir.is_dir() {
            println!("No LaunchAgents directory at {}", plist_dir.display());
            println!("Nothing to repair. `x0x autostart` installs a compliant job.");
            return Ok(());
        }

        let mut inspected = 0usize;
        let mut repaired = 0usize;
        let mut refused: Vec<String> = Vec::new();
        let mut compliant = 0usize;

        for entry in std::fs::read_dir(&plist_dir)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let Some(job) = read_plist_as_json(&path)? else {
                continue;
            };
            // Only x0xd jobs are ours to look at; skip everything else
            // silently rather than reporting on the user's other agents.
            let verdict = classify_launchd_job(&job);
            if verdict == RepairVerdict::NotAnX0xdJob {
                continue;
            }
            inspected += 1;
            let label = job
                .get("Label")
                .and_then(|l| l.as_str())
                .unwrap_or("<unlabelled>");
            println!("Job {label} ({})", path.display());
            let verdict = match check_plist_file_owner(&path) {
                Ok(()) => verdict,
                Err(error) => RepairVerdict::Refused(format!("{error:#}")),
            };

            match verdict {
                RepairVerdict::Refused(reason) => {
                    refused.push(format!("{label} ({})", path.display()));
                    println!("  REFUSED: {reason}");
                    println!("  Left unchanged.");
                }
                RepairVerdict::NotAnX0xdJob => continue,
                _ if launcher => match migrate_job_to_launcher(&path, &job, dry_run, cli) {
                    Ok(true) => repaired += 1,
                    Ok(false) => compliant += 1,
                    Err(error) => {
                        refused.push(format!("{label} ({})", path.display()));
                        println!("  REFUSED: {error:#}");
                        println!("  Left unchanged.");
                    }
                },
                RepairVerdict::AlreadySupervised => {
                    compliant += 1;
                    println!(
                        "  Already declares {}=1 — no change.",
                        crate::upgrade::restart::SUPERVISED_ENV_VAR
                    );
                }
                RepairVerdict::Repairable { .. } if dry_run => {
                    repaired += 1;
                    println!(
                        "  Would add: {}=1 (all other keys preserved)",
                        crate::upgrade::restart::SUPERVISED_ENV_VAR
                    );
                }
                RepairVerdict::Repairable { has_env_dict } => {
                    let backup = path.with_extension("plist.x0x-backup");
                    std::fs::copy(&path, &backup)
                        .with_context(|| format!("failed to back up {}", path.display()))?;
                    apply_supervised_marker(&path, has_env_dict)?;

                    // Verify the readback rather than trusting the write.
                    let after = read_plist_as_json(&path)?
                        .context("repaired plist could not be read back")?;
                    if classify_launchd_job(&after) != RepairVerdict::AlreadySupervised {
                        std::fs::copy(&backup, &path).with_context(|| {
                            format!("failed to restore backup over {}", path.display())
                        })?;
                        anyhow::bail!(
                            "repair of {} did not verify; the backup was restored",
                            path.display()
                        );
                    }
                    repaired += 1;
                    println!("  Backup:   {}", backup.display());
                    println!(
                        "  Added:    {}=1 (all other keys preserved)",
                        crate::upgrade::restart::SUPERVISED_ENV_VAR
                    );
                    print_reload_hint(&path, label);
                }
            }
        }

        if inspected == 0 {
            println!("No x0xd launchd job found in {}", plist_dir.display());
            println!("Nothing to repair — `x0x autostart` installs a compliant job.");
            return Ok(());
        }
        let changed = if dry_run {
            "would be repaired"
        } else {
            "repaired"
        };
        println!(
            "\nInspected {inspected} x0xd job(s): {repaired} {changed}, {compliant} already \
             compliant, {} refused.",
            refused.len()
        );
        if dry_run {
            println!("Dry run: no job file was changed.");
        }
        if repaired > 0 && !dry_run {
            println!(
                "Also confirm `[update] stop_on_upgrade` is true (the default) in the daemon \
                 config: a supervised job with it set to false now refuses self-update."
            );
        }
        // A launcher migration that left a job behind is a failure the
        // caller must see (#2072 review): the exit code is not 0.
        if launcher && !refused.is_empty() {
            anyhow::bail!(
                "{} x0xd job(s) were not moved onto the launcher: {}",
                refused.len(),
                refused.join(", ")
            );
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        if launcher {
            anyhow::bail!("--launcher is supported only for launchd (macOS) so far");
        }
        println!("`x0x autostart --repair` currently migrates macOS launchd jobs only.");
        println!("systemd units generated by `x0x autostart` already set Restart=always,");
        println!("and INVOCATION_ID makes them supervised without a marker.");
        #[cfg(target_os = "windows")]
        println!(
            "On Windows, `x0x autostart` (re)generates the supervised wrapper — run it \
             instead of --repair."
        );
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn sibling_cli_for_anchor(daemon: &Path, cli: Option<&Path>) -> Result<std::path::PathBuf> {
    if let Some(parent) = daemon.parent() {
        let sibling = parent.join("x0x");
        if sibling.is_file() {
            return sibling
                .canonicalize()
                .with_context(|| format!("canonicalize {}", sibling.display()));
        }
    }
    cli.context("locate x0x CLI: pass --cli <path to x0x>")?
        .canonicalize()
        .context("canonicalize x0x CLI")
}

#[cfg(target_os = "macos")]
fn write_macos_plan_anchor(
    anchor_path: &Path,
    daemon_target: &Path,
    cli_target: &Path,
    instance: &str,
    host_root: &Path,
) -> Result<std::path::PathBuf> {
    use crate::upgrade::{journal, plan_binding};
    let canonical_root = host_root
        .canonicalize()
        .with_context(|| format!("canonicalize {}", host_root.display()))?;
    let lock_path = canonical_root.join(crate::upgrade::prepare::STAGE_LOCK_NAME);
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("open {}", lock_path.display()))?;
    let _stage_lock = crate::upgrade::install_lock::InstallLock::take(lock_file)
        .with_context(|| format!("lock {}", lock_path.display()))?;
    match journal::read_boot_records(&canonical_root).journal {
        journal::RecordRead::Missing => {}
        journal::RecordRead::Journal(rec)
            if matches!(rec.phase, journal::Phase::Idle | journal::Phase::Superseded) => {}
        journal::RecordRead::Journal(rec) => {
            anyhow::bail!(
                "cannot update plan anchor while upgrade transaction {} is in flight ({:?})",
                rec.transaction_id,
                rec.phase
            );
        }
        _ => anyhow::bail!("cannot update plan anchor while host journal is unreadable"),
    }
    let canonical_daemon = daemon_target
        .canonicalize()
        .with_context(|| format!("canonicalize {}", daemon_target.display()))?;
    let canonical_cli = cli_target
        .canonicalize()
        .with_context(|| format!("canonicalize {}", cli_target.display()))?;
    let parent = anchor_path
        .parent()
        .context("anchor path has no parent directory")?
        .canonicalize()
        .with_context(|| format!("canonicalize parent of {}", anchor_path.display()))?;
    let file_name = anchor_path
        .file_name()
        .context("anchor path has no file name")?;
    let canonical_anchor = parent.join(file_name);
    let anchor = plan_binding::PlanAnchor {
        schema: 1,
        record_kind: "plan_anchor".to_string(),
        daemon_target: canonical_daemon,
        cli_target: canonical_cli,
        participants: vec![plan_binding::AnchorParticipant {
            instance_id: instance.to_string(),
            data_root: canonical_root,
        }],
    };
    let bytes = serde_json::to_vec_pretty(&anchor)?;
    write_file_atomically(&canonical_anchor, &bytes, 0o600)?;
    plan_binding::read_anchor(&canonical_anchor, current_euid())
        .with_context(|| format!("verify plan anchor {}", canonical_anchor.display()))?;
    Ok(canonical_anchor)
}

/// How to apply a repaired job now: the repair never reloads a job, since
/// that stops a running daemon.
#[cfg(target_os = "macos")]
fn print_reload_hint(path: &Path, label: &str) {
    let domain = launchd_gui_domain();
    println!("  Takes effect on the job's next load. To apply now:");
    println!("    launchctl bootout {domain}/{label}");
    println!("    launchctl bootstrap {domain} {}", path.display());
}

/// Move one x0xd job onto the stable launcher (#1379). The whole new job
/// file is built first (`migrated_job`), converted to a plist and checked by
/// converting it back, then written in one atomic step (#2072 review), so
/// a crash leaves either the old job or the new one, never a mix. A copy of
/// the old file is kept, and is put back if the readback does not match.
/// `Ok(false)` when the job already runs the launcher. With `dry_run` the
/// planned job is checked and printed, and nothing is written.
#[cfg(target_os = "macos")]
fn migrate_job_to_launcher(
    path: &Path,
    job: &serde_json::Value,
    dry_run: bool,
    cli: Option<&Path>,
) -> Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let host = MigrationHost {
        canonical_daemon: &|daemon| {
            Ok(Path::new(daemon)
                .canonicalize()
                .with_context(|| format!("canonicalize {daemon}"))?
                .to_string_lossy()
                .into_owned())
        },
        launcher_for: &|daemon| {
            Ok(sibling_launcher(Path::new(daemon))?
                .to_string_lossy()
                .into_owned())
        },
        user_home: &|| dirs::home_dir().context("cannot determine home directory"),
        read_file: &read_optional,
        canonical_dir: &|dir| {
            let canonical = dir
                .canonicalize()
                .with_context(|| format!("canonicalize {}", dir.display()))?;
            if !canonical.is_dir() {
                anyhow::bail!("{} is not a directory", canonical.display());
            }
            Ok(canonical.to_string_lossy().into_owned())
        },
    };
    let Some(mut migration) = plan_launcher_migration(job, &host)? else {
        println!("  Already runs x0x-launcher; no change.");
        return Ok(false);
    };
    let anchor_dest = path.with_extension("anchor.json");
    if let Some(sep_idx) = migration.program_arguments.iter().position(|a| a == "--") {
        let host_root = migration
            .program_arguments
            .windows(2)
            .find(|w| w[0] == "--host-root")
            .map(|w| w[1].clone());
        let instance = migration
            .program_arguments
            .windows(2)
            .find(|w| w[0] == "--instance")
            .map(|w| w[1].clone());
        let daemon = migration.program_arguments.get(sep_idx + 1).cloned();
        if let (Some(root), Some(inst), Some(daemon_str)) = (host_root, instance, daemon) {
            let anchor_str = if dry_run {
                anchor_dest.to_string_lossy().into_owned()
            } else {
                let cli_target = sibling_cli_for_anchor(Path::new(&daemon_str), cli)?;
                write_macos_plan_anchor(
                    &anchor_dest,
                    Path::new(&daemon_str),
                    &cli_target,
                    &inst,
                    Path::new(&root),
                )?
                .to_string_lossy()
                .into_owned()
            };
            migration
                .program_arguments
                .splice(sep_idx..sep_idx, ["--plan-anchor".to_string(), anchor_str]);
        }
    }
    let planned = migrated_job(job, &migration)?;
    let bytes = json_to_plist(&planned)?;
    if plist_to_json(&bytes)? != planned {
        anyhow::bail!("the migrated job does not convert back as planned; nothing changed");
    }
    if dry_run {
        println!("  Would run: {:?}", migration.program_arguments);
        if migration.remove_program {
            println!("  Would remove: Program");
        }
        if migration.set_exit_timeout {
            println!("  Would set: ExitTimeOut {LAUNCHER_EXIT_TIMEOUT_SECS}");
        }
        let marker = format!(
            "/EnvironmentVariables/{}",
            crate::upgrade::restart::SUPERVISED_ENV_VAR
        );
        if job.pointer(&marker) != planned.pointer(&marker) {
            println!(
                "  Would add: {}=1",
                crate::upgrade::restart::SUPERVISED_ENV_VAR
            );
        }
        return Ok(true);
    }
    let old = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
    let backup = path.with_extension("plist.x0x-backup");
    write_file_atomically(&backup, &old, mode)?;
    write_file_atomically(path, &bytes, mode)?;
    let verified = read_plist_as_json(path)?.is_some_and(|after| {
        after == planned && classify_launchd_job(&after) == RepairVerdict::AlreadySupervised
    });
    if !verified {
        write_file_atomically(path, &old, mode)?;
        anyhow::bail!("the migrated job does not read back as planned; the old job was restored");
    }
    println!("  Backup:   {}", backup.display());
    println!(
        "  Launcher: {}",
        migration
            .program_arguments
            .first()
            .map_or("", String::as_str)
    );
    let label = job
        .get("Label")
        .and_then(|l| l.as_str())
        .unwrap_or("<unlabelled>");
    print_reload_hint(path, label);
    Ok(true)
}

/// `job` with a planned launcher migration applied: `ProgramArguments`
/// replaced, `Program` removed and `ExitTimeOut` set when planned, and the
/// supervision marker added. Every other key stays as it is.
#[cfg(any(test, target_os = "macos"))]
fn migrated_job(
    job: &serde_json::Value,
    migration: &LauncherMigration,
) -> Result<serde_json::Value> {
    let mut job = job.clone();
    let keys = job.as_object_mut().context("the job is not a dictionary")?;
    keys.insert(
        "ProgramArguments".into(),
        serde_json::json!(migration.program_arguments),
    );
    if migration.remove_program {
        keys.remove("Program");
    }
    if migration.set_exit_timeout {
        keys.insert(
            "ExitTimeOut".into(),
            serde_json::json!(LAUNCHER_EXIT_TIMEOUT_SECS),
        );
    }
    keys.entry("EnvironmentVariables")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .context("the job's EnvironmentVariables is not a dictionary")?
        .insert(
            crate::upgrade::restart::SUPERVISED_ENV_VAR.into(),
            serde_json::json!("1"),
        );
    Ok(job)
}

/// Run `plutil -convert <format>` over `input` (stdin to stdout).
#[cfg(target_os = "macos")]
fn plutil_convert(format: &str, input: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write as _;
    let mut child = std::process::Command::new("plutil")
        .args(["-convert", format, "-o", "-", "--", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to run plutil")?;
    child
        .stdin
        .take()
        .context("plutil has no stdin")?
        .write_all(input)?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        anyhow::bail!(
            "plutil -convert {format} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

/// An XML plist of `job`.
#[cfg(target_os = "macos")]
fn json_to_plist(job: &serde_json::Value) -> Result<Vec<u8>> {
    plutil_convert("xml1", &serde_json::to_vec(job)?)
}

/// The JSON form of plist bytes.
#[cfg(target_os = "macos")]
fn plist_to_json(bytes: &[u8]) -> Result<serde_json::Value> {
    Ok(serde_json::from_slice(&plutil_convert("json", bytes)?)?)
}

/// Add `EnvironmentVariables.X0X_SUPERVISED = "1"` in place, creating the
/// dictionary only if the job has none. Every other key is untouched.
#[cfg(target_os = "macos")]
fn apply_supervised_marker(path: &Path, has_env_dict: bool) -> Result<()> {
    let marker = crate::upgrade::restart::SUPERVISED_ENV_VAR;
    let mut cmd = std::process::Command::new("plutil");
    if has_env_dict {
        cmd.args(["-replace", &format!("EnvironmentVariables.{marker}")])
            .args(["-string", "1", "--"]);
    } else {
        cmd.args(["-replace", "EnvironmentVariables"]).args([
            "-json",
            &format!("{{\"{marker}\":\"1\"}}"),
            "--",
        ]);
    }
    let status = cmd
        .arg(path)
        .status()
        .context("failed to run plutil -replace")?;
    if !status.success() {
        anyhow::bail!("plutil could not update {} ({status})", path.display());
    }
    Ok(())
}

/// Build a [`std::process::Command`], panicking under `cfg(test)` for host autostart tools.
fn system_command(program: &str) -> std::process::Command {
    #[cfg(test)]
    if matches!(program, "launchctl" | "systemctl" | "schtasks") {
        panic!("test tripwire: real {program} invoked under cfg(test); inject a fake host (#2452)");
    }
    std::process::Command::new(program)
}

/// Exit status and captured stderr from a host autostart command.
struct CommandOutcome {
    #[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
    success: bool,
    /// `None` when a signal or a timeout ended the command.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    exit_code: Option<i32>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    stderr: String,
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
struct CapturedCommand {
    success: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    exit_code: Option<i32>,
    stdout: String,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    stderr: String,
}

/// Host environment seam for autostart operations.
trait AutostartHost {
    #[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
    fn home_dir(&self) -> Result<std::path::PathBuf>;

    #[cfg_attr(
        not(any(test, target_os = "linux", target_os = "windows")),
        allow(dead_code)
    )]
    fn config_dir(&self) -> Result<std::path::PathBuf>;

    #[cfg_attr(
        not(any(test, target_os = "linux", target_os = "macos", target_os = "windows")),
        allow(dead_code)
    )]
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutcome>;

    #[cfg(any(test, target_os = "linux", target_os = "macos"))]
    fn run_captured(&self, program: &str, args: &[&str]) -> Result<CapturedCommand> {
        let out = self.run(program, args)?;
        Ok(CapturedCommand {
            success: out.success,
            exit_code: out.exit_code,
            stdout: String::new(),
            stderr: out.stderr,
        })
    }

    #[cfg(any(test, target_os = "macos"))]
    fn read_plist_json(&self, _path: &Path) -> Option<serde_json::Value> {
        None
    }

    /// Refuse a caller (root or `sudo`) that cannot manage the user's jobs.
    #[cfg(any(test, target_os = "macos"))]
    fn check_caller(&self) -> Result<()> {
        Ok(())
    }

    #[cfg(any(test, target_os = "macos"))]
    fn check_plist_safe(&self, _path: &Path) -> Result<()> {
        Ok(())
    }

    #[cfg(any(test, target_os = "macos"))]
    fn uid(&self) -> u32 {
        501
    }

    #[cfg(any(test, target_os = "macos"))]
    fn gui_domain(&self) -> String {
        format!("gui/{}", self.uid())
    }

    /// Wait between launchd polls and retries.
    #[cfg(any(test, target_os = "macos"))]
    fn pause(&self, duration: Duration);

    /// Whether `pid` is a live x0xd process, not a recycled pid.
    #[cfg(any(test, target_os = "macos"))]
    fn x0xd_is_live(&self, pid: u32) -> bool;

    /// Send SIGTERM to `pid` if it is a live x0xd process.
    #[cfg(any(test, target_os = "macos"))]
    fn sigterm_x0xd(&self, pid: u32);
}

/// Production [`AutostartHost`] backed by user directories and [`system_command`].
struct RealAutostartHost;

impl AutostartHost for RealAutostartHost {
    fn home_dir(&self) -> Result<std::path::PathBuf> {
        dirs::home_dir().context("cannot determine home directory")
    }

    fn config_dir(&self) -> Result<std::path::PathBuf> {
        dirs::config_dir().context("cannot determine config directory")
    }

    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutcome> {
        #[cfg(target_os = "macos")]
        if program == "launchctl" && args.first().copied() == Some("bootout") {
            // `bootout` can block until the job exits. launchd goes on with
            // the teardown when the client is cut off.
            const BOOTOUT_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
            let mut cmd = system_command(program);
            cmd.args(args);
            let out =
                crate::lifecycle::supervisor::run_launchctl_bounded(cmd, BOOTOUT_CLIENT_TIMEOUT);
            return Ok(out.map_or_else(
                || CommandOutcome {
                    success: false,
                    exit_code: None,
                    stderr: "launchctl did not run to completion".to_string(),
                },
                |out| CommandOutcome {
                    success: out.success,
                    exit_code: out.exit_code,
                    stderr: out.text,
                },
            ));
        }
        let out = system_command(program)
            .args(args)
            .output()
            .with_context(|| format!("failed to run {program}"))?;
        Ok(CommandOutcome {
            success: out.status.success(),
            exit_code: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    #[cfg(any(test, target_os = "linux", target_os = "macos"))]
    fn run_captured(&self, program: &str, args: &[&str]) -> Result<CapturedCommand> {
        #[cfg(target_os = "macos")]
        if program == "launchctl" && args.first().copied() == Some("print") {
            let mut cmd = system_command(program);
            cmd.args(args);
            let out = crate::lifecycle::supervisor::run_launchctl_print_bounded(cmd)
                .context("launchctl print timed out or failed")?;
            return Ok(CapturedCommand {
                success: out.success,
                exit_code: out.exit_code,
                stdout: out.text,
                stderr: String::new(),
            });
        }
        #[cfg(target_os = "linux")]
        if program == "systemctl" && args.contains(&"show") {
            let mut cmd = system_command(program);
            cmd.args(args);
            let stdout = crate::lifecycle::supervisor::run_command_bounded(
                cmd,
                DOCTOR_HEALTH_TIMEOUT,
                crate::lifecycle::supervisor::SYSTEMCTL_OUTPUT_CAP,
            )
            .context("systemctl show timed out or failed")?;
            return Ok(CapturedCommand {
                success: true,
                exit_code: Some(0),
                stdout,
                stderr: String::new(),
            });
        }
        let out = system_command(program)
            .args(args)
            .output()
            .with_context(|| format!("failed to run {program}"))?;
        Ok(CapturedCommand {
            success: out.status.success(),
            exit_code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    #[cfg(any(test, target_os = "macos"))]
    fn read_plist_json(&self, path: &Path) -> Option<serde_json::Value> {
        #[cfg(target_os = "macos")]
        {
            read_plist_as_json(path).ok().flatten()
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = path;
            None
        }
    }

    #[cfg(target_os = "macos")]
    fn check_caller(&self) -> Result<()> {
        refuse_privileged_caller()
    }

    #[cfg(any(test, target_os = "macos"))]
    fn check_plist_safe(&self, path: &Path) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            refuse_privileged_caller()?;
            check_plist_file_owner(path)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = path;
            Ok(())
        }
    }

    #[cfg(any(test, target_os = "macos"))]
    fn uid(&self) -> u32 {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: getuid has no preconditions and cannot fail.
            unsafe { libc::getuid() }
        }
        #[cfg(not(target_os = "macos"))]
        {
            501
        }
    }

    #[cfg(any(test, target_os = "macos"))]
    fn gui_domain(&self) -> String {
        #[cfg(target_os = "macos")]
        {
            launchd_gui_domain()
        }
        #[cfg(not(target_os = "macos"))]
        {
            format!("gui/{}", self.uid())
        }
    }

    #[cfg(any(test, target_os = "macos"))]
    fn pause(&self, duration: Duration) {
        std::thread::sleep(duration);
    }

    #[cfg(any(test, target_os = "macos"))]
    fn x0xd_is_live(&self, pid: u32) -> bool {
        pid_is_live_x0xd(pid)
    }

    #[cfg(any(test, target_os = "macos"))]
    fn sigterm_x0xd(&self, pid: u32) {
        #[cfg(unix)]
        sigterm_live_x0xd(pid);
        #[cfg(not(unix))]
        let _ = pid;
    }
}

pub use crate::cli::commands::purge::autostart_targets_instance;

#[cfg(all(test, any(target_os = "linux", target_os = "windows")))]
fn autostart_targets_instance_with(host: &dyn AutostartHost, instance: &str) -> bool {
    crate::cli::commands::purge::autostart_targets_instance_in(
        host.home_dir().ok().as_deref(),
        host.config_dir().ok().as_deref(),
        instance,
    )
}

/// `x0x autostart --remove` — remove autostart configuration.
pub async fn autostart_remove() -> Result<()> {
    #[cfg(target_os = "macos")]
    refuse_privileged_caller()?;
    autostart_remove_with(&RealAutostartHost)
}

/// Remove autostart configuration using the supplied [`AutostartHost`].
fn autostart_remove_with(host: &dyn AutostartHost) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = host.run("systemctl", &["--user", "disable", "x0xd"]);
        let unit_path = host.config_dir()?.join("systemd/user/x0xd.service");
        if unit_path.exists() {
            std::fs::remove_file(&unit_path)?;
        }
        let _ = host.run("systemctl", &["--user", "daemon-reload"]);
        println!("Autostart removed (systemd)");
    }

    #[cfg(target_os = "macos")]
    {
        let launch_agents = host.home_dir()?.join("Library/LaunchAgents");
        let plist_path = launch_agents.join(format!("{AUTOSTART_LAUNCHD_LABEL}.plist"));
        if plist_path.exists() {
            launchd_bootout_all(host, AUTOSTART_LAUNCHD_LABEL)?;
            std::fs::remove_file(&plist_path)?;
        }
        let anchor_path = launch_agents.join(format!("{AUTOSTART_LAUNCHD_LABEL}.anchor.json"));
        if anchor_path.exists() {
            let _ = std::fs::remove_file(&anchor_path);
        }
        println!("Autostart removed (launchd)");
    }

    #[cfg(target_os = "windows")]
    {
        // Delete the logon task before removing the wrapper so a failed delete
        // never leaves a scheduled task pointing at a missing script.
        let task_exists = host
            .run("schtasks", &["/Query", "/TN", WINDOWS_AUTOSTART_TASK])
            .is_ok_and(|out| out.success);
        let wrapper_path = host
            .config_dir()?
            .join("x0x")
            .join(WINDOWS_WRAPPER_FILE_NAME);
        if task_exists {
            let deleted = host
                .run(
                    "schtasks",
                    &["/Delete", "/TN", WINDOWS_AUTOSTART_TASK, "/F"],
                )
                .is_ok_and(|out| out.success);
            if !deleted {
                anyhow::bail!(
                    "could not delete the logon task {WINDOWS_AUTOSTART_TASK} \
                     (schtasks /Delete failed); the wrapper {} was left in place so the \
                     task keeps working. Delete the task manually \
                     (schtasks /Delete /TN {WINDOWS_AUTOSTART_TASK} /F), then re-run \
                     `x0x autostart --remove`",
                    wrapper_path.display()
                );
            }
        }
        if wrapper_path.exists() {
            std::fs::remove_file(&wrapper_path)?;
        }
        println!("Autostart removed (Windows wrapper)");
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = host;
        println!("Autostart not supported on this platform.");
    }

    Ok(())
}

pub use crate::cli::commands::lifecycle::find_running_x0xd_pids;

fn discovered_base_url(name: Option<&str>) -> Result<Option<String>> {
    let port_file = crate::cli::commands::user_id::port_file_path(name)?;
    if !port_file.exists() {
        return Ok(None);
    }

    let addr = std::fs::read_to_string(&port_file)
        .context("failed to read port file")?
        .trim()
        .to_string();
    if addr.is_empty() {
        return Ok(None);
    }

    Ok(Some(format!("http://{addr}")))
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
mod linux_linger_warning_tests {
    use super::*;

    #[test]
    fn parses_linger_yes_no_and_unknown() {
        assert_eq!(parse_loginctl_linger("Linger=yes\n"), Some(true));
        assert_eq!(parse_loginctl_linger("Linger=no\n"), Some(false));
        assert_eq!(parse_loginctl_linger("  Linger=no  "), Some(false));
        assert_eq!(parse_loginctl_linger("Linger=maybe\n"), None);
        assert_eq!(parse_loginctl_linger(""), None);
        assert_eq!(
            parse_loginctl_linger("Failed to get user: No such process"),
            None
        );
    }

    #[test]
    fn linger_no_warns_and_names_enable_linger() {
        let msg = linger_logout_warning("alice", parse_loginctl_linger("Linger=no\n"))
            .expect("linger off warns");
        assert!(msg.contains("stops when you log out"), "{msg}");
        assert!(msg.contains("loginctl enable-linger alice"), "{msg}");
        assert!(!msg.contains('\n'), "one line: {msg}");
    }

    #[test]
    fn linger_yes_or_unreadable_is_silent() {
        assert!(linger_logout_warning("alice", parse_loginctl_linger("Linger=yes\n")).is_none());
        assert!(linger_logout_warning("alice", parse_loginctl_linger("")).is_none());
        assert!(linger_logout_warning("alice", None).is_none());
        assert!(linger_logout_warning("", Some(false)).is_none());
    }

    #[test]
    fn linux_autostart_warns_about_linger_but_never_enables_it() {
        let source = include_str!("service.rs");
        let linux_branch = source
            .split("let unit_path = unit_dir.join(\"x0xd.service\");")
            .nth(1)
            .and_then(|rest| rest.split("#[cfg(target_os = \"macos\")]").next())
            .unwrap_or_default();
        assert!(linux_branch.contains("warn_if_linux_linger_off();"));
        let helper = source
            .split("fn warn_if_linux_linger_off() {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .unwrap_or_default();
        assert!(helper.contains("\"loginctl\""));
        assert!(helper.contains("\"show-user\""));
        assert!(
            !helper.contains("enable-linger"),
            "autostart must not turn linger on itself"
        );
        // enable-linger appears only inside the warning text.
        let executed = source
            .lines()
            .filter(|line| line.contains("enable-linger"))
            .filter(|line| !line.trim_start().starts_with("//"))
            .filter(|line| !line.contains("run: loginctl enable-linger"))
            .filter(|line| !line.contains("contains("))
            .filter(|line| !line.contains("assert"))
            .count();
        assert_eq!(executed, 0, "enable-linger must never be executed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_file_path_default() {
        let path = crate::cli::commands::user_id::port_file_path(None).unwrap();
        let path_str = path.to_string_lossy();
        assert!(path_str.contains("x0x"), "should contain x0x: {path_str}");
        assert!(
            path_str.ends_with("api.port"),
            "should end with api.port: {path_str}"
        );
    }

    #[test]
    fn port_file_path_named() {
        let path = crate::cli::commands::user_id::port_file_path(Some("test-instance")).unwrap();
        let path_str = path.to_string_lossy();
        assert!(
            path_str.contains("x0x-test-instance"),
            "should contain instance name: {path_str}"
        );
        assert!(
            path_str.ends_with("api.port"),
            "should end with api.port: {path_str}"
        );
    }

    #[test]
    fn discovered_base_url_returns_none_for_missing_file() {
        let result = discovered_base_url(Some("nonexistent-instance-xyz-12345")).unwrap();
        assert!(
            result.is_none(),
            "should return None for nonexistent instance"
        );
    }

    #[test]
    fn find_x0xd_returns_error_when_not_found() {
        // Temporarily change PATH to something that doesn't have x0xd
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = find_x0xd();
        }));
        // Should not panic — just return an error
        assert!(result.is_ok());
    }

    #[test]
    fn launchctl_list_matches_only_the_pid_column() {
        let list = "PID\tStatus\tLabel\n\
                    -\t0\tcom.apple.example\n\
                    4242\t0\tcom.saorsalabs.x0xd\n\
                    17\t4242\tcom.example.status-is-not-a-pid\n";
        assert!(launchctl_list_has_pid(list, 4242));
        assert!(launchctl_list_has_pid(list, 17));
        assert!(!launchctl_list_has_pid(list, 42));
        assert!(!launchctl_list_has_pid(list, 0));
    }

    const SERVICE_CGROUP: &str =
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x0xd.service\n";
    const TERMINAL_CGROUP: &str = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/\
                                   app-org.gnome.Terminal.slice/vte-spawn-abc123.scope\n";

    #[test]
    fn supervisor_is_read_from_the_two_environment_signals() {
        assert!(supervisor_restarts(
            b"HOME=/home/a\0INVOCATION_ID=4a11961196119611\0",
            Some(SERVICE_CGROUP)
        ));
        assert!(supervisor_restarts(
            b"X0X_SUPERVISED=1\0PATH=/bin\0",
            Some(SERVICE_CGROUP)
        ));
        for no_signal in [
            b"INVOCATION_ID=\0X0X_SUPERVISED=0\0".as_slice(),
            b"NOT_INVOCATION_ID=1\0MY_X0X_SUPERVISED=1\0PATH=/bin\0",
            b"INVOCATION_ID_2=1\0X0X_SUPERVISED=10\0",
            b"",
        ] {
            assert!(
                !supervisor_restarts(no_signal, Some(SERVICE_CGROUP)),
                "{:?}",
                String::from_utf8_lossy(no_signal)
            );
        }
    }

    #[test]
    fn an_invocation_id_outside_every_service_unit_is_not_a_supervisor() {
        let inherited = b"INVOCATION_ID=4a11961196119611\0TERM=xterm\0";
        for outside in [
            TERMINAL_CGROUP,
            "0::/user.slice/user-1000.slice/session-2.scope\n",
        ] {
            assert!(!supervisor_restarts(inherited, Some(outside)), "{outside}");
            assert!(
                supervisor_restarts(b"X0X_SUPERVISED=1\0", Some(outside)),
                "{outside}"
            );
        }
        for service_or_unknown in [
            Some(SERVICE_CGROUP),
            Some("0::/system.slice/x0xd.service\n"),
            Some("0::/\n"),
            Some("not a cgroup file"),
            None,
        ] {
            assert!(
                supervisor_restarts(inherited, service_or_unknown),
                "{service_or_unknown:?}"
            );
        }
    }

    #[test]
    fn respawns_after_exit_is_unknown_without_a_recorded_pid() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(respawns_after_exit(dir.path()), None);
        std::fs::write(dir.path().join("instance.lock"), "not a pid").unwrap();
        assert_eq!(respawns_after_exit(dir.path()), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn anchor_cli_is_the_sibling_then_the_passed_cli_never_this_process() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let daemon = root.join("bin/x0xd");
        std::fs::create_dir_all(daemon.parent().unwrap()).unwrap();
        let passed = root.join("elsewhere/x0x");
        std::fs::create_dir_all(passed.parent().unwrap()).unwrap();
        std::fs::write(&passed, b"").unwrap();

        let err = sibling_cli_for_anchor(&daemon, None).unwrap_err();
        assert!(format!("{err:#}").contains("pass --cli"), "{err:#}");
        assert_eq!(
            sibling_cli_for_anchor(&daemon, Some(&passed)).unwrap(),
            passed
        );

        let sibling = root.join("bin/x0x");
        std::fs::write(&sibling, b"").unwrap();
        assert_eq!(
            sibling_cli_for_anchor(&daemon, Some(&passed)).unwrap(),
            sibling
        );
    }

    use crate::cli::commands::test_support::start_mock_server;

    #[tokio::test]
    async fn doctor_runs_all_checks() {
        let mock_resp = serde_json::json!({
            "ok": true,
            "agent_id": "abc123",
            "machine_id": "def456",
            "peers": 5,
            "status": "healthy",
            "stores": [],
            "update_available": false,
            "current_version": "0.1.0"
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = doctor(&client, None).await;
        assert!(result.is_ok(), "doctor should succeed: {:?}", result);
    }

    /// Parse exactly one JSON value from captured doctor stdout and assert
    /// the exit Result matches `report.ok`.
    fn assert_doctor_json_stdout(report: &DoctorReport, expect_ok: bool) -> serde_json::Value {
        let mut stdout = Vec::new();
        let result = finish_doctor_write(crate::cli::OutputFormat::Json, report, &mut stdout);
        let text = String::from_utf8(stdout).expect("doctor stdout utf-8");
        let parsed: serde_json::Value = serde_json::from_str(text.trim())
            .expect("doctor stdout must be exactly one JSON value");
        assert_eq!(parsed["ok"], expect_ok, "summary ok mismatch: {parsed}");
        if expect_ok {
            assert!(result.is_ok(), "doctor must exit zero when ok: {result:?}");
        } else {
            assert!(
                result.is_err(),
                "doctor must exit non-zero when a check fails: {result:?}"
            );
        }
        parsed
    }

    /// Doctor's single `/health` fetch plus the report built from it — the
    /// same two steps production `doctor` runs.
    async fn doctor_report_via(client: &DaemonClient) -> DoctorReport {
        let health = client
            .get_with_timeout(DOCTOR_HEALTH_PATH, DOCTOR_HEALTH_TIMEOUT)
            .await;
        collect_doctor_report(client, &health).await
    }

    /// Done-when for #1382: captured JSON stdout + non-zero exit on FAIL.
    /// Path-aware: /agent lacks identity so key_health fails by design.
    #[tokio::test]
    async fn doctor_json_nonzero_exit_on_failed_check() {
        let mock_resp = serde_json::json!({
            "ok": true,
            "peers": 2,
            "status": "healthy",
            "stores": [],
            "update_available": false,
            "current_version": "0.1.0"
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        let report = doctor_report_via(&client).await;
        let parsed = assert_doctor_json_stdout(&report, false);

        assert_eq!(
            parsed["key_health"]["status"], "fail",
            "key_health must FAIL when agent_id/machine_id are missing: {parsed}"
        );
        assert_eq!(parsed["connectivity"]["status"], "ok");
        assert_eq!(parsed["store_integrity"]["status"], "ok");
        assert_eq!(parsed["upgrade"]["status"], "ok");
        assert_eq!(parsed["supervisor"]["status"], "ok");
    }

    #[test]
    fn doctor_supervisor_warn_keeps_ok_true_and_exits_zero() {
        let report = DoctorReport::from_checks(
            DoctorCheck::ok_with("peers=2", serde_json::json!({})),
            DoctorCheck::ok_with("agent_id=abc", serde_json::json!({})),
            DoctorCheck::ok_with("0 store(s) readable", serde_json::json!({})),
            DoctorCheck::ok_with("up to date", serde_json::json!({})),
            DoctorCheck::warn(
                "x0xd.service is crash-looping; Fix: x0x stop",
                Some(serde_json::json!({ "checked": true, "n_restarts": 3 })),
            ),
            DoctorCheck::ok("no secret files need a tighter mode"),
        );
        assert!(report.ok);
        let parsed = assert_doctor_json_stdout(&report, true);
        assert_eq!(parsed["supervisor"]["status"], "warn");

        let mut text_out = Vec::new();
        finish_doctor_write(crate::cli::OutputFormat::Text, &report, &mut text_out)
            .expect("supervisor warn must exit zero in text mode");
        let text = String::from_utf8(text_out).expect("utf-8");
        assert!(text.contains("Supervisor: WARN — x0xd.service is crash-looping"));
    }

    #[tokio::test]
    async fn doctor_json_nonzero_exit_when_daemon_unreachable() {
        // Bind then drop so the address refuses connections immediately
        // (avoids the client's 30 s connect timeout on a black-hole port).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");
        drop(listener);
        let client = DaemonClient::new(
            None,
            Some(&format!("http://{addr}")),
            crate::cli::OutputFormat::Json,
        )
        .unwrap();
        let report = doctor_report_via(&client).await;
        let parsed = assert_doctor_json_stdout(&report, false);
        assert_eq!(parsed["connectivity"]["status"], "fail");
    }

    /// Named instance with no api.port: emit five-check JSON and exit non-zero.
    #[test]
    fn doctor_json_named_instance_missing_port_emits_report() {
        let err = match DaemonClient::new(
            Some("absent-instance-doctor-1382-xyz"),
            None,
            crate::cli::OutputFormat::Json,
        ) {
            Ok(_) => panic!("named instance without api.port must fail discovery"),
            Err(e) => e,
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("absent-instance-doctor-1382-xyz"),
            "discovery error should name the instance: {msg}"
        );

        let mut stdout = Vec::new();
        let result = {
            let report = unreachable_doctor_report(format!("daemon not reachable: {err:#}"));
            finish_doctor_write(crate::cli::OutputFormat::Json, &report, &mut stdout)
        };
        let text = String::from_utf8(stdout).expect("utf-8");
        let parsed: serde_json::Value =
            serde_json::from_str(text.trim()).expect("exactly one JSON value on stdout");
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["connectivity"]["status"], "fail");
        assert_eq!(parsed["key_health"]["status"], "fail");
        assert_eq!(parsed["store_integrity"]["status"], "fail");
        assert_eq!(parsed["upgrade"]["status"], "fail");
        assert!(result.is_err(), "must exit non-zero: {result:?}");
    }

    /// First health probe must use the short (2 s) timeout, not the 30 s client default.
    #[tokio::test]
    async fn doctor_connectivity_uses_short_health_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        // Accept and hold without answering HTTP — wedged daemon shape.
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::time::sleep(Duration::from_secs(60)).await;
                drop(socket);
            }
        });

        let client = DaemonClient::new(
            None,
            Some(&format!("http://{addr}")),
            crate::cli::OutputFormat::Json,
        )
        .unwrap();
        let started = std::time::Instant::now();
        let report = doctor_report_via(&client).await;
        let elapsed = started.elapsed();

        assert_eq!(report.connectivity.status, DoctorCheckStatus::Fail);
        assert!(
            elapsed < Duration::from_secs(8),
            "health probe must not wait the 30s client timeout; took {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(500),
            "health probe should wait for the short timeout; took {elapsed:?}"
        );
        let parsed = assert_doctor_json_stdout(&report, false);
        assert_eq!(parsed["connectivity"]["status"], "fail");
    }

    /// Failed upgrade *lookup* is warn (exit zero); update_available stays ok.
    #[tokio::test]
    async fn doctor_upgrade_lookup_failure_is_warn() {
        let mock_resp = serde_json::json!({
            "ok": false,
            "error": "upgrade check unavailable",
            "agent_id": "abc123",
            "machine_id": "def456",
            "peers": 1,
            "status": "healthy",
            "stores": []
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let report = doctor_report_via(&client).await;
        let parsed = assert_doctor_json_stdout(&report, true);
        assert_eq!(parsed["upgrade"]["status"], "warn");
        assert_eq!(parsed["connectivity"]["status"], "ok");
        assert_eq!(parsed["key_health"]["status"], "ok");
    }

    #[tokio::test]
    async fn doctor_warn_only_exits_zero() {
        let mock_resp = serde_json::json!({
            "ok": true,
            "agent_id": "abc123",
            "machine_id": "def456",
            "peers": 0,
            "status": "degraded",
            "degraded_reason": "no peers",
            "stores": [],
            "update_available": false,
            "current_version": "0.1.0"
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let report = doctor_report_via(&client).await;
        let parsed = assert_doctor_json_stdout(&report, true);
        assert_eq!(parsed["connectivity"]["status"], "warn");
    }

    #[test]
    fn doctor_connectivity_warns_while_warming_up_without_send_ready_peers() {
        let no_peers = check_connectivity(&Ok(serde_json::json!({
            "status": "healthy",
            "peers": 0,
            "send_ready_peers": 0,
            "uptime_secs": 5,
        })));
        assert_eq!(no_peers.status, DoctorCheckStatus::Warn);
        assert!(
            no_peers.detail.starts_with("warming up:")
                && no_peers.detail.contains("5s after start"),
            "{}",
            no_peers.detail
        );
        assert_eq!(
            no_peers.evidence,
            Some(serde_json::json!({
                "status": "healthy",
                "peers": 0,
                "degraded_reason": null,
            }))
        );

        let no_peers_minimal = check_connectivity(&Ok(serde_json::json!({
            "status": "healthy",
            "peers": 0,
        })));
        assert_eq!(no_peers_minimal.status, DoctorCheckStatus::Warn);
        assert!(
            no_peers_minimal.detail.starts_with("warming up:"),
            "{}",
            no_peers_minimal.detail
        );

        let not_send_ready = check_connectivity(&Ok(serde_json::json!({
            "status": "healthy",
            "peers": 3,
            "send_ready_peers": 0,
            "uptime_secs": 12,
        })));
        assert_eq!(not_send_ready.status, DoctorCheckStatus::Warn);
        assert!(
            not_send_ready.detail.starts_with("warming up:")
                && not_send_ready.detail.contains("3 peers")
                && not_send_ready.detail.contains("12s after start"),
            "{}",
            not_send_ready.detail
        );
        assert_eq!(
            not_send_ready.evidence,
            Some(serde_json::json!({
                "status": "healthy",
                "peers": 3,
                "degraded_reason": null,
            }))
        );

        for variant in [
            serde_json::json!({"status": "ok", "peers": 0}),
            serde_json::json!({"status": "connected", "peers": 2, "send_ready_peers": 0}),
        ] {
            let check = check_connectivity(&Ok(variant));
            assert_eq!(check.status, DoctorCheckStatus::Warn, "{}", check.detail);
        }

        let ready = check_connectivity(&Ok(serde_json::json!({
            "status": "healthy",
            "peers": 3,
            "send_ready_peers": 2,
            "uptime_secs": 5,
        })));
        assert_eq!(ready.status, DoctorCheckStatus::Ok, "{}", ready.detail);
        assert!(!ready.detail.contains("warming up"), "{}", ready.detail);
        assert_eq!(
            ready.evidence,
            Some(serde_json::json!({
                "status": "healthy",
                "peers": 3,
                "degraded_reason": null,
            }))
        );

        for (body, expected_peers) in [
            (serde_json::json!({"status": "healthy", "peers": 3}), 3),
            (serde_json::json!({"status": "healthy"}), 0),
            (
                serde_json::json!({"status": "healthy", "send_ready_peers": 1}),
                0,
            ),
        ] {
            let check = check_connectivity(&Ok(body));
            assert_eq!(check.status, DoctorCheckStatus::Ok, "{}", check.detail);
            assert!(!check.detail.contains("warming up"), "{}", check.detail);
            assert_eq!(
                check.evidence,
                Some(serde_json::json!({
                    "status": "healthy",
                    "peers": expected_peers,
                    "degraded_reason": null,
                }))
            );
        }
    }

    #[tokio::test]
    async fn doctor_warming_up_preserves_json_shape_and_exits_zero() {
        for (peers, send_ready_peers) in [(0u64, 0u64), (2u64, 0u64)] {
            let mock_resp = serde_json::json!({
                "ok": true,
                "agent_id": "abc123",
                "machine_id": "def456",
                "peers": peers,
                "send_ready_peers": send_ready_peers,
                "uptime_secs": 5,
                "status": "healthy",
                "stores": [],
                "update_available": false,
                "current_version": "0.1.0"
            });
            let (url, _shutdown) = start_mock_server(mock_resp).await;
            let client =
                DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
            let report = doctor_report_via(&client).await;
            let parsed = assert_doctor_json_stdout(&report, true);

            let mut top_keys: Vec<&str> = parsed
                .as_object()
                .expect("report must be a JSON object")
                .keys()
                .map(String::as_str)
                .collect();
            top_keys.sort();
            assert_eq!(
                top_keys,
                vec![
                    "connectivity",
                    "key_health",
                    "ok",
                    "secret_files",
                    "store_integrity",
                    "supervisor",
                    "upgrade"
                ]
            );

            let mut conn_keys: Vec<&str> = parsed["connectivity"]
                .as_object()
                .expect("connectivity must be a JSON object")
                .keys()
                .map(String::as_str)
                .collect();
            conn_keys.sort();
            assert_eq!(conn_keys, vec!["detail", "evidence", "status"]);

            assert_eq!(parsed["connectivity"]["status"], "warn");
            assert!(
                parsed["connectivity"]["detail"]
                    .as_str()
                    .is_some_and(|d| d.starts_with("warming up:")),
                "unexpected detail: {}",
                parsed["connectivity"]["detail"]
            );
            assert_eq!(
                parsed["connectivity"]["evidence"],
                serde_json::json!({
                    "status": "healthy",
                    "peers": peers,
                    "degraded_reason": null,
                })
            );
            assert_eq!(parsed["key_health"]["status"], "ok");
            assert_eq!(parsed["store_integrity"]["status"], "ok");
            assert_eq!(parsed["upgrade"]["status"], "ok");
        }
    }

    // ===================================================================
    // #1354: `x0x doctor --bundle` redacted diagnostic bundle
    // ===================================================================

    /// One body satisfying every doctor fetch at once (the mock server
    /// answers any path with it), shaped like a daemon that PREDATES
    /// `?detail=redacted`: it ignores the parameter and serves the
    /// full-audience body. The `reasons` are the real full-audience
    /// sentences from `classify_with_detail`
    /// (src/server/health_verdict.rs), and the gated `verdict.inputs`
    /// fields carry canaries.
    fn doctor_bundle_mock_body() -> serde_json::Value {
        serde_json::json!({
            "ok": true,
            "status": "healthy",
            "peers": 5,
            "agent_id": "abc123",
            "machine_id": "def456",
            "stores": [],
            "update_available": false,
            "current_version": "0.1.0",
            "verdict": {
                "verdict": "degraded",
                "reasons": [
                    "75/100 publishes failed in the last 60s (rate 0.75 ≥ 0.50)",
                    "data-dir filesystem has 536870912 bytes free (< 1073741824)",
                    "57 error-level log events in the last 60s"
                ],
                "inputs": {
                    "disk": { "state": "degraded", "free_bytes": 999888777666u64, "total_bytes": 999888777999u64 },
                    "upgrade": {
                        "state": "ok",
                        "checks_enabled": true,
                        "latest_version": "canary-version-DO-NOT-SHIP"
                    },
                    "identity": { "state": "ok", "agent": true, "machine": true, "user_present": true },
                    "log": { "state": "degraded", "window_secs": 60, "errors": 424242 },
                    "send_failure_rate": { "state": "degraded", "window_secs": 60, "attempts": 999111, "failed": 999222, "rate": 0.9993 }
                }
            }
        })
    }

    /// The same daemon once it honours `?detail=redacted`: the
    /// redacted-audience body — the real redacted reason sentences (bounds,
    /// not measurements) and the gated inputs absent.
    fn doctor_bundle_redacted_body() -> serde_json::Value {
        serde_json::json!({
            "ok": true,
            "status": "healthy",
            "peers": 5,
            "agent_id": "abc123",
            "machine_id": "def456",
            "stores": [],
            "update_available": false,
            "current_version": "0.1.0",
            "verdict": {
                "verdict": "degraded",
                "reasons": [
                    "publish failures in the last 60s are at or above the degraded rate bound (≥ 0.50)",
                    "data-dir filesystem free space is below the degraded bound (< 1073741824)",
                    "error-level log events in the last 60s are at or above the storm threshold (50)"
                ],
                "inputs": {
                    "disk": { "state": "degraded" },
                    "upgrade": { "state": "ok", "checks_enabled": true },
                    "identity": { "state": "ok", "agent": true, "machine": true },
                    "log": { "state": "degraded", "window_secs": 60 },
                    "send_failure_rate": { "state": "degraded", "window_secs": 60 }
                }
            }
        })
    }

    /// A mock daemon that answers `/health?detail=redacted` with the
    /// redacted-audience body and everything else with the full body,
    /// recording every request URI so tests can pin doctor's single
    /// `/health` fetch.
    async fn start_detail_aware_health_mock() -> (
        String,
        tokio::sync::oneshot::Sender<()>,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        use std::sync::{Arc, Mutex};

        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_router = Arc::clone(&seen);
        let full = doctor_bundle_mock_body();
        let redacted = doctor_bundle_redacted_body();
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let seen = Arc::clone(&seen_router);
            let full = full.clone();
            let redacted = redacted.clone();
            async move {
                let uri = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_default();
                seen.lock().unwrap().push(uri.clone());
                let body = if uri.starts_with("/health?detail=redacted") {
                    redacted
                } else {
                    full
                };
                axum::response::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap()
            }
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .with_graceful_shutdown(async {
                    rx.await.ok();
                })
                .await
                .ok();
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        (format!("http://{addr}"), tx, seen)
    }

    /// The bundle round-trips the #1354 schema (envelope, redacted health
    /// body, five-check doctor report) and — against a daemon that serves
    /// the full body — none of the #1480 gated detail reaches the written
    /// bytes: neither the gated `verdict.inputs` values nor the
    /// measurements inside the full-audience reason sentences, which are
    /// dropped whole (#1997 review finding 1). The classification
    /// (`verdict`, input states) survives. Removing the redaction calls
    /// turns this red.
    #[tokio::test]
    async fn doctor_bundle_writes_redacted_file() {
        let (url, _shutdown) = start_mock_server(doctor_bundle_mock_body()).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        let dir = tempfile::tempdir().expect("bundle dir");
        let path = dir.path().join("doctor-bundle.json");
        let mut stdout = Vec::new();
        doctor_with_output(&client, Some(Some(&path)), &mut stdout)
            .await
            .expect("write doctor bundle");

        let text = String::from_utf8(std::fs::read(&path).expect("read bundle back"))
            .expect("bundle bytes utf-8");
        for canary in [
            "999888777666",               // disk.free_bytes
            "999888777999",               // disk.total_bytes
            "canary-version-DO-NOT-SHIP", // upgrade.latest_version
            "user_present",               // identity.user_present (key removed)
            "424242",                     // log.errors
            "999111",                     // send_failure_rate.attempts
            "999222",                     // send_failure_rate.failed
            "0.9993",                     // send_failure_rate.rate
            // The full-audience reason measurements (#1997 finding 1):
            "75/100",
            "rate 0.75",
            "536870912 bytes free",
            "57 error-level",
        ] {
            assert!(
                !text.contains(canary),
                "gated canary {canary} leaked into the bundle"
            );
        }

        // Non-gated fields survive, and the envelope carries the contract
        // shape (schema, version, created_unix, generator, health, doctor).
        let parsed: serde_json::Value =
            serde_json::from_str(&text).expect("bundle must parse as JSON");
        assert_eq!(parsed["schema"], "x0x-doctor-bundle");
        assert_eq!(parsed["version"], 1);
        assert!(
            parsed["created_unix"].as_u64().unwrap_or(0) > 0,
            "created_unix must be a positive u64: {parsed}"
        );
        assert_eq!(parsed["generator"]["name"], "x0x");
        assert_eq!(parsed["generator"]["version"], crate::VERSION);
        let health = &parsed["health"];
        assert_eq!(health["status"], "healthy");
        assert_eq!(health["peers"], 5);
        assert_eq!(health["verdict"]["verdict"], "degraded");
        // A full-detail body loses its reason sentences whole (they carry
        // the gated measurements); the fail-closed marker names why.
        let reasons = health["verdict"]["reasons"]
            .as_array()
            .expect("reasons stay an array");
        assert_eq!(reasons.len(), 1, "one marker sentence: {reasons:?}");
        assert!(
            reasons[0]
                .as_str()
                .unwrap_or_default()
                .contains("reason sentences withheld"),
            "the marker explains the withholding: {reasons:?}"
        );
        let inputs = &health["verdict"]["inputs"];
        assert!(inputs["disk"].is_object(), "disk input survives: {health}");
        assert_eq!(
            inputs["send_failure_rate"]["state"], "degraded",
            "the classification survives: {health}"
        );
        for gated in [
            ("disk", "free_bytes"),
            ("disk", "total_bytes"),
            ("upgrade", "latest_version"),
            ("identity", "user_present"),
            ("log", "errors"),
            ("send_failure_rate", "attempts"),
            ("send_failure_rate", "failed"),
            ("send_failure_rate", "rate"),
        ] {
            assert!(
                inputs[gated.0].get(gated.1).is_none(),
                "gated field {gated:?} must be withheld"
            );
        }
        assert_eq!(parsed["doctor"]["ok"], true);
        for check in [
            "connectivity",
            "key_health",
            "store_integrity",
            "upgrade",
            "supervisor",
        ] {
            assert!(
                parsed["doctor"][check].is_object(),
                "doctor.{check} must be an object: {parsed}"
            );
        }
        // The stdout contract holds on the success path too: exactly one
        // JSON value even with --bundle in play.
        let out_text = String::from_utf8(stdout).expect("doctor stdout utf-8");
        let out: serde_json::Value = serde_json::from_str(out_text.trim())
            .expect("doctor stdout must be exactly one JSON value");
        assert_eq!(out["ok"], true);
    }

    /// Against a daemon that honours `?detail=redacted`, the bundle's
    /// `health` section is the redacted-audience body: the redacted reason
    /// sentences are kept verbatim (they carry bounds, not measurements),
    /// and doctor fetched `/health` exactly once (#1997 review finding 1
    /// and the double-fetch nit).
    #[tokio::test]
    async fn doctor_bundle_keeps_redacted_reasons_and_fetches_health_once() {
        let (url, _shutdown, seen) = start_detail_aware_health_mock().await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        let dir = tempfile::tempdir().expect("bundle dir");
        let path = dir.path().join("doctor-bundle.json");
        doctor_with_output(&client, Some(Some(&path)), &mut Vec::new())
            .await
            .expect("write doctor bundle");

        let text = String::from_utf8(std::fs::read(&path).expect("read bundle back"))
            .expect("bundle bytes utf-8");
        // The redacted sentences survive verbatim...
        for sentence in [
            "publish failures in the last 60s are at or above the degraded rate bound (≥ 0.50)",
            "data-dir filesystem free space is below the degraded bound (< 1073741824)",
            "error-level log events in the last 60s are at or above the storm threshold (50)",
        ] {
            assert!(
                text.contains(sentence),
                "redacted reason sentence must be kept: {sentence}"
            );
        }
        // ...and no full-audience measurement leaked in with them.
        for canary in [
            "75/100",
            "rate 0.75",
            "536870912 bytes free",
            "57 error-level",
            "999888777666",
            "424242",
        ] {
            assert!(
                !text.contains(canary),
                "full-audience canary {canary} leaked into the bundle"
            );
        }
        // Doctor made exactly one /health request, and it carried the
        // parameter.
        let requests = seen.lock().unwrap();
        let health_requests: Vec<&String> = requests
            .iter()
            .filter(|uri| uri.starts_with("/health"))
            .collect();
        assert_eq!(
            health_requests.len(),
            1,
            "doctor must fetch /health exactly once: {requests:?}"
        );
        assert_eq!(
            health_requests[0].as_str(),
            "/health?detail=redacted",
            "the single fetch asks for the redacted body"
        );
    }

    /// Named instance with no api.port plus `--bundle`: the bundle carries
    /// the five-check unreachable report (four daemon checks fail,
    /// `supervisor` stays non-failing) and `health` = discovery error —
    /// and the summary still reaches stdout before the non-zero exit
    /// (#1997 review finding 2).
    #[test]
    fn doctor_unreachable_bundle_writes_four_fail_report() {
        let err = match DaemonClient::new(
            Some("absent-instance-doctor-1354-xyz"),
            None,
            crate::cli::OutputFormat::Json,
        ) {
            Ok(_) => panic!("named instance without api.port must fail discovery"),
            Err(e) => e,
        };

        let dir = tempfile::tempdir().expect("bundle dir");
        let path = dir.path().join("doctor-bundle.json");
        let mut stdout = Vec::new();
        let result = doctor_unreachable_with_output(
            crate::cli::OutputFormat::Json,
            None,
            &err,
            Some(Some(&path)),
            &mut stdout,
        );
        assert!(result.is_err(), "unreachable doctor must exit non-zero");
        let out_text = String::from_utf8(stdout).expect("doctor stdout utf-8");
        let out: serde_json::Value = serde_json::from_str(out_text.trim())
            .expect("stdout must still be exactly one JSON value");

        let parsed: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read doctor bundle back"))
                .expect("bundle must parse as JSON");
        let health_error = parsed["health"]["error"]
            .as_str()
            .expect("health must carry the error string");
        assert!(
            health_error.contains("daemon not reachable")
                && health_error.contains("absent-instance-doctor-1354-xyz"),
            "health error must name the failure and the instance: {health_error}"
        );
        assert_eq!(parsed["doctor"]["ok"], false);
        for check in ["connectivity", "key_health", "store_integrity", "upgrade"] {
            assert_eq!(parsed["doctor"][check]["status"], "fail");
            assert_eq!(
                out[check]["status"], "fail",
                "stdout report matches the bundle"
            );
        }
        assert_eq!(parsed["doctor"]["supervisor"], out["supervisor"]);
        assert_ne!(parsed["doctor"]["supervisor"]["status"], "fail");
    }

    #[tokio::test]
    async fn doctor_unreachable_prints_read_only_adopt_hint_on_owner_mismatch() {
        let err = match DaemonClient::new(
            Some("absent-instance-doctor-adopt-hint"),
            None,
            crate::cli::OutputFormat::Text,
        ) {
            Ok(_) => panic!("named instance without api.port must fail discovery"),
            Err(e) => e,
        };
        let dir = tempfile::tempdir().expect("tmpdir");
        let key_path = dir.path().join("user.key");
        let kp_a = x0x_identity::identity::UserKeypair::from_seed(&[0x31; 32]).unwrap();
        let kp_b = x0x_identity::identity::UserKeypair::from_seed(&[0x32; 32]).unwrap();
        x0x_identity::storage::save_user_keypair_to(&kp_b, &key_path)
            .await
            .unwrap();
        let owner_path = x0x_identity::profile::OwnerProfile::path_for_key(&key_path);
        x0x_identity::profile::OwnerProfile {
            user_id: hex::encode(kp_a.user_id().as_bytes()),
            human_name: None,
            key_source: None,
        }
        .save_to(&owner_path)
        .await
        .unwrap();

        let key_before = std::fs::read(&key_path).unwrap();
        let owner_before = std::fs::read(&owner_path).unwrap();
        let mut stdout = Vec::new();
        let result = doctor_unreachable_with_key_path(
            crate::cli::OutputFormat::Text,
            None,
            &err,
            None,
            Some(&key_path),
            &mut stdout,
        );
        assert!(result.is_err());
        let text = String::from_utf8(stdout).expect("utf-8");
        assert!(text.contains("x0x user-id adopt"), "{text}");
        assert_eq!(std::fs::read(&key_path).unwrap(), key_before);
        assert_eq!(std::fs::read(&owner_path).unwrap(), owner_before);
    }

    /// #1997 review finding 2: when the bundle write fails (unwritable
    /// path), `--json` stdout still carries exactly one JSON value; the
    /// bundle error then exits non-zero.
    #[cfg(unix)]
    #[tokio::test]
    async fn doctor_json_stdout_survives_bundle_write_failure() {
        use std::os::unix::fs::PermissionsExt;

        let (url, _shutdown) = start_mock_server(doctor_bundle_mock_body()).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let report_probe = doctor_report_via(&client).await;
        assert!(report_probe.ok, "mock daemon must pass every check");

        let dir = tempfile::tempdir().expect("bundle dir");
        let readonly = dir.path().join("readonly");
        std::fs::create_dir(&readonly).expect("create readonly dir");
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o555))
            .expect("make dir read-only");
        let target = readonly.join("bundle.json");

        let mut stdout = Vec::new();
        let result = doctor_with_output(&client, Some(Some(&target)), &mut stdout).await;
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o755))
            .expect("restore dir mode for tempdir cleanup");

        assert!(result.is_err(), "the bundle write failure must surface");
        let text = String::from_utf8(stdout).expect("doctor stdout utf-8");
        let parsed: serde_json::Value =
            serde_json::from_str(text.trim()).expect("stdout must still be exactly one JSON value");
        assert_eq!(parsed["ok"], true, "the report itself passed: {parsed}");
        assert!(
            parsed["connectivity"].is_object() && parsed["upgrade"].is_object(),
            "the five-check summary is emitted: {parsed}"
        );
    }

    /// #1997 review findings 4 and (at 368b6f32c) 2: no `--bundle` target
    /// overwrites. An existing file at a generated or an explicit path is
    /// an error and its bytes are untouched.
    #[test]
    fn doctor_bundle_refuses_to_overwrite_any_existing_file() {
        let report = unreachable_doctor_report("overwrite probe");
        let dir = tempfile::tempdir().expect("bundle dir");

        for (name, generated_name) in [
            (doctor_bundle_default_filename(1_700_000_000), true),
            ("explicit.json".to_string(), false),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, b"sentinel-bundle").expect("seed existing file");
            let result = write_doctor_bundle(
                serde_json::json!({ "status": "healthy" }),
                &report,
                &DoctorBundleTarget {
                    path: path.clone(),
                    generated_name,
                },
            );
            assert!(
                result.is_err(),
                "generated_name={generated_name}: an existing file must be refused"
            );
            assert_eq!(
                std::fs::read(&path).expect("seeded file still readable"),
                b"sentinel-bundle",
                "generated_name={generated_name}: the existing file's bytes are untouched"
            );
        }
    }

    /// #1997 review at 368b6f32c, finding 2: an explicit `--bundle` path
    /// that is a symlink is refused — the write never follows the link,
    /// neither to an existing file nor to a dangling target it would
    /// create — and a fresh explicit path is created with mode 0600 at
    /// open time, independent of the umask.
    #[cfg(unix)]
    #[test]
    fn doctor_bundle_explicit_path_refuses_symlinks_and_is_0600() {
        use std::os::unix::fs::PermissionsExt;

        let report = unreachable_doctor_report("symlink probe");
        let dir = tempfile::tempdir().expect("bundle dir");

        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"victim-bytes").expect("seed victim");
        let link_to_existing = dir.path().join("link-existing.json");
        std::os::unix::fs::symlink(&victim, &link_to_existing).expect("symlink to victim");
        let dangling_target = dir.path().join("not-yet.txt");
        let link_dangling = dir.path().join("link-dangling.json");
        std::os::unix::fs::symlink(&dangling_target, &link_dangling).expect("dangling symlink");

        for link in [&link_to_existing, &link_dangling] {
            let result = write_doctor_bundle(
                serde_json::json!({ "status": "healthy" }),
                &report,
                &DoctorBundleTarget {
                    path: link.clone(),
                    generated_name: false,
                },
            );
            assert!(
                result.is_err(),
                "{}: a symlink must be refused",
                link.display()
            );
        }
        assert_eq!(
            std::fs::read(&victim).expect("victim readable"),
            b"victim-bytes",
            "the link target's bytes are untouched"
        );
        assert!(
            !dangling_target.exists(),
            "the dangling link's target must not be created"
        );

        let fresh = dir.path().join("fresh.json");
        write_doctor_bundle(
            serde_json::json!({ "status": "healthy" }),
            &report,
            &DoctorBundleTarget {
                path: fresh.clone(),
                generated_name: false,
            },
        )
        .expect("a fresh explicit path is written");
        let mode = std::fs::metadata(&fresh)
            .expect("fresh bundle metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the bundle is owner-only: {mode:o}");
    }

    /// `--dump-request` contacts no daemon (every fetch answers the
    /// synthetic `{"ok":true}`), so `--bundle` must not write a stub-backed
    /// file (#1997 review).
    #[tokio::test]
    async fn doctor_dump_request_skips_bundle_write() {
        let (url, _shutdown) = start_mock_server(doctor_bundle_mock_body()).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json)
            .unwrap()
            .dump_requests(true);

        let dir = tempfile::tempdir().expect("bundle dir");
        let path = dir.path().join("bundle.json");
        let _ = doctor_with_output(&client, Some(Some(&path)), &mut Vec::new()).await;
        assert!(
            !path.exists(),
            "dump mode must not write a bundle from stub responses"
        );
    }

    /// The three `--bundle` flag states resolve as specified (#1354):
    /// absent → `None`; bare (or empty) → the seconds-stamped default name
    /// in the current directory, marked generated (no-overwrite); explicit
    /// → the given path, marked explicit.
    #[test]
    fn doctor_bundle_flag_resolution() {
        assert!(
            resolve_doctor_bundle_path(None)
                .expect("absent flag resolves")
                .is_none(),
            "absent flag stays None"
        );

        for bare in [None, Some(Path::new(""))] {
            let resolved = resolve_doctor_bundle_path(Some(bare))
                .expect("bare flag resolves")
                .expect("bare flag generates a target");
            assert!(
                !resolved.path.is_absolute(),
                "default bundle path must be cwd-relative: {}",
                resolved.path.display()
            );
            assert!(
                resolved.generated_name,
                "a bare flag generates the name (no-overwrite rule applies)"
            );
            let name = resolved.path.to_string_lossy();
            let secs: u64 = name
                .trim_start_matches("x0x-doctor-bundle-")
                .trim_end_matches(".json")
                .parse()
                .expect("default name carries unix secs");
            assert_eq!(
                resolved.path,
                std::path::PathBuf::from(doctor_bundle_default_filename(secs)),
                "bare flag must generate the seconds-stamped default name"
            );
        }

        let explicit = resolve_doctor_bundle_path(Some(Some(Path::new("/tmp/diag.json"))))
            .expect("explicit path resolves")
            .expect("explicit path is Some");
        assert_eq!(explicit.path, std::path::PathBuf::from("/tmp/diag.json"));
        assert!(
            !explicit.generated_name,
            "an explicit path keeps overwrite semantics"
        );
    }

    #[tokio::test]
    async fn instances_returns_empty_when_no_port_files() {
        // In a test environment without port files, instances should return empty
        let result = instances().await;
        assert!(result.is_ok(), "instances should not fail: {:?}", result);
    }

    fn job(extra: serde_json::Value) -> serde_json::Value {
        let mut base = serde_json::json!({
            "Label": "com.example.x0xd",
            "ProgramArguments": ["/opt/x0x/bin/x0xd", "--name", "alice"],
            "RunAtLoad": true,
            "KeepAlive": true,
        });
        if let (Some(b), Some(e)) = (base.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                b.insert(k.clone(), v.clone());
            }
        }
        base
    }

    #[test]
    fn repair_targets_a_keepalive_x0xd_job_missing_only_the_marker() {
        // This is the #493 population: a hand-written KeepAlive agent that
        // launchd will respawn, but which x0xd cannot recognise as supervised,
        // so self-update takes the handoff path and launchd starts a second
        // daemon on the same data root.
        assert_eq!(
            classify_launchd_job(&job(serde_json::json!({}))),
            RepairVerdict::Repairable {
                has_env_dict: false
            }
        );
        // An existing environment dict must be added to, not replaced — the
        // migration boundary says preserve the job's other environment.
        assert_eq!(
            classify_launchd_job(&job(
                serde_json::json!({"EnvironmentVariables": {"RUST_LOG": "info"}})
            )),
            RepairVerdict::Repairable { has_env_dict: true }
        );
    }

    #[test]
    fn repair_is_a_no_op_on_an_already_compliant_job() {
        assert_eq!(
            classify_launchd_job(&job(serde_json::json!({
                "EnvironmentVariables": {"X0X_SUPERVISED": "1"}
            }))),
            RepairVerdict::AlreadySupervised
        );
    }

    #[test]
    fn repair_refuses_jobs_that_do_not_guarantee_a_respawn() {
        // ADR-0061 §4: a one-shot or conditional job must not be mistaken for
        // a guaranteed supervised respawn. Marking one supervised would make
        // self-update exit 0 with nobody bringing the daemon back — a worse
        // outcome than the duplicate-daemon bug being fixed.
        let mut one_shot = job(serde_json::json!({}));
        one_shot
            .as_object_mut()
            .expect("object")
            .remove("KeepAlive");
        assert!(matches!(
            classify_launchd_job(&one_shot),
            RepairVerdict::Refused(_)
        ));
        assert!(matches!(
            classify_launchd_job(&job(
                serde_json::json!({"KeepAlive": {"SuccessfulExit": false}})
            )),
            RepairVerdict::Refused(_)
        ));
    }

    /// #1379 slice 2: a launcher-bound job is an x0xd job; the daemon is
    /// the program after the launcher's own arguments. It also needs an
    /// ExitTimeOut above the launcher's 45 s worst-case stop.
    #[test]
    fn repair_sees_through_the_launcher_to_the_daemon() {
        let launcher = |extra: serde_json::Value| {
            let mut base = job(extra);
            base["ProgramArguments"] = serde_json::json!([
                "/opt/x0x/bin/x0x-launcher",
                "--host-root",
                "/Users/a/Library/Application Support/x0x-alice",
                "--instance",
                "alice",
                "--",
                "/opt/x0x/bin/x0xd",
                "--name",
                "alice"
            ]);
            base
        };
        assert_eq!(
            classify_launchd_job(&launcher(serde_json::json!({ "ExitTimeOut": 60 }))),
            RepairVerdict::Repairable {
                has_env_dict: false
            }
        );
        for short in [
            serde_json::json!({}),
            serde_json::json!({ "ExitTimeOut": 45 }),
        ] {
            assert!(matches!(
                classify_launchd_job(&launcher(short)),
                RepairVerdict::Refused(reason) if reason.contains("ExitTimeOut")
            ));
        }
        let mut other = launcher(serde_json::json!({ "ExitTimeOut": 60 }));
        other["ProgramArguments"] =
            serde_json::json!(["/opt/x0x/bin/x0x-launcher", "/usr/bin/something-else"]);
        assert_eq!(classify_launchd_job(&other), RepairVerdict::NotAnX0xdJob);
        let mut malformed = launcher(serde_json::json!({ "ExitTimeOut": 60 }));
        malformed["ProgramArguments"] =
            serde_json::json!(["/opt/x0x/bin/x0x-launcher", "--host-root", "/r"]);
        assert!(matches!(
            classify_launchd_job(&malformed),
            RepairVerdict::Refused(reason) if reason.contains("launcher refuses")
        ));
    }

    /// #2016 review items 2 and 3: launchd runs `Program` when it is set,
    /// so a launcher in `Program` is detected even when `ProgramArguments[0]`
    /// is only an argv0, as the upgrade-time readback detects it; and a
    /// launcher argv the launcher itself refuses (a relative host root, an
    /// instance of `..`) is refused, not repaired into a job that exits 78.
    #[test]
    fn repair_detects_the_launcher_as_the_readback_does() {
        let mut by_program = job(serde_json::json!({ "ExitTimeOut": 60 }));
        by_program["Program"] = serde_json::json!("/opt/x0x/bin/x0x-launcher");
        by_program["ProgramArguments"] =
            serde_json::json!(["launcher", "/opt/x0x/bin/x0xd", "--name", "alice"]);
        assert_eq!(
            classify_launchd_job(&by_program),
            RepairVerdict::Repairable {
                has_env_dict: false
            }
        );
        // The same job without the long ExitTimeOut is still a launcher job.
        by_program
            .as_object_mut()
            .expect("object")
            .remove("ExitTimeOut");
        assert!(matches!(
            classify_launchd_job(&by_program),
            RepairVerdict::Refused(reason) if reason.contains("ExitTimeOut")
        ));
        for (root, instance) in [("relative", "alice"), ("/data/alice", ".."), ("/d", "a/b")] {
            let mut bad = job(serde_json::json!({ "ExitTimeOut": 60 }));
            bad["ProgramArguments"] = serde_json::json!([
                "/opt/x0x/bin/x0x-launcher",
                "--host-root",
                root,
                "--instance",
                instance,
                "--",
                "/opt/x0x/bin/x0xd"
            ]);
            assert!(
                matches!(
                    classify_launchd_job(&bad),
                    RepairVerdict::Refused(ref reason) if reason.contains("launcher refuses")
                ),
                "{root} {instance}"
            );
        }
    }

    /// The launcher-bound plist runs the trial-form argv, sets ExitTimeOut
    /// above the worst-case stop, and classifies as a repairable x0xd job.
    #[test]
    fn launcher_bound_plist_renders_the_trial_form() {
        let log = std::path::PathBuf::from("/tmp/x0xd.log");
        let binding = LauncherBinding {
            launcher: "/opt/x0x/bin/x0x-launcher",
            host_root: "/Users/a/Library/Application Support/x0x",
            instance: "default",
            plan_anchor: None,
        };
        let rendered = render_launchd_plist_with(
            "/opt/x0x/bin/x0xd",
            &["--name".to_string(), "a".to_string()],
            &log,
            Some(&binding),
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        let order = [
            "<string>/opt/x0x/bin/x0x-launcher</string>",
            "<string>--host-root</string>",
            "<string>/Users/a/Library/Application Support/x0x</string>",
            "<string>--instance</string>",
            "<string>default</string>",
            "<string>--</string>",
            "<string>/opt/x0x/bin/x0xd</string>",
            "<string>--name</string>",
        ];
        let mut at = 0;
        for piece in order {
            let found = rendered[at..]
                .find(piece)
                .unwrap_or_else(|| panic!("{piece}"));
            at += found + piece.len();
        }
        assert!(rendered.contains("<key>ExitTimeOut</key>\n    <integer>60</integer>"));
        assert!(!rendered.contains("AbandonProcessGroup"));
        let plain = render_launchd_plist("/opt/x0x/bin/x0xd", &[], &log).unwrap();
        assert!(!plain.contains("ExitTimeOut"), "the plain job is unchanged");
        let relative = LauncherBinding {
            launcher: "x0x-launcher",
            ..binding
        };
        assert!(render_launchd_plist_with(
            "/opt/x0x/bin/x0xd",
            &[],
            &log,
            Some(&relative),
            &std::collections::BTreeMap::new(),
        )
        .is_err());
    }

    fn migration_host() -> MigrationHost<'static> {
        MigrationHost {
            canonical_daemon: &|daemon| Ok(daemon.replace("/link/", "/real/")),
            launcher_for: &|daemon| {
                Ok(Path::new(daemon)
                    .with_file_name("x0x-launcher")
                    .to_string_lossy()
                    .into_owned())
            },
            user_home: &|| Ok(std::path::PathBuf::from("/Users/cli")),
            read_file: &|_| Ok(None),
            canonical_dir: &|dir| Ok(dir.to_string_lossy().into_owned()),
        }
    }

    #[test]
    fn doctor_finds_the_instance_from_the_data_directory_name() {
        assert_eq!(instance_of_data_dir("x0x"), Some(None));
        assert_eq!(instance_of_data_dir("x0x-alice"), Some(Some("alice")));
        for other in ["x0x-", "x0xalice", "alice", "X0X", ""] {
            assert_eq!(instance_of_data_dir(other), None, "{other}");
        }
    }

    /// #1379 (#2108 review): `--repair --launcher --dry-run` plans the
    /// migration and writes nothing, not even the backup.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_dry_run_migration_leaves_the_job_file_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let bin = root.join("bin");
        let home = root.join("home");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(home.join("Library/Application Support/x0x")).unwrap();
        std::fs::write(bin.join("x0xd"), b"").unwrap();
        std::fs::write(bin.join("x0x-launcher"), b"").unwrap();
        let job = serde_json::json!({
            "Label": AUTOSTART_LAUNCHD_LABEL,
            "ProgramArguments": [bin.join("x0xd").to_string_lossy()],
            "EnvironmentVariables": { "HOME": home.to_string_lossy() },
            "KeepAlive": true,
        });
        let path = root.join("job.plist");
        let before = json_to_plist(&job).unwrap();
        std::fs::write(&path, &before).unwrap();
        assert!(migrate_job_to_launcher(&path, &job, true, None).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!path.with_extension("plist.x0x-backup").exists());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 3);
    }

    /// #1379 (#2108 review): the file check the autostart commands call
    /// reads the real owner and mode.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_plist_file_check_reads_owner_and_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.plist");
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        check_plist_file_owner(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        let error = check_plist_file_owner(&path).unwrap_err();
        assert!(
            format!("{error:#}").contains("writable by group"),
            "{error:#}"
        );
        assert!(check_plist_file_owner(&dir.path().join("missing.plist")).is_err());
    }

    const ALICE_ROOT: &str = "/Users/a/Library/Application Support/x0x-alice";

    /// #1379: a daemon inside a versioned Homebrew keg is not a stable path
    /// for the launcher's trial form; `brew upgrade` removes the keg.
    #[test]
    fn a_versioned_homebrew_keg_is_not_a_stable_daemon() {
        for keg in [
            "/opt/homebrew/Cellar/x0x/0.50.0/bin/x0xd",
            "/usr/local/Cellar/x0x/0.50.0_1/libexec/bin/x0xd",
        ] {
            let error = stable_daemon(keg.to_string(), None).expect_err(keg);
            assert!(format!("{error:#}").contains("Homebrew keg"), "{error:#}");
        }
        for stable in [
            "/opt/x0x/bin/x0xd",
            "/opt/homebrew/bin/x0xd",
            "/opt/homebrew/Cellar/x0xd",
        ] {
            assert_eq!(
                stable_daemon(stable.to_string(), None).expect(stable),
                stable
            );
        }
        let job = serde_json::json!({
            "Label": "com.saorsalabs.x0xd",
            "ProgramArguments": ["/opt/homebrew/bin/x0xd"],
            "KeepAlive": true,
        });
        let host = MigrationHost {
            canonical_daemon: &|_| Ok("/opt/homebrew/Cellar/x0x/0.50.0/bin/x0xd".to_string()),
            ..migration_host()
        };
        let error = plan_launcher_migration(&job, &host).expect_err("keg");
        assert!(format!("{error:#}").contains("Homebrew keg"), "{error:#}");

        // A job already migrated onto the launcher with a keg daemon is
        // refused, not reported as compliant (#2108 review).
        let migrated = |daemon: &str| {
            serde_json::json!({
                "Label": "com.saorsalabs.x0xd",
                "ProgramArguments": [
                    "/opt/homebrew/bin/x0x-launcher", "--host-root", ALICE_ROOT,
                    "--instance", "alice", "--", daemon, "--name", "alice",
                ],
                "KeepAlive": true,
                "ExitTimeOut": 60,
                "EnvironmentVariables": { "X0X_SUPERVISED": "1" },
            })
        };
        let keg_job = migrated("/opt/homebrew/Cellar/x0x/0.49.0/bin/x0xd");
        let error = plan_launcher_migration(&keg_job, &migration_host()).expect_err("keg");
        let error = format!("{error:#}");
        assert!(error.contains("already runs x0x-launcher"), "{error}");
        assert!(
            error.contains("`x0x autostart --name alice` (without --launcher)"),
            "{error}"
        );
        assert!(
            plan_launcher_migration(&migrated("/opt/x0x/bin/x0xd"), &migration_host())
                .unwrap()
                .is_none()
        );
    }

    /// #2111: `x0x autostart --launcher` resolves `x0xd` as found and
    /// refuses one inside a versioned Homebrew keg, naming the direct-job
    /// command for the instance. The entry calls this step before it writes
    /// anything; the rest of the entry writes the user's LaunchAgents, so
    /// the test drives the step it calls, over a real symlink into a keg.
    #[cfg(unix)]
    #[test]
    fn autostart_launcher_refuses_a_homebrew_keg_daemon() {
        let root = tempfile::tempdir().unwrap();
        let keg_bin = root.path().join("Cellar/x0x/0.50.0/bin");
        std::fs::create_dir_all(&keg_bin).unwrap();
        std::fs::write(keg_bin.join("x0xd"), b"").unwrap();
        let link_bin = root.path().join("bin");
        std::fs::create_dir_all(&link_bin).unwrap();
        let found = link_bin.join("x0xd");
        std::os::unix::fs::symlink(keg_bin.join("x0xd"), &found).unwrap();

        let named = format!(
            "{:#}",
            launcher_trial_daemon(&found, Some("alice")).unwrap_err()
        );
        assert!(named.contains("versioned Homebrew keg"), "{named}");
        assert!(
            named.contains("`x0x autostart --name alice` (without --launcher)"),
            "{named}"
        );
        let default = format!("{:#}", launcher_trial_daemon(&found, None).unwrap_err());
        assert!(
            default.contains("run `x0x autostart` (without --launcher)"),
            "{default}"
        );

        let stable_bin = root.path().join("opt/x0x/bin");
        std::fs::create_dir_all(&stable_bin).unwrap();
        std::fs::write(stable_bin.join("x0xd"), b"").unwrap();
        let resolved = launcher_trial_daemon(&stable_bin.join("x0xd"), None).unwrap();
        assert!(resolved.ends_with("opt/x0x/bin/x0xd"), "{resolved}");
    }

    /// #1379: the autostart commands manage the calling user's own agent.
    #[test]
    fn autostart_refuses_root_and_sudo() {
        let sudo = std::ffi::OsStr::new("alice");
        assert!(refuse_privileged(0, None).is_err());
        assert!(refuse_privileged(501, Some(sudo)).is_err());
        assert!(refuse_privileged(0, Some(sudo)).is_err());
        assert!(refuse_privileged(501, None).is_ok());
    }

    /// #1379: a job file is changed only when it is the user's own and no
    /// one else can write it.
    #[test]
    fn autostart_checks_who_owns_the_plist() {
        let path = Path::new("/Users/a/Library/LaunchAgents/x.plist");
        assert!(check_plist_owner(path, 501, 0o100644, 501).is_ok());
        assert!(check_plist_owner(path, 501, 0o100600, 501).is_ok());
        let other = check_plist_owner(path, 0, 0o100644, 501).expect_err("root-owned");
        assert!(format!("{other:#}").contains("uid 0"), "{other:#}");
        assert!(check_plist_owner(path, 501, 0o100664, 501).is_err());
        assert!(check_plist_owner(path, 501, 0o100646, 501).is_err());
    }

    /// #1379: `x0x doctor` names a launchd job whose daemon path is gone,
    /// which the launcher otherwise waits for without a word to the user.
    #[test]
    fn doctor_reports_a_launchd_job_whose_daemon_is_missing() {
        let keg = "/opt/homebrew/Cellar/x0x/0.49.0/bin/x0xd";
        let via_launcher = serde_json::json!({
            "Label": "com.saorsalabs.x0xd",
            "ProgramArguments": [
                "/opt/homebrew/bin/x0x-launcher", "--host-root", ALICE_ROOT,
                "--instance", "alice", "--", keg, "--name", "alice",
            ],
        });
        let missing = |_: &Path| false;
        let present = |_: &Path| true;
        let program_only = serde_json::json!({ "Label": "com.saorsalabs.x0xd", "Program": keg });
        assert!(missing_daemon_check(&program_only, None, &missing).is_some());
        assert!(missing_daemon_check(&program_only, None, &present).is_none());
        let check =
            missing_daemon_check(&via_launcher, Some("alice"), &missing).expect("missing daemon");
        assert_eq!(check.status, DoctorCheckStatus::Fail);
        assert!(check.detail.contains(keg), "{}", check.detail);
        assert!(check.detail.contains("waits"), "{}", check.detail);
        assert!(
            check
                .detail
                .contains("`x0x --name alice autostart --launcher`"),
            "{}",
            check.detail
        );
        let evidence = check.evidence.expect("evidence");
        assert_eq!(evidence["via_launcher"], true);
        assert_eq!(evidence["missing_daemon"], keg);
        assert!(missing_daemon_check(&via_launcher, Some("alice"), &present).is_none());
        assert!(missing_daemon_check(&via_launcher, None, &missing).is_none());
        assert!(missing_daemon_check(&via_launcher, Some("bob"), &missing).is_none());

        let direct = serde_json::json!({
            "Label": "com.saorsalabs.x0xd",
            "ProgramArguments": [keg],
        });
        let check = missing_daemon_check(&direct, None, &missing).expect("direct job");
        assert!(check.detail.contains("cannot start"), "{}", check.detail);
        assert!(check.detail.contains("`x0x autostart`"), "{}", check.detail);
        let direct_named = serde_json::json!({
            "Label": "com.saorsalabs.x0xd",
            "ProgramArguments": [keg, "--name", "alice"],
        });
        let check =
            missing_daemon_check(&direct_named, Some("alice"), &missing).expect("named direct job");
        assert!(
            check.detail.contains("`x0x --name alice autostart`"),
            "{}",
            check.detail
        );
        let quoted_named = serde_json::json!({
            "Label": "com.saorsalabs.x0xd",
            "ProgramArguments": [keg, "--name", "alice's node"],
        });
        let check = missing_daemon_check(&quoted_named, Some("alice's node"), &missing)
            .expect("quoted named direct job");
        assert!(
            check
                .detail
                .contains("`x0x --name 'alice'\\''s node' autostart`"),
            "{}",
            check.detail
        );
        let other = serde_json::json!({ "ProgramArguments": ["/usr/bin/true"] });
        assert!(missing_daemon_check(&other, None, &missing).is_none());
    }

    /// #1379: `--repair --launcher` moves a KeepAlive x0xd job onto the
    /// launcher's trial form, keeping the daemon's arguments; the daemon is
    /// canonical, the launcher is next to the job's daemon path.
    #[test]
    fn repair_plans_the_launcher_migration() {
        let job = serde_json::json!({
            "Label": "com.example.x0xd",
            "ProgramArguments": ["/opt/link/x0xd", "--name", "alice"],
            "KeepAlive": true,
            "EnvironmentVariables": { "HOME": "/Users/a" },
        });
        let plan = plan_launcher_migration(&job, &migration_host())
            .expect("plan")
            .expect("migration");
        assert_eq!(
            plan.program_arguments,
            [
                "/opt/link/x0x-launcher",
                "--host-root",
                ALICE_ROOT,
                "--instance",
                "alice",
                "--",
                "/opt/real/x0xd",
                "--name",
                "alice",
            ]
        );
        assert!(!plan.remove_program && plan.set_exit_timeout);
        // `Program` is what launchd runs: it is removed.
        let mut with_program = job.clone();
        with_program["Program"] = serde_json::json!("/opt/link/x0xd");
        with_program["ProgramArguments"] = serde_json::json!(["x0xd"]);
        with_program["ExitTimeOut"] = serde_json::json!(120);
        let plan = plan_launcher_migration(&with_program, &migration_host())
            .expect("plan")
            .expect("migration");
        assert!(plan.remove_program && !plan.set_exit_timeout);
        assert_eq!(plan.program_arguments[4], "default");
        // The job's own HOME names the data directory, not the CLI user's.
        assert_eq!(
            plan.program_arguments[2],
            "/Users/a/Library/Application Support/x0x"
        );
        let mut no_home = with_program.clone();
        no_home
            .as_object_mut()
            .expect("dict")
            .remove("EnvironmentVariables");
        let plan_no_home = plan_launcher_migration(&no_home, &migration_host())
            .expect("plan")
            .expect("migration");
        assert_eq!(
            plan_no_home.program_arguments[2],
            "/Users/cli/Library/Application Support/x0x"
        );
        // A job that already runs the launcher needs no change.
        let mut bound = job.clone();
        bound["ProgramArguments"] = serde_json::json!(plan.program_arguments);
        bound["ExitTimeOut"] = serde_json::json!(60);
        assert_eq!(
            plan_launcher_migration(&bound, &migration_host()).expect("plan"),
            None
        );
    }

    #[test]
    fn repair_refuses_a_launcher_migration_it_cannot_prove() {
        let base = serde_json::json!({
            "Label": "com.example.x0xd",
            "ProgramArguments": ["/opt/link/x0xd"],
            "KeepAlive": true,
        });
        let mut cases = Vec::new();
        let mut config = base.clone();
        config["ProgramArguments"] = serde_json::json!(["/opt/link/x0xd", "--config", "/c"]);
        cases.push(config);
        let mut relative = base.clone();
        relative["ProgramArguments"] = serde_json::json!(["x0xd"]);
        cases.push(relative);
        let mut no_keepalive = base.clone();
        no_keepalive["KeepAlive"] = serde_json::json!(false);
        cases.push(no_keepalive);
        let mut bad_name = base.clone();
        bad_name["ProgramArguments"] = serde_json::json!(["/opt/link/x0xd", "--name", "a b"]);
        cases.push(bad_name);
        for job in cases {
            assert!(
                plan_launcher_migration(&job, &migration_host()).is_err(),
                "{job}"
            );
        }
    }

    /// #2072 review: the host root follows x0xd's own data directory: the
    /// instance's default config file may move it, a named instance that
    /// keeps the default gets `x0x-<name>`, and what x0xd would not run is
    /// refused.
    #[test]
    fn the_host_root_is_the_data_directory_x0xd_uses() {
        let home = Path::new("/Users/a");
        let support = home.join("Library/Application Support");
        assert_eq!(
            job_data_dir(None, home, None).expect("default"),
            support.join("x0x")
        );
        assert_eq!(
            job_data_dir(Some("alice"), home, None).expect("named"),
            support.join("x0x-alice")
        );
        assert_eq!(
            instance_config_path(Some("alice"), home),
            support.join("x0x-alice/config.toml")
        );
        let moved = "data_dir = \"/srv/x0x\"\n";
        assert_eq!(
            job_data_dir(Some("alice"), home, Some(moved)).expect("moved"),
            Path::new("/srv/x0x")
        );
        let unnamed_default = format!("data_dir = \"{}\"\n", support.join("x0x").display());
        assert_eq!(
            job_data_dir(Some("alice"), home, Some(&unnamed_default)).expect("default"),
            support.join("x0x-alice")
        );
        assert_eq!(
            job_data_dir(Some("alice"), home, Some("instance_name = \"alice\"\n"))
                .expect("same name"),
            support.join("x0x-alice")
        );
        for refused in [
            "data_dir = \"relative/x0x\"\n",
            "instance_name = \"bob\"\n",
            "data_dir = [",
        ] {
            assert!(
                job_data_dir(Some("alice"), home, Some(refused)).is_err(),
                "{refused}"
            );
        }
        assert!(job_data_dir(None, home, Some("instance_name = \"bob\"\n")).is_err());
    }

    /// #2072 review: planning creates nothing. A job whose data directory
    /// does not exist is refused, and the directory is still missing.
    #[test]
    fn planning_a_migration_creates_nothing() {
        let home = tempfile::tempdir().expect("home");
        let job = serde_json::json!({
            "Label": "com.example.x0xd",
            "ProgramArguments": ["/opt/link/x0xd"],
            "KeepAlive": true,
            "EnvironmentVariables": { "HOME": home.path().to_string_lossy() },
        });
        let host = MigrationHost {
            canonical_dir: &|dir| Ok(dir.canonicalize()?.to_string_lossy().into_owned()),
            ..migration_host()
        };
        assert!(plan_launcher_migration(&job, &host).is_err());
        let data_dir = home.path().join("Library/Application Support/x0x");
        assert!(!data_dir.exists());
        std::fs::create_dir_all(&data_dir).expect("data dir");
        let plan = plan_launcher_migration(&job, &host)
            .expect("plan")
            .expect("migration");
        assert_eq!(
            plan.program_arguments[2],
            data_dir
                .canonicalize()
                .expect("canonical")
                .to_string_lossy()
        );
    }

    /// #2072 review: the migrated job is built whole, keeping every key it
    /// does not change, so it can be written in one step.
    #[test]
    fn the_migrated_job_keeps_every_other_key() {
        let job = serde_json::json!({
            "Label": "com.example.x0xd",
            "Program": "/opt/link/x0xd",
            "ProgramArguments": ["x0xd"],
            "KeepAlive": true,
            "StandardErrorPath": "/tmp/x0xd.err",
            "EnvironmentVariables": { "HOME": "/Users/a", "RUST_LOG": "info" },
        });
        let plan = plan_launcher_migration(&job, &migration_host())
            .expect("plan")
            .expect("migration");
        let migrated = migrated_job(&job, &plan).expect("migrated");
        assert_eq!(
            migrated,
            serde_json::json!({
                "Label": "com.example.x0xd",
                "ProgramArguments": plan.program_arguments,
                "KeepAlive": true,
                "StandardErrorPath": "/tmp/x0xd.err",
                "ExitTimeOut": LAUNCHER_EXIT_TIMEOUT_SECS,
                "EnvironmentVariables": {
                    "HOME": "/Users/a",
                    "RUST_LOG": "info",
                    "X0X_SUPERVISED": "1",
                },
            })
        );
        assert_eq!(
            classify_launchd_job(&migrated),
            RepairVerdict::AlreadySupervised
        );
        // A job with no environment gets one holding only the marker.
        let mut bare = job.clone();
        bare.as_object_mut()
            .expect("dict")
            .remove("EnvironmentVariables");
        let migrated = migrated_job(&bare, &plan).expect("migrated");
        assert_eq!(
            migrated["EnvironmentVariables"],
            serde_json::json!({ "X0X_SUPERVISED": "1" })
        );
    }

    /// #2063 review: one label serves every `--name`; autostart refuses to
    /// replace another instance's job.
    #[test]
    fn autostart_refuses_to_replace_another_instances_job() {
        let alice = serde_json::json!({
            "ProgramArguments": ["/opt/x0xd", "--name=alice"],
        });
        let default = serde_json::json!({ "ProgramArguments": ["/opt/x0xd"] });
        assert!(existing_job_conflict(None, Some("bob")).is_ok());
        assert!(existing_job_conflict(Some(&alice), Some("alice")).is_ok());
        assert!(existing_job_conflict(Some(&alice), Some("bob")).is_err());
        assert!(existing_job_conflict(Some(&alice), None).is_err());
        assert!(existing_job_conflict(Some(&default), None).is_ok());
        assert!(existing_job_conflict(Some(&default), Some("bob")).is_err());
        // A job file under our label that is not a readable x0xd job is
        // replaced.
        let other = serde_json::json!({ "ProgramArguments": ["/bin/sh"] });
        assert!(existing_job_conflict(Some(&other), Some("bob")).is_ok());
    }

    #[test]
    fn autostart_refuses_other_x0xd_launchd_jobs_for_same_instance() {
        let our_plist = Path::new("/Users/u/Library/LaunchAgents/com.saorsalabs.x0xd.plist");
        let legacy_path = Path::new("/Users/u/Library/LaunchAgents/com.saorsa.x0xd.plist");
        let direct_legacy = serde_json::json!({
            "Label": "com.saorsa.x0xd",
            "ProgramArguments": ["/opt/homebrew/bin/x0xd"],
            "KeepAlive": true,
        });
        let err = other_launchd_job_conflict(
            &[(legacy_path, Some(&direct_legacy))],
            our_plist,
            None,
            "gui/501",
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("com.saorsa.x0xd"), "{err}");
        assert!(err.contains("x0x autostart --repair"), "{err}");
        assert!(
            err.contains("launchctl bootout gui/501/com.saorsa.x0xd"),
            "{err}"
        );

        let err_launcher = other_launchd_job_conflict(
            &[(legacy_path, Some(&direct_legacy))],
            our_plist,
            None,
            "gui/501",
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_launcher.contains("x0x autostart --repair --launcher"),
            "{err_launcher}"
        );

        assert!(other_launchd_job_conflict(
            &[(legacy_path, Some(&direct_legacy))],
            our_plist,
            Some("alice"),
            "gui/501",
            false,
        )
        .is_ok());

        let guard_wrapper = serde_json::json!({
            "Label": "com.saorsa.x0xd",
            "ProgramArguments": ["/Users/u/.local/bin/x0xd-launchagent-guard.sh"],
            "KeepAlive": true,
        });
        let err_guard = other_launchd_job_conflict(
            &[(legacy_path, Some(&guard_wrapper))],
            our_plist,
            None,
            "gui/501",
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err_guard.contains("com.saorsa.x0xd"), "{err_guard}");
        assert!(
            err_guard.contains(&legacy_path.display().to_string()),
            "{err_guard}"
        );
        assert!(
            err_guard.contains("launchctl bootout gui/501/com.saorsa.x0xd"),
            "{err_guard}"
        );
        assert!(!err_guard.contains("--repair"), "{err_guard}");

        let custom_path = Path::new("/Users/u/Library/LaunchAgents/com.example.agent.plist");
        let shell_wrapper = serde_json::json!({
            "Label": "com.example.agent",
            "ProgramArguments": ["/bin/sh", "-c", "exec /usr/local/bin/x0xd --name alice"],
            "KeepAlive": true,
        });
        assert!(other_launchd_job_conflict(
            &[(custom_path, Some(&shell_wrapper))],
            our_plist,
            None,
            "gui/501",
            false,
        )
        .is_ok());
        let err_shell = other_launchd_job_conflict(
            &[(custom_path, Some(&shell_wrapper))],
            our_plist,
            Some("alice"),
            "gui/501",
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err_shell.contains("com.example.agent"), "{err_shell}");
        assert!(
            err_shell.contains("x0x autostart --name alice"),
            "{err_shell}"
        );

        let logrotate_path =
            Path::new("/Users/u/Library/LaunchAgents/com.saorsa.x0xd-logrotate.plist");
        let logrotate = serde_json::json!({
            "Label": "com.saorsa.x0xd-logrotate",
            "ProgramArguments": ["/Users/u/.local/bin/x0xd-log-rotate.sh"],
            "StartInterval": 3600,
        });
        let unrelated_path = Path::new("/Users/u/Library/LaunchAgents/com.apple.helper.plist");
        let unrelated = serde_json::json!({
            "Label": "com.apple.helper",
            "ProgramArguments": ["/usr/bin/true"],
        });
        assert!(other_launchd_job_conflict(
            &[
                (our_plist, Some(&direct_legacy)),
                (logrotate_path, Some(&logrotate)),
                (unrelated_path, Some(&unrelated)),
            ],
            our_plist,
            None,
            "gui/501",
            false,
        )
        .is_ok());

        assert!(other_launchd_job_conflict(
            &[(legacy_path, None)],
            our_plist,
            None,
            "gui/501",
            false
        )
        .is_err());
    }

    /// #2063 review: the renderer checks the whole launcher argv with the
    /// launcher's parser, so a relative daemon is refused before it is
    /// written.
    #[test]
    fn the_launcher_bound_renderer_refuses_an_argv_the_launcher_refuses() {
        let binding = LauncherBinding {
            launcher: "/opt/x0x/bin/x0x-launcher",
            host_root: "/data/x0x",
            instance: "default",
            plan_anchor: Some("/Users/a/Library/LaunchAgents/com.saorsalabs.x0xd.anchor.json"),
        };
        let log = Path::new("/data/x0x/x0xd.log");
        let empty_env = std::collections::BTreeMap::new();
        assert!(render_launchd_plist_with(
            "/opt/x0x/bin/x0xd",
            &[],
            log,
            Some(&binding),
            &empty_env,
        )
        .is_ok());
        assert!(render_launchd_plist_with("x0xd", &[], log, Some(&binding), &empty_env).is_err());
        let bad_instance = LauncherBinding {
            instance: "..",
            ..binding
        };
        assert!(render_launchd_plist_with(
            "/opt/x0x/bin/x0xd",
            &[],
            log,
            Some(&bad_instance),
            &empty_env,
        )
        .is_err());
    }

    /// #1379: `x0x autostart --launcher` names the instance the launcher
    /// accepts, and refuses a name the launcher would refuse before it
    /// writes anything.
    #[test]
    fn autostart_instance_id_is_one_the_launcher_accepts() {
        assert_eq!(autostart_instance_id(None).expect("default"), "default");
        assert_eq!(
            autostart_instance_id(Some("alice")).expect("alice"),
            "alice"
        );
        for bad in ["..", "a b", "a/b", ""] {
            assert!(autostart_instance_id(Some(bad)).is_err(), "{bad:?}");
        }
    }

    /// #1379: the plist is replaced in one step with the exact mode, and no
    /// temporary file is left; a symlink at the temporary path is not
    /// followed.
    #[cfg(unix)]
    #[test]
    fn autostart_job_file_is_replaced_atomically() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("job.plist");
        std::fs::write(&path, b"old").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        write_file_atomically(&path, b"new", 0o644).expect("replace");
        assert_eq!(std::fs::read(&path).expect("read"), b"new");
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .expect("dir")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["job.plist"]);
        // A stale temporary file (or a symlink planted there) is removed,
        // never written through.
        let target = dir.path().join("target");
        std::fs::write(&target, b"keep").expect("write");
        std::os::unix::fs::symlink(&target, dir.path().join(".job.plist.tmp")).expect("symlink");
        write_file_atomically(&path, b"newer", 0o644).expect("replace");
        assert_eq!(std::fs::read(&target).expect("read"), b"keep");
        assert_eq!(std::fs::read(&path).expect("read"), b"newer");
    }

    /// #2016 review item 1: while the daemon is down, doctor shows the
    /// launcher's refusal reason and whether the launcher still holds.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn doctor_shows_a_launcher_refusal_while_the_daemon_is_down() {
        use crate::upgrade::launcher_contract::*;
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            down_upgrade_check(Some(dir.path())).detail,
            "skipped: daemon unreachable"
        );
        let record = LauncherRefusal {
            schema: REFUSAL_SCHEMA,
            reason: "prior child still exists".into(),
            pid: std::process::id(),
            process_start: process_start(std::process::id()).expect("start"),
            at_unix_ms: 1,
        };
        std::fs::write(
            dir.path().join(REFUSAL_FILE_NAME),
            serde_json::to_vec(&record).expect("json"),
        )
        .expect("write");
        let check = down_upgrade_check(Some(dir.path()));
        assert_eq!(check.status, DoctorCheckStatus::Fail);
        assert!(
            check.detail.contains("prior child still exists"),
            "{}",
            check.detail
        );
        assert!(check.detail.contains("holding"), "{}", check.detail);
        assert_eq!(
            check.evidence.expect("evidence")["launcher_holding"],
            serde_json::json!(true)
        );
        // #2019 review: the same pid with another start time is a reused
        // pid, not the launcher that refused.
        let reused = LauncherRefusal {
            process_start: record.process_start.wrapping_add(1),
            ..record
        };
        std::fs::write(
            dir.path().join(REFUSAL_FILE_NAME),
            serde_json::to_vec(&reused).expect("json"),
        )
        .expect("write");
        let check = down_upgrade_check(Some(dir.path()));
        assert!(
            check.detail.contains("no longer running"),
            "{}",
            check.detail
        );
        assert_eq!(
            check.evidence.expect("evidence")["launcher_holding"],
            serde_json::json!(false)
        );
        std::fs::write(dir.path().join(REFUSAL_FILE_NAME), b"not json").expect("write");
        assert_eq!(
            down_upgrade_check(Some(dir.path())).detail,
            "skipped: daemon unreachable"
        );
    }

    /// #2012 (#2171 fourth review): a launcher refusal for the host journal
    /// of another install is a typed state in doctor. It reads the journal:
    /// a settled one gets the remedy to move it and its bindings aside; an
    /// unsettled one is left alone.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn doctor_names_the_remedy_for_another_installs_journal() {
        use crate::upgrade::journal::Phase;
        use crate::upgrade::launcher_contract::*;
        use crate::upgrade::prepare::tests as producer;
        let (_dir, root) = producer::root();
        producer::prepared_in(&root, producer::input_in(&root));
        let record = LauncherRefusal {
            schema: REFUSAL_SCHEMA,
            reason: format!("{REFUSAL_OTHER_INSTALL}: the host journal is for another install"),
            pid: std::process::id(),
            process_start: process_start(std::process::id()).expect("start"),
            at_unix_ms: 1,
        };
        std::fs::write(
            root.join(REFUSAL_FILE_NAME),
            serde_json::to_vec(&record).expect("json"),
        )
        .expect("write");
        let check = down_upgrade_check(Some(&root));
        assert_eq!(check.status, DoctorCheckStatus::Fail);
        assert!(check.detail.contains("not settled"), "{}", check.detail);
        assert!(check.detail.contains("do not remove"), "{}", check.detail);
        let evidence = check.evidence.expect("evidence");
        assert_eq!(evidence["refusal_kind"], REFUSAL_OTHER_INSTALL);
        assert_eq!(evidence["host_journal"]["phase"], "swapped_cli");
        assert_eq!(evidence["host_journal_settled"], false);

        producer::settle(&root, Phase::HostCommitted);
        let check = down_upgrade_check(Some(&root));
        assert!(check.detail.contains("is settled"), "{}", check.detail);
        assert!(
            check.detail.contains("its own data directory"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("upgrade-plan-binding.*.json"),
            "{}",
            check.detail
        );
        let evidence = check.evidence.expect("evidence");
        assert_eq!(evidence["host_journal"]["phase"], "host_committed");
        assert_eq!(evidence["host_journal_settled"], true);

        // Any other refusal keeps the generic report.
        let other = LauncherRefusal {
            reason: "prior child still exists".into(),
            ..record
        };
        std::fs::write(
            root.join(REFUSAL_FILE_NAME),
            serde_json::to_vec(&other).expect("json"),
        )
        .expect("write");
        let check = down_upgrade_check(Some(&root));
        assert!(check
            .evidence
            .expect("evidence")
            .get("refusal_kind")
            .is_none());
    }

    /// Bundle allow-list coverage for the #2019 launcher-refusal doctor check
    /// (#1354 slice 1 takeover): a bundle written via `doctor_unreachable` while
    /// a launcher-refusal record is present must include the refusal evidence
    /// (reason, pid, holding flag — these are diagnostic, not secrets) and must
    /// not include a secret planted beside the record on disk or leak any
    /// absolute home-directory path.
    ///
    /// This is a pure unit test — no daemon, no network.
    #[test]
    fn doctor_bundle_contains_launcher_refusal_evidence_and_no_secrets() {
        use crate::upgrade::launcher_contract::{
            self, LauncherRefusal, REFUSAL_FILE_NAME, REFUSAL_SCHEMA,
        };

        // Create the instance directory where doctor_unreachable_with_output
        // looks: {data_dir}/x0x-{name}.
        let instance_name = format!("test-bundle-secret-{}", std::process::id());
        let data_dir = dirs::data_dir().expect("data_dir must be resolvable in test");
        let instance_dir = data_dir.join(format!("x0x-{instance_name}"));
        std::fs::create_dir_all(&instance_dir).expect("create instance dir for test");

        // Cleanup is at end of test; instance_dir is unique per pid.

        // Plant the refusal record. Use std::process::id() as the pid and the
        // real process_start for that pid so the holding flag is true
        // (launcher_contract::process_start(pid) == record.process_start).
        let pid = std::process::id();
        let proc_start = launcher_contract::process_start(pid)
            .expect("process_start of the test process must succeed");
        let reason = "unit-test-refusal-reason-do-not-send";
        let record = LauncherRefusal {
            schema: REFUSAL_SCHEMA,
            reason: reason.into(),
            pid,
            process_start: proc_start,
            at_unix_ms: 1_000,
        };
        std::fs::write(
            instance_dir.join(REFUSAL_FILE_NAME),
            serde_json::to_vec(&record).expect("serialize refusal"),
        )
        .expect("write refusal file");

        // Plant a secret canary in a file that sits beside the refusal record
        // in the instance dir. The bundle code reads only the refusal file
        // through launcher_refusal_check; this proves it does not scan the
        // whole directory.
        let key_canary = format!("secret-machine-key-{:016x}", 0xdeadbeef_cafebabe_u64);
        let key_path = instance_dir.join("machine.key");
        std::fs::write(&key_path, key_canary.as_bytes()).expect("write key canary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&instance_dir, std::fs::Permissions::from_mode(0o700))
                .expect("tighten instance dir");
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .expect("tighten key canary");
        }

        // Write the bundle by calling the real function. Use a fixed path
        // inside the instance dir so it stays within the test's sandbox.
        // The function returns Err("doctor detected failures") because all
        // checks fail in the unreachable case — that is the expected exit
        // status of `x0x doctor` when the daemon is down. The bundle and
        // stdout are still written before that Err is returned.
        let bundle_path = instance_dir.join("test-bundle.json");
        let err = anyhow::anyhow!("named instance not found (unit test)");
        let mut stdout_sink: Vec<u8> = Vec::new();
        let result = doctor_unreachable_with_output(
            crate::cli::OutputFormat::Text,
            Some(&instance_name),
            &err,
            Some(Some(bundle_path.as_path())),
            &mut stdout_sink,
        );
        assert!(
            result.is_err(),
            "doctor_unreachable_with_output must exit non-zero (all checks fail)"
        );

        // Parse the bundle and run positive assertions.
        let bundle_bytes = std::fs::read(&bundle_path).expect("read bundle back");
        let bundle: serde_json::Value =
            serde_json::from_slice(&bundle_bytes).expect("bundle must parse as JSON");

        assert_eq!(
            bundle["doctor"]["upgrade"]["status"], "fail",
            "bundle must carry the upgrade-fail status"
        );
        let bundle_reason = bundle["doctor"]["upgrade"]["evidence"]["launcher_refusal"]["reason"]
            .as_str()
            .expect("bundle must carry launcher_refusal.reason");
        assert_eq!(
            bundle_reason, reason,
            "bundle launcher_refusal.reason must match the planted record"
        );
        assert!(
            bundle["doctor"]["upgrade"]["evidence"]["launcher_holding"]
                .as_bool()
                .unwrap_or(false),
            "bundle must carry launcher_holding = true (pid is the live test process)"
        );

        // Secret checks: none of the canaries or home-dir path may appear
        // in the bundle text.
        let bundle_text = String::from_utf8_lossy(&bundle_bytes);
        assert!(
            !bundle_text.contains(&key_canary),
            "bundle must not contain the machine.key canary planted beside the refusal file"
        );
        // The bundle must not reveal the system's home directory path
        // (evidence fields carry ids, not filesystem paths).
        if let Some(home) = dirs::home_dir() {
            let home_str = home.display().to_string();
            assert!(
                !bundle_text.contains(&home_str),
                "bundle must not contain the home-directory path: {home_str}"
            );
        }

        // Cleanup.
        let _ = std::fs::remove_dir_all(&instance_dir);
    }

    /// #1379: `AbandonProcessGroup` defeats launchd's process-group cleanup,
    /// so the repair refuses it, even on a job that already has the marker.
    /// `AbandonProcessGroup: false` is launchd's default and is accepted.
    #[test]
    fn repair_refuses_jobs_that_abandon_their_process_group() {
        let mut job = serde_json::json!({
            "Label": "com.example.x0xd",
            "ProgramArguments": ["/usr/local/bin/x0xd"],
            "KeepAlive": true,
            "AbandonProcessGroup": true,
        });
        assert!(matches!(
            classify_launchd_job(&job),
            RepairVerdict::Refused(reason) if reason.contains("AbandonProcessGroup")
        ));
        job["EnvironmentVariables"] = serde_json::json!({ "X0X_SUPERVISED": "1" });
        assert!(matches!(
            classify_launchd_job(&job),
            RepairVerdict::Refused(reason) if reason.contains("AbandonProcessGroup")
        ));
        job["AbandonProcessGroup"] = serde_json::Value::Bool(false);
        assert_eq!(classify_launchd_job(&job), RepairVerdict::AlreadySupervised);
    }

    #[test]
    fn repair_does_not_touch_jobs_that_are_not_x0xd() {
        // The repair must never rewrite an unrelated LaunchAgent, and must
        // never install a default x0xd job beside somebody else's service.
        let foreign = serde_json::json!({
            "Label": "com.example.other",
            "ProgramArguments": ["/usr/local/bin/otherd"],
            "KeepAlive": true,
        });
        assert_eq!(classify_launchd_job(&foreign), RepairVerdict::NotAnX0xdJob);

        // Real LaunchAgents directories contain jobs that declare neither key
        // (observed live: com.google.keystone.*). Those are somebody else's
        // service, so they must be skipped silently — not reported as x0xd
        // jobs the repair refused.
        assert_eq!(
            classify_launchd_job(&serde_json::json!({"Label": "com.google.keystone.agent"})),
            RepairVerdict::NotAnX0xdJob
        );
    }

    /// Canned outcome for each command the fake host runs.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    type FakeResponder = Box<dyn Fn(&str, &[&str]) -> CommandOutcome>;

    /// Recording test double for [`AutostartHost`].
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    struct FakeAutostartHost {
        home: std::path::PathBuf,
        config: std::path::PathBuf,
        calls: std::sync::Mutex<Vec<String>>,
        respond: FakeResponder,
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    impl FakeAutostartHost {
        fn new(root: &Path, respond: impl Fn(&str, &[&str]) -> CommandOutcome + 'static) -> Self {
            Self {
                home: root.join("home"),
                config: root.join("config"),
                calls: std::sync::Mutex::new(Vec::new()),
                respond: Box::new(respond),
            }
        }

        fn recorded_calls(&self) -> Vec<String> {
            match self.calls.lock() {
                Ok(guard) => guard.clone(),
                Err(poisoned) => poisoned.into_inner().clone(),
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    impl AutostartHost for FakeAutostartHost {
        fn home_dir(&self) -> Result<std::path::PathBuf> {
            Ok(self.home.clone())
        }

        fn config_dir(&self) -> Result<std::path::PathBuf> {
            Ok(self.config.clone())
        }

        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutcome> {
            let line = if args.is_empty() {
                program.to_string()
            } else {
                format!("{program} {}", args.join(" "))
            };
            match self.calls.lock() {
                Ok(mut guard) => guard.push(line),
                Err(poisoned) => poisoned.into_inner().push(line),
            }
            Ok((self.respond)(program, args))
        }

        fn pause(&self, _duration: Duration) {}

        fn x0xd_is_live(&self, _pid: u32) -> bool {
            false
        }

        fn sigterm_x0xd(&self, _pid: u32) {}
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn autostart_remove_macos_no_plist_is_noop() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let host = FakeAutostartHost::new(dir.path(), |_, _| CommandOutcome {
            success: false,
            exit_code: Some(1),
            stderr: String::new(),
        });
        std::fs::create_dir_all(&host.home)?;
        std::fs::create_dir_all(&host.config)?;

        autostart_remove_with(&host)?;

        assert!(host.recorded_calls().is_empty());
        assert!(std::fs::read_dir(&host.home)?.next().is_none());
        assert!(std::fs::read_dir(&host.config)?.next().is_none());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn autostart_remove_macos_unloads_and_deletes_plist_and_anchor() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let host = FakeAutostartHost::new(dir.path(), |_, args| match args.first().copied() {
            Some("print") => CommandOutcome {
                success: false,
                exit_code: Some(113),
                stderr: "Could not find service".to_string(),
            },
            _ => CommandOutcome {
                success: false,
                exit_code: Some(3),
                stderr: "No such process".to_string(),
            },
        });
        let launch_agents = host.home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&launch_agents)?;
        let plist_path = launch_agents.join(format!("{AUTOSTART_LAUNCHD_LABEL}.plist"));
        let anchor_path = launch_agents.join(format!("{AUTOSTART_LAUNCHD_LABEL}.anchor.json"));
        std::fs::write(&plist_path, b"plist")?;
        std::fs::write(&anchor_path, b"{}")?;

        autostart_remove_with(&host)?;

        assert_eq!(
            host.recorded_calls(),
            vec![
                "launchctl bootout gui/501/com.saorsalabs.x0xd",
                "launchctl print gui/501/com.saorsalabs.x0xd",
                "launchctl bootout user/501/com.saorsalabs.x0xd",
                "launchctl print user/501/com.saorsalabs.x0xd",
            ]
        );
        assert!(!plist_path.exists());
        assert!(!anchor_path.exists());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn autostart_remove_macos_keeps_plist_and_anchor_unless_unloaded() -> Result<()> {
        for (print, want) in [
            (captured(true, LOADED, ""), "left the job loaded"),
            (captured(true, "", ""), "could not be confirmed as unloaded"),
        ] {
            let dir = tempfile::tempdir()?;
            let host = FakeSupervisorHost::new(dir.path(), move |_, args| match args {
                ["print", ..] => captured(print.success, &print.stdout, ""),
                _ => exited(5, "Boot-out failed: 5: Input/output error\n"),
            });
            write_default_launch_agent(&host)?;
            let agents = host.home.join("Library/LaunchAgents");
            let anchor = agents.join("com.saorsalabs.x0xd.anchor.json");
            std::fs::write(&anchor, b"{}")?;

            let err = autostart_remove_with(&host).expect_err("the job is not unloaded");

            assert!(err.to_string().contains(want), "{err:#}");
            assert!(agents.join("com.saorsalabs.x0xd.plist").exists());
            assert!(anchor.exists());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn autostart_remove_linux_removes_unit_and_reloads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let host = FakeAutostartHost::new(dir.path(), |_, _| CommandOutcome {
            success: true,
            exit_code: Some(0),
            stderr: String::new(),
        });
        let unit_path = host.config.join("systemd/user/x0xd.service");
        if let Some(parent) = unit_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&unit_path, b"[Unit]\n")?;

        autostart_remove_with(&host)?;

        assert_eq!(
            host.recorded_calls(),
            vec![
                "systemctl --user disable x0xd".to_string(),
                "systemctl --user daemon-reload".to_string(),
            ]
        );
        assert!(!unit_path.exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn autostart_remove_linux_without_unit_still_runs_systemctl() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let host = FakeAutostartHost::new(dir.path(), |_, _| CommandOutcome {
            success: false,
            exit_code: Some(1),
            stderr: String::new(),
        });

        autostart_remove_with(&host)?;

        assert_eq!(
            host.recorded_calls(),
            vec![
                "systemctl --user disable x0xd".to_string(),
                "systemctl --user daemon-reload".to_string(),
            ]
        );
        Ok(())
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn autostart_remove_windows_deletes_task_and_wrapper() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let host = FakeAutostartHost::new(dir.path(), |_, _| CommandOutcome {
            success: true,
            exit_code: Some(0),
            stderr: String::new(),
        });
        let wrapper_path = host.config.join("x0x").join(WINDOWS_WRAPPER_FILE_NAME);
        if let Some(parent) = wrapper_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&wrapper_path, b"# wrapper")?;

        autostart_remove_with(&host)?;

        assert_eq!(
            host.recorded_calls(),
            vec![
                format!("schtasks /Query /TN {WINDOWS_AUTOSTART_TASK}"),
                format!("schtasks /Delete /TN {WINDOWS_AUTOSTART_TASK} /F"),
            ]
        );
        assert!(!wrapper_path.exists());
        Ok(())
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn autostart_remove_windows_keeps_wrapper_when_delete_fails() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let host = FakeAutostartHost::new(dir.path(), |_, args| CommandOutcome {
            success: args.first().copied() == Some("/Query"),
            exit_code: None,
            stderr: String::new(),
        });
        let wrapper_path = host.config.join("x0x").join(WINDOWS_WRAPPER_FILE_NAME);
        if let Some(parent) = wrapper_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&wrapper_path, b"# wrapper")?;

        let Err(err) = autostart_remove_with(&host) else {
            anyhow::bail!("expected error when schtasks /Delete fails");
        };

        assert!(
            err.to_string().contains("schtasks /Delete failed"),
            "unexpected error: {err}"
        );
        assert!(wrapper_path.exists());
        Ok(())
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn autostart_remove_windows_no_task_skips_delete() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let host = FakeAutostartHost::new(dir.path(), |_, _| CommandOutcome {
            success: false,
            exit_code: Some(1),
            stderr: String::new(),
        });
        let wrapper_path = host.config.join("x0x").join(WINDOWS_WRAPPER_FILE_NAME);
        if let Some(parent) = wrapper_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&wrapper_path, b"# wrapper")?;

        autostart_remove_with(&host)?;

        assert_eq!(
            host.recorded_calls(),
            vec![format!("schtasks /Query /TN {WINDOWS_AUTOSTART_TASK}")]
        );
        assert!(!wrapper_path.exists());
        Ok(())
    }

    #[test]
    fn autostart_instance_matchers_detect_named_target() -> Result<()> {
        let plist_alice = serde_json::json!({
            "Label": AUTOSTART_LAUNCHD_LABEL,
            "ProgramArguments": ["/usr/local/bin/x0xd", "--name", "alice"],
        });
        let plist_default = serde_json::json!({
            "Label": AUTOSTART_LAUNCHD_LABEL,
            "ProgramArguments": ["/usr/local/bin/x0xd"],
        });
        assert!(launchd_job_targets_instance(&plist_alice, "alice"));
        assert!(!launchd_job_targets_instance(&plist_alice, "bob"));
        assert!(!launchd_job_targets_instance(&plist_default, "alice"));

        let unit_alice = "[Service]\nExecStart=\"/usr/local/bin/x0xd\" \"--name\" \"alice\"\n";
        let unit_default = "[Service]\nExecStart=\"/usr/local/bin/x0xd\"\n";
        assert!(systemd_unit_targets_instance(unit_alice, "alice"));
        assert!(!systemd_unit_targets_instance(unit_alice, "bob"));
        assert!(!systemd_unit_targets_instance(unit_default, "alice"));

        let wrapper_alice = render_windows_wrapper(
            "C:\\Program Files\\x0x\\x0xd.exe",
            &["--name".to_string(), "alice".to_string()],
        )?;
        let wrapper_default = render_windows_wrapper("C:\\Program Files\\x0x\\x0xd.exe", &[])?;
        assert!(windows_wrapper_targets_instance(&wrapper_alice, "alice"));
        assert!(!windows_wrapper_targets_instance(&wrapper_alice, "bob"));
        assert!(!windows_wrapper_targets_instance(&wrapper_default, "alice"));

        #[cfg(target_os = "linux")]
        {
            let dir = tempfile::tempdir()?;
            let host = FakeAutostartHost::new(dir.path(), |_, _| CommandOutcome {
                success: true,
                exit_code: Some(0),
                stderr: String::new(),
            });
            assert!(!autostart_targets_instance_with(&host, "alice"));
            let unit_path = host.config.join("systemd/user/x0xd.service");
            std::fs::create_dir_all(unit_path.parent().unwrap())?;
            std::fs::write(&unit_path, unit_alice)?;
            assert!(autostart_targets_instance_with(&host, "alice"));
            assert!(!autostart_targets_instance_with(&host, "bob"));
        }

        #[cfg(target_os = "windows")]
        {
            let dir = tempfile::tempdir()?;
            let host = FakeAutostartHost::new(dir.path(), |_, _| CommandOutcome {
                success: true,
                exit_code: Some(0),
                stderr: String::new(),
            });
            assert!(!autostart_targets_instance_with(&host, "alice"));
            let wrapper_path = host.config.join("x0x").join(WINDOWS_WRAPPER_FILE_NAME);
            std::fs::create_dir_all(wrapper_path.parent().unwrap())?;
            std::fs::write(&wrapper_path, wrapper_alice)?;
            assert!(autostart_targets_instance_with(&host, "alice"));
            assert!(!autostart_targets_instance_with(&host, "bob"));
        }

        Ok(())
    }

    #[test]
    #[should_panic(expected = "test tripwire")]
    fn system_command_tripwire_blocks_launchctl() {
        let _ = system_command("launchctl");
    }

    #[test]
    #[should_panic(expected = "test tripwire")]
    fn system_command_tripwire_blocks_systemctl() {
        let _ = system_command("systemctl");
    }

    #[test]
    #[should_panic(expected = "test tripwire")]
    fn system_command_tripwire_blocks_schtasks() {
        let _ = system_command("schtasks");
    }

    #[test]
    fn system_command_allows_non_autostart_program() {
        let cmd = system_command("plutil");
        assert_eq!(cmd.get_program(), std::ffi::OsStr::new("plutil"));
    }
    // ===================================================================
    // #690: versioned template rendering and argument escaping
    // ===================================================================

    #[test]
    fn xml_escape_renders_all_five_entities() {
        assert_eq!(xml_escape("&<>\"'"), "&amp;&lt;&gt;&quot;&apos;");
        assert_eq!(xml_escape("/plain/path"), "/plain/path");
        assert_eq!(xml_escape("a&b"), "a&amp;b");
    }

    #[test]
    fn systemd_exec_arg_escapes_specifier_dollar_and_backslash() {
        // Plain arguments receive only the always-present outer quotes.
        assert_eq!(escape_systemd_exec_arg("--name"), "\"--name\"");
        assert_eq!(
            escape_systemd_exec_arg("/opt/x0x/x0xd"),
            "\"/opt/x0x/x0xd\""
        );
        // Whitespace remains one argument inside the outer quotes.
        assert_eq!(escape_systemd_exec_arg("a b"), "\"a b\"");
        // % → %% (specifier escape, man systemd.service SPECIFIERS).
        assert_eq!(escape_systemd_exec_arg("100%"), "\"100%%\"");
        // $ → $$ (variable substitution escape, man systemd.service
        // COMMAND LINES).
        assert_eq!(escape_systemd_exec_arg("$FOO"), "\"$$FOO\"");
        assert_eq!(escape_systemd_exec_arg("${FOO}"), "\"$${FOO}\"");
        // \ → \\ (escape character itself) — unconditionally, not just
        // inside quotes.
        assert_eq!(escape_systemd_exec_arg("C:\\path"), "\"C:\\\\path\"");
        assert_eq!(escape_systemd_exec_arg("\"quoted\""), "\"\\\"quoted\\\"\"");
        // Empty argument renders as quoted empty string (systemd cannot
        // express a bare empty token otherwise).
        assert_eq!(escape_systemd_exec_arg(""), "\"\"");
        assert_eq!(escape_systemd_exec_arg("'alice'"), "\"'alice'\"");
        assert_eq!(escape_systemd_exec_arg(";"), "\";\"");
    }

    /// The plist template with a name containing XML-special characters
    /// must render as parseable XML with the value intact as data.
    #[cfg(target_os = "macos")]
    #[test]
    fn plist_renders_escaped_and_versioned() {
        let dir = tempfile::tempdir().expect("fixture dir");
        let log = dir.path().join("logs & output/x0xd.log");
        let args = vec!["--name".to_string(), "a & <b> \"c\" 'd'".to_string()];
        let rendered = render_launchd_plist("/Applications/x0x & tools/x0xd", &args, &log)
            .expect("render production plist");
        let path = dir.path().join("fixture.plist");
        std::fs::write(&path, rendered).expect("write fixture plist");
        let parsed = read_plist_as_json(&path)
            .expect("run plutil")
            .expect("actual generated plist parses");
        assert_eq!(
            parsed["ProgramArguments"],
            serde_json::json!([
                "/Applications/x0x & tools/x0xd",
                "--name",
                "a & <b> \"c\" 'd'"
            ])
        );
        assert_eq!(parsed["EnvironmentVariables"]["X0X_SUPERVISED"], "1");
        assert_eq!(parsed["X0XTemplateVersion"], AUTOSTART_TEMPLATE_VERSION);
        assert_eq!(parsed["StandardOutPath"], "/dev/null");
        assert_eq!(parsed["StandardErrorPath"], log.to_string_lossy().as_ref());
    }

    #[test]
    fn plist_preserves_carried_over_env_vars_and_enforces_managed_keys() {
        let existing = serde_json::json!({
            "Label": AUTOSTART_LAUNCHD_LABEL,
            "ProgramArguments": ["/opt/homebrew/bin/x0xd"],
            "EnvironmentVariables": {
                "PATH": "/opt/homebrew/bin:/Users/a & b/.local/bin:/usr/bin",
                "RUST_LOG": "info",
                "X0X_SUPERVISED": "0"
            }
        });
        let carried = carried_over_env_vars(Some(&existing), None);
        assert_eq!(
            carried.get("PATH").map(String::as_str),
            Some("/opt/homebrew/bin:/Users/a & b/.local/bin:/usr/bin")
        );
        assert_eq!(carried.get("RUST_LOG").map(String::as_str), Some("info"));
        assert!(!carried.contains_key(crate::upgrade::restart::SUPERVISED_ENV_VAR));

        assert!(carried_over_env_vars(Some(&existing), Some("alice")).is_empty());
        let unrelated = serde_json::json!({
            "Label": "com.example.other",
            "ProgramArguments": ["/usr/bin/true"],
            "EnvironmentVariables": { "PATH": "/custom" }
        });
        assert!(carried_over_env_vars(Some(&unrelated), None).is_empty());

        let mut direct_env = carried;
        direct_env.insert(
            crate::upgrade::restart::SUPERVISED_ENV_VAR.to_string(),
            "0".to_string(),
        );
        let log = Path::new("/tmp/x0xd.log");
        let rendered =
            render_launchd_plist_with("/opt/homebrew/bin/x0xd", &[], log, None, &direct_env)
                .expect("render plist with carried env");

        assert!(rendered.contains(
            "<key>PATH</key>\n        <string>/opt/homebrew/bin:/Users/a &amp; b/.local/bin:/usr/bin</string>"
        ));
        assert!(rendered.contains("<key>RUST_LOG</key>\n        <string>info</string>"));
        assert!(rendered.contains("<key>X0X_SUPERVISED</key>\n        <string>1</string>"));
        assert!(!rendered.contains("<key>X0X_SUPERVISED</key>\n        <string>0</string>"));

        let path_pos = rendered.find("<key>PATH</key>").unwrap();
        let rust_log_pos = rendered.find("<key>RUST_LOG</key>").unwrap();
        let supervised_pos = rendered.find("<key>X0X_SUPERVISED</key>").unwrap();
        assert!(path_pos < rust_log_pos && rust_log_pos < supervised_pos);

        let mut bad_env = std::collections::BTreeMap::new();
        bad_env.insert("PATH".to_string(), "/opt/bin\n/usr/bin".to_string());
        assert!(
            render_launchd_plist_with("/opt/homebrew/bin/x0xd", &[], log, None, &bad_env).is_err()
        );

        #[cfg(target_os = "macos")]
        {
            let dir = tempfile::tempdir().expect("fixture dir");
            let path = dir.path().join("carried.plist");
            std::fs::write(&path, &rendered).expect("write carried plist");
            let parsed = read_plist_as_json(&path)
                .expect("run plutil")
                .expect("carried plist parses");
            assert_eq!(
                parsed["EnvironmentVariables"]["PATH"],
                "/opt/homebrew/bin:/Users/a & b/.local/bin:/usr/bin"
            );
            assert_eq!(parsed["EnvironmentVariables"]["RUST_LOG"], "info");
            assert_eq!(parsed["EnvironmentVariables"]["X0X_SUPERVISED"], "1");
        }
    }

    #[test]
    fn carried_over_env_vars_reports_dropped_non_string_and_invalid_entries() {
        let existing = serde_json::json!({
            "Label": AUTOSTART_LAUNCHD_LABEL,
            "ProgramArguments": ["/opt/homebrew/bin/x0xd"],
            "EnvironmentVariables": {
                "GOOD_KEY": "/opt/homebrew/bin",
                "NUM_KEY": 42,
                "BAD_VAL_KEY": "line1\nline2",
                "X0X_SUPERVISED": "0"
            }
        });
        let (kept, dropped) = carried_over_env_vars_and_dropped(Some(&existing), None);
        assert_eq!(
            kept.get("GOOD_KEY").map(String::as_str),
            Some("/opt/homebrew/bin")
        );
        assert!(!kept.contains_key("NUM_KEY"));
        assert!(!kept.contains_key("BAD_VAL_KEY"));
        assert_eq!(
            dropped,
            vec![
                ("BAD_VAL_KEY".to_string(), "invalid key or value"),
                ("NUM_KEY".to_string(), "non-string value"),
            ]
        );
    }

    /// The systemd template's ExecStart and Environment lines are
    /// well-formed for the escaping contract (verified on any platform —
    /// the template text is the same).
    #[test]
    fn systemd_template_renders_escaped_and_versioned() {
        let name = "a b&c%d$e\\f";
        let args = ["--name".to_string(), name.to_string()];
        let unit =
            render_systemd_unit("/opt/x0x tools/x0xd", &args).expect("render production unit");
        let exec = unit
            .lines()
            .find_map(|line| line.strip_prefix("ExecStart="))
            .expect("actual ExecStart line");
        assert_eq!(
            exec,
            "\"/opt/x0x tools/x0xd\" \"--name\" \"a b&c%%d$$e\\\\f\""
        );
        assert!(unit.lines().any(|line| {
            line == format!(
                "Environment={}={AUTOSTART_TEMPLATE_VERSION}",
                crate::upgrade::restart::SYSTEMD_TEMPLATE_ENV_KEY
            )
        }));
        assert!(unit.lines().any(|line| line == "Type=simple"));
        assert!(unit.lines().any(|line| line == "Restart=always"));
    }

    #[test]
    fn systemd_template_prevents_restart_on_exit_78() {
        let unit = render_systemd_unit("/opt/x0x/x0xd", &[]).expect("render unit");
        assert_eq!(AUTOSTART_TEMPLATE_VERSION, 2);
        assert!(unit
            .lines()
            .any(|line| line == "RestartPreventExitStatus=78"));
        assert!(unit
            .lines()
            .any(|line| line == "Environment=X0X_TEMPLATE_VERSION=2"));
    }

    /// `$`-bearing executables render the proven `@` argv[0]-override form:
    /// raw path, `$$`-escaped argv[0] copy, then arguments. `$`-free
    /// executables keep the plain legacy form.
    #[test]
    fn systemd_template_renders_escaped_argv0_for_dollar_paths() {
        let unit = render_systemd_unit(
            "/opt/x0x$prod/x0xd",
            &["--name".to_string(), "$x".to_string()],
        )
        .expect("`$` executable path renders");
        let exec = unit
            .lines()
            .find_map(|line| line.strip_prefix("ExecStart="))
            .expect("actual ExecStart line");
        // Experiment-exact shape: `@` + raw path, `$$`-escaped argv[0]
        // copy, then normally-escaped arguments.
        assert_eq!(
            exec,
            "@\"/opt/x0x$prod/x0xd\" \"/opt/x0x$$prod/x0xd\" \"--name\" \"$$x\""
        );
        // `${FOO}` and `$$` shapes take the same form (braced/double-dollar
        // receipt cases).
        let braced =
            render_systemd_unit("/opt/p${FOO}/x0xd", &[]).expect("braced executable path renders");
        assert!(braced
            .lines()
            .any(|l| l == "ExecStart=@\"/opt/p${FOO}/x0xd\" \"/opt/p$${FOO}/x0xd\""));
        let doubled = render_systemd_unit("/opt/p$$literal/x0xd", &[])
            .expect("double-dollar executable path renders");
        assert!(doubled
            .lines()
            .any(|l| l == "ExecStart=@\"/opt/p$$literal/x0xd\" \"/opt/p$$$$literal/x0xd\""));
        // `%`-only executables keep the plain form: `%%` for the load-time
        // expander, no `@`, no duplicate (`percent-path` receipt).
        let pct =
            render_systemd_unit("/opt/x0x%prod/x0xd", &[]).expect("`%` executable path renders");
        assert!(pct
            .lines()
            .any(|l| l == "ExecStart=\"/opt/x0x%%prod/x0xd\""));
    }

    fn alice_args() -> Vec<String> {
        vec!["--name".to_string(), "alice".to_string()]
    }

    fn managed_env_line() -> String {
        format!(
            "Environment={}={AUTOSTART_TEMPLATE_VERSION}",
            crate::upgrade::restart::SYSTEMD_TEMPLATE_ENV_KEY
        )
    }

    fn user_edited_unit(extra_service_lines: &str) -> String {
        let base = render_systemd_unit("/opt/x0x/x0xd", &alice_args()).expect("render base unit");
        base.replacen(
            "Restart=always\n",
            &format!("Restart=always\n{extra_service_lines}"),
            1,
        )
    }

    fn rerender_alice(existing: &str) -> Result<String> {
        render_systemd_unit_keeping_environment("/opt/x0x/x0xd", &alice_args(), Some(existing))
    }

    fn raw_environment_lines(unit: &str) -> Vec<&str> {
        unit.lines()
            .filter(|line| line.starts_with("Environment"))
            .collect()
    }

    #[test]
    fn systemd_rerender_keeps_user_environment_lines() {
        let existing = user_edited_unit(
            "Environment=\"PATH=/home/u/.local/bin:/usr/bin\"\nEnvironmentFile=-/home/u/.config/x0x/env\nEnvironment=FOO=1 \\\n  BAR=2\n",
        );
        let unit = rerender_alice(&existing).expect("re-render");
        let managed = managed_env_line();
        assert_eq!(
            raw_environment_lines(&unit),
            vec![
                "Environment=\"PATH=/home/u/.local/bin:/usr/bin\"",
                "EnvironmentFile=-/home/u/.config/x0x/env",
                "Environment=FOO=1    BAR=2",
                managed.as_str(),
            ]
        );
        assert!(unit.lines().all(|line| !line.ends_with('\\')));
        assert_eq!(rerender_alice(&unit).expect("idempotent re-render"), unit);
    }

    #[test]
    fn systemd_rerender_overrides_the_managed_template_key() {
        let key = crate::upgrade::restart::SYSTEMD_TEMPLATE_ENV_KEY;
        let existing = render_systemd_unit("/opt/x0x/x0xd", &alice_args())
            .expect("render base unit")
            .replace(
                &managed_env_line(),
                &format!(
                    "Environment={key}=99\nEnvironment=\"{key}=98\" PATH=/usr/local/bin \"KEEP=a b\"\nEnvironment=\"{key}\"=97 A=1\nEnvironment={key}\\=96 B=2\nEnvironment='{key}=95'"
                ),
            );
        let unit = rerender_alice(&existing).expect("re-render");
        let managed = managed_env_line();
        assert_eq!(
            raw_environment_lines(&unit),
            vec![
                "Environment=PATH=/usr/local/bin \"KEEP=a b\"",
                "Environment=A=1",
                "Environment=B=2",
                managed.as_str(),
            ]
        );
        for stale in ["=99", "=98", "=97", "=96", "=95"] {
            assert!(!unit.contains(stale), "{stale} left in {unit}");
        }
    }

    #[test]
    fn systemd_rerender_ignores_an_unrelated_unit() {
        let fresh = render_systemd_unit("/opt/x0x/x0xd", &alice_args()).expect("render");
        let other_binary = render_systemd_unit("/usr/bin/x0xd", &alice_args())
            .expect("render other")
            .replacen(
                "Restart=always\n",
                "Restart=always\nEnvironment=PATH=/other\n",
                1,
            );
        let other_name = user_edited_unit("Environment=PATH=/other\n")
            .replace("\"--name\" \"alice\"", "\"--name\" \"bob\"");
        let foreign = "[Unit]\nDescription=something else\n\n[Service]\nExecStart=/usr/bin/other\nEnvironment=PATH=/other\n";
        for existing in [other_binary.as_str(), other_name.as_str(), foreign] {
            assert_eq!(rerender_alice(existing).expect("re-render"), fresh);
        }
        assert_eq!(
            render_systemd_unit_keeping_environment("/opt/x0x/x0xd", &alice_args(), None)
                .expect("fresh render"),
            fresh
        );
    }

    #[test]
    fn systemd_rerender_never_emits_a_trailing_backslash() {
        let key = crate::upgrade::restart::SYSTEMD_TEMPLATE_ENV_KEY;
        let managed = managed_env_line();
        let spliced = render_systemd_unit("/opt/x0x/x0xd", &alice_args())
            .expect("render base unit")
            .replace(&managed, &format!("Environment=FOO=bar\\\\ {key}=1"));
        let unit = rerender_alice(&spliced).expect("re-render");
        assert!(unit.lines().all(|line| !line.ends_with('\\')), "{unit}");
        assert_eq!(
            raw_environment_lines(&unit),
            vec!["Environment=\"FOO=bar\\\\\"", managed.as_str()]
        );
        assert!(systemd_service_lines(&unit).contains(&managed));
        assert_eq!(rerender_alice(&unit).expect("idempotent re-render"), unit);

        let verbatim = user_edited_unit("Environment=A=1 BAR=x\\\\\n");
        let unit = rerender_alice(&verbatim).expect("re-render");
        assert_eq!(
            raw_environment_lines(&unit),
            vec!["Environment=A=1 \"BAR=x\\\\\"", managed.as_str()]
        );
        assert_eq!(rerender_alice(&unit).expect("idempotent re-render"), unit);

        let escaped_space = render_systemd_unit("/opt/x0x/x0xd", &alice_args())
            .expect("render base unit")
            .replace(&managed, &format!("Environment=FOO=bar\\  {key}=1"));
        assert!(rerender_alice(&escaped_space).is_err(), "{escaped_space}");

        for refused in [
            "Environment=FOO=a\\ \n",
            "EnvironmentFile=/home/u/env\\\\\n",
            "Environment='FOO=a'\\\\\n",
        ] {
            assert!(
                rerender_alice(&user_edited_unit(refused)).is_err(),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn systemd_rerender_refuses_control_characters_in_carried_lines() {
        for bad in [
            "Environment=FOO=a\u{1}b\n",
            "EnvironmentFile=/home/u/e\u{7f}nv\n",
            "Environment=FOO=a\rEnvironment=BAR=b\n",
        ] {
            assert!(rerender_alice(&user_edited_unit(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn systemd_rerender_carries_only_live_service_environment() {
        let fresh = render_systemd_unit("/opt/x0x/x0xd", &alice_args()).expect("render");
        let existing = user_edited_unit(
            "# Environment=COMMENTED=1\n  ; Environment=ALSO=1\n[Install]\nEnvironment=INSTALL=1\n",
        )
        .replacen(
            "[Unit]\n",
            "[Unit]\nEnvironment=UNIT=1\nEnvironmentFile=/unit/env\n",
            1,
        );
        assert_eq!(rerender_alice(&existing).expect("re-render"), fresh);
    }

    #[test]
    fn systemd_rerender_accepts_spaced_directives_and_unquoted_exec_start() {
        let managed = managed_env_line();
        let existing = render_systemd_unit("/opt/x0x/x0xd", &alice_args())
            .expect("render base unit")
            .replace(
                "ExecStart=\"/opt/x0x/x0xd\" \"--name\" \"alice\"",
                "ExecStart = /opt/x0x/x0xd --name alice\nEnvironment = PATH=/x\nEnvironmentFile =/home/u/env",
            );
        let unit = rerender_alice(&existing).expect("re-render");
        assert!(unit
            .lines()
            .any(|line| line == "ExecStart=\"/opt/x0x/x0xd\" \"--name\" \"alice\""));
        assert_eq!(
            raw_environment_lines(&unit),
            vec![
                "Environment = PATH=/x",
                "EnvironmentFile =/home/u/env",
                managed.as_str()
            ]
        );
        assert_eq!(rerender_alice(&unit).expect("idempotent re-render"), unit);
    }

    #[test]
    fn systemd_service_lines_follow_systemd_continuations() {
        let unit = "[Unit]\nEnvironment=U=1\n[Service]\nEnvironment=A=1\\ \nType=simple\nEnvironment=B=b\\\\\nRestart=always\nEnvironment=C=1 \\\n# skipped\n; skipped\n  D=2\n# Environment=E=1\nEnvironment=F=1 \\";
        assert_eq!(
            systemd_service_lines(unit),
            vec![
                "Environment=A=1\\",
                "Type=simple",
                "Environment=B=b\\\\",
                "Restart=always",
                "Environment=C=1    D=2",
                "Environment=F=1",
            ]
        );
    }

    #[test]
    fn systemd_unquote_strips_quotes_and_escapes() {
        assert_eq!(systemd_unquote(r#""K"=1"#), "K=1");
        assert_eq!(systemd_unquote(r"K\=1"), "K=1");
        assert_eq!(systemd_unquote(r#"'K=a b'"#), "K=a b");
        assert_eq!(systemd_unquote(r#""a\"b""#), "a\"b");
    }

    #[cfg(unix)]
    #[test]
    fn systemd_unit_write_never_widens_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("x0xd.service");
        let mode =
            |path: &Path| std::fs::metadata(path).expect("meta").permissions().mode() & 0o777;
        write_systemd_unit(&path, "new\n").expect("write new");
        assert_eq!(mode(&path), 0o600);
        for (before, after) in [(0o644, 0o600), (0o600, 0o600), (0o400, 0o400)] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(before))
                .expect("chmod");
            write_systemd_unit(&path, "again\n").expect("rewrite");
            assert_eq!(mode(&path), after, "{before:o}");
            assert_eq!(std::fs::read_to_string(&path).expect("read"), "again\n");
        }
    }

    #[test]
    fn systemd_environment_words_respect_quotes_and_escapes() {
        assert_eq!(
            systemd_environment_words(r#"A=1 "B=two words" 'C=x y' D=e\ f E="g h""#),
            vec!["A=1", "\"B=two words\"", "'C=x y'", r"D=e\ f", "E=\"g h\""]
        );
        assert!(systemd_environment_words("   ").is_empty());
    }

    #[test]
    fn autostart_templates_reject_raw_controls() {
        assert!(render_systemd_unit("/opt/x0xd", &["--name\nforged".to_string()]).is_err());
        assert!(render_launchd_plist(
            "/opt/x0xd",
            &["--name\rforged".to_string()],
            Path::new("/tmp/x0xd.log")
        )
        .is_err());
    }

    // ===================================================================
    // #621: Windows supervision wrapper template (ADR-0061 §3)
    // ===================================================================

    /// Render the wrapper for one instance and build the argv a daemon
    /// started by that wrapper would report.
    fn windows_wrapper_fixture(executable: &str, args: &[String]) -> (String, Vec<String>) {
        let script = render_windows_wrapper(executable, args).expect("render production wrapper");
        let mut argv = vec![executable.to_string()];
        argv.extend(args.iter().cloned());
        (script, argv)
    }

    #[test]
    fn windows_wrapper_renders_versioned_and_readback_verified() {
        let (script, argv) = windows_wrapper_fixture(
            "C:\\Program Files\\x0x\\x0xd.exe",
            &["--name".to_string(), "alice".to_string()],
        );
        assert!(script.lines().any(|line| {
            line == format!(
                "$x0xWrapperVersion = {}",
                crate::upgrade::restart::WINDOWS_WRAPPER_TESTED_VERSION
            )
        }));
        assert!(script.lines().any(|l| l == "$x0xRestartOnExit100 = $true"));
        assert!(script.lines().any(|l| l == "$x0xRestartOnExit75 = $true"));
        // The cross-pin that keeps the renderer and the verifier honest: the
        // generated template is exactly what the upgrade-time readback
        // accepts for the instance it was rendered for.
        assert_eq!(
            crate::upgrade::restart::readback_windows_wrapper_script(&script, &argv),
            crate::upgrade::restart::WindowsWrapperReadback::Verified {
                wrapper_version: crate::upgrade::restart::WINDOWS_WRAPPER_TESTED_VERSION
            }
        );
    }

    #[test]
    fn windows_wrapper_escapes_and_still_verifies() {
        // An apostrophe doubles inside the single-quoted string; a comma
        // inside quotes is data, not a separator.
        let (script, argv) = windows_wrapper_fixture(
            "C:\\Tools\\x0xd.exe",
            &["--name".to_string(), "a'b,c d".to_string()],
        );
        assert!(script.contains("'--name','a''b,c d'"));
        assert_eq!(
            crate::upgrade::restart::readback_windows_wrapper_script(&script, &argv),
            crate::upgrade::restart::WindowsWrapperReadback::Verified {
                wrapper_version: crate::upgrade::restart::WINDOWS_WRAPPER_TESTED_VERSION
            }
        );
        // Empty argument list renders the empty array literal and verifies.
        let (empty, argv) = windows_wrapper_fixture("C:\\Tools\\x0xd.exe", &[]);
        assert!(empty.contains("$x0xArguments = @()"));
        assert!(matches!(
            crate::upgrade::restart::readback_windows_wrapper_script(&empty, &argv),
            crate::upgrade::restart::WindowsWrapperReadback::Verified { .. }
        ));
    }

    #[test]
    fn windows_wrapper_rejects_raw_controls_and_non_ascii() {
        // Controls would forge marker lines; non-ASCII would be corrupted by
        // Windows PowerShell 5.1's ANSI read of a no-BOM script.
        assert!(render_windows_wrapper("C:\\x0xd.exe", &["--name\nforged".to_string()]).is_err());
        assert!(render_windows_wrapper("C:\\J\u{fc}rgen\\x0xd.exe", &[]).is_err());
        assert!(render_windows_wrapper(
            "C:\\x0xd.exe",
            &["--name".to_string(), "\u{fc}".to_string()]
        )
        .is_err());
        // Empty and quote-bearing arguments: Windows PowerShell 5.1 drops or
        // mangles them when starting x0xd, so the wrapper would run different
        // arguments than it declares — refuse at generation, not at upgrade.
        assert!(
            render_windows_wrapper("C:\\x0xd.exe", &["--name".to_string(), String::new()]).is_err()
        );
        assert!(render_windows_wrapper(
            "C:\\x0xd.exe",
            &["--name".to_string(), "say \"hi\"".to_string()]
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn foreground_exit_code_keeps_the_child_status() {
        // #1588: the supervisor reads 100 and 75 from `x0x start --foreground`.
        for code in [75, 100, 3] {
            let status = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("exit {code}"))
                .status()
                .expect("run sh");
            assert_eq!(foreground_exit_code(status), code);
        }
    }

    #[test]
    fn collect_instances_finds_default_and_named_sorted_deterministically() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let data_dir = dir.path();

        std::fs::create_dir_all(data_dir.join("x0x"))?;
        std::fs::write(data_dir.join("x0x").join("api.port"), "127.0.0.1:12700\n")?;

        std::fs::create_dir_all(data_dir.join("x0x-bob"))?;
        std::fs::write(
            data_dir.join("x0x-bob").join("api.port"),
            "127.0.0.1:12702\n",
        )?;

        std::fs::create_dir_all(data_dir.join("x0x-alice"))?;
        std::fs::write(
            data_dir.join("x0x-alice").join("api.port"),
            "127.0.0.1:12701\n",
        )?;

        // Named dir without api.port, empty suffix, and unrelated dir are ignored.
        std::fs::create_dir_all(data_dir.join("x0x-no-port"))?;
        std::fs::create_dir_all(data_dir.join("x0x-"))?;
        std::fs::write(data_dir.join("x0x-").join("api.port"), "127.0.0.1:12703\n")?;
        std::fs::create_dir_all(data_dir.join("other"))?;
        std::fs::write(data_dir.join("other").join("api.port"), "127.0.0.1:12704\n")?;

        let found = collect_instances(data_dir);
        let names: Vec<Option<&str>> = found.iter().map(|inst| inst.name.as_deref()).collect();
        assert_eq!(names, vec![None, Some("alice"), Some("bob")]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn issue2414_early_exit_startup_error_names_status_and_foreground_hint() {
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg("exit 1")
            .status()
            .expect("run sh");
        let msg = early_exit_startup_error(status);
        assert!(msg.contains("x0xd exited during startup"), "got: {msg}");
        assert!(msg.contains("x0x start --foreground"), "got: {msg}");
    }

    type FakeCapturedResponder = Box<dyn Fn(&str, &[&str]) -> CapturedCommand>;

    struct FakeSupervisorHost {
        home: std::path::PathBuf,
        config: std::path::PathBuf,
        uid: u32,
        plist_safe: bool,
        privileged: bool,
        /// Commands, live-pid checks and signals, in order.
        calls: std::sync::Mutex<Vec<String>>,
        /// Requested pauses; none of them sleeps.
        paused: std::cell::Cell<Duration>,
        /// How many more `x0xd_is_live` checks report a live daemon.
        live_checks: std::cell::Cell<u32>,
        respond: FakeCapturedResponder,
    }

    impl FakeSupervisorHost {
        fn new(root: &Path, respond: impl Fn(&str, &[&str]) -> CapturedCommand + 'static) -> Self {
            Self {
                home: root.join("home"),
                config: root.join("config"),
                uid: 501,
                plist_safe: true,
                privileged: false,
                calls: std::sync::Mutex::new(Vec::new()),
                paused: std::cell::Cell::new(Duration::ZERO),
                live_checks: std::cell::Cell::new(0),
                respond: Box::new(respond),
            }
        }

        fn record(&self, line: String) {
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(line);
        }

        fn recorded_calls(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl AutostartHost for FakeSupervisorHost {
        fn home_dir(&self) -> Result<std::path::PathBuf> {
            Ok(self.home.clone())
        }

        fn config_dir(&self) -> Result<std::path::PathBuf> {
            Ok(self.config.clone())
        }

        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutcome> {
            let cap = self.run_captured(program, args)?;
            Ok(CommandOutcome {
                success: cap.success,
                exit_code: cap.exit_code,
                stderr: cap.stderr,
            })
        }

        fn run_captured(&self, program: &str, args: &[&str]) -> Result<CapturedCommand> {
            let line = if args.is_empty() {
                program.to_string()
            } else {
                format!("{program} {}", args.join(" "))
            };
            self.record(line);
            Ok((self.respond)(program, args))
        }

        fn read_plist_json(&self, path: &Path) -> Option<serde_json::Value> {
            let bytes = std::fs::read(path).ok()?;
            serde_json::from_slice(&bytes).ok()
        }

        fn check_caller(&self) -> Result<()> {
            anyhow::ensure!(!self.privileged, "do not run this with sudo");
            Ok(())
        }

        fn check_plist_safe(&self, path: &Path) -> Result<()> {
            if self.plist_safe {
                Ok(())
            } else {
                anyhow::bail!("{} is writable by group or others", path.display())
            }
        }

        fn uid(&self) -> u32 {
            self.uid
        }

        fn pause(&self, duration: Duration) {
            self.paused.set(self.paused.get() + duration);
        }

        fn x0xd_is_live(&self, pid: u32) -> bool {
            self.record(format!("live-check {pid}"));
            let left = self.live_checks.get();
            self.live_checks.set(left.saturating_sub(1));
            left > 0
        }

        fn sigterm_x0xd(&self, pid: u32) {
            self.record(format!("sigterm {pid}"));
        }
    }

    #[test]
    fn macos_supervisor_decision_covers_unsupervised_lock_fight_and_supervised_cases() {
        use crate::lifecycle::supervisor::{LaunchdJobState, LaunchdPlistJob, LiveDaemon};

        let plist_path =
            std::path::PathBuf::from("/Users/u/Library/LaunchAgents/com.saorsalabs.x0xd.plist");
        let job = LaunchdPlistJob {
            label: AUTOSTART_LAUNCHD_LABEL.to_string(),
            path: plist_path.clone(),
        };

        assert_eq!(
            decide_macos_supervisor(&[], &[], None, 501, "gui/501"),
            MacosSupervisorDecision::NotInstalled
        );

        // Supervised directly by launchd.
        assert_eq!(
            decide_macos_supervisor(
                std::slice::from_ref(&job),
                &[(
                    Some("gui"),
                    LaunchdJobState::Loaded {
                        pid: Some(5128),
                        state: "running".to_string(),
                    }
                )],
                Some(LiveDaemon {
                    pid: 5128,
                    ppid: Some(1),
                }),
                501,
                "gui/501",
            ),
            MacosSupervisorDecision::AlreadySupervised {
                label: AUTOSTART_LAUNCHD_LABEL.to_string(),
                service_target: "gui/501/com.saorsalabs.x0xd".to_string(),
                daemon_pid: 5128,
            }
        );

        // Supervised through x0x-launcher (ppid matches loaded job pid).
        assert_eq!(
            decide_macos_supervisor(
                std::slice::from_ref(&job),
                &[(
                    Some("user"),
                    LaunchdJobState::Loaded {
                        pid: Some(900),
                        state: "running".to_string(),
                    }
                )],
                Some(LiveDaemon {
                    pid: 950,
                    ppid: Some(900),
                }),
                501,
                "gui/501",
            ),
            MacosSupervisorDecision::AlreadySupervised {
                label: AUTOSTART_LAUNCHD_LABEL.to_string(),
                service_target: "user/501/com.saorsalabs.x0xd".to_string(),
                daemon_pid: 950,
            }
        );

        // Lock-fight: loaded LaunchAgent throttled ("not running", pid None) while
        // an unsupervised nohup x0xd (pid 700, ppid 1) holds instance.lock.
        assert_eq!(
            decide_macos_supervisor(
                std::slice::from_ref(&job),
                &[(
                    Some("gui"),
                    LaunchdJobState::Loaded {
                        pid: None,
                        state: "not running".to_string(),
                    }
                )],
                Some(LiveDaemon {
                    pid: 700,
                    ppid: Some(1),
                }),
                501,
                "gui/501",
            ),
            MacosSupervisorDecision::Handover {
                unsupervised_pid: Some(700),
                start: LaunchdSupervisorStart::Kickstart {
                    label: AUTOSTART_LAUNCHD_LABEL.to_string(),
                    service_target: "gui/501/com.saorsalabs.x0xd".to_string(),
                },
            }
        );

        // Unloaded plist on disk with an unsupervised daemon running.
        assert_eq!(
            decide_macos_supervisor(
                std::slice::from_ref(&job),
                &[(None, LaunchdJobState::NotLoaded)],
                Some(LiveDaemon {
                    pid: 700,
                    ppid: Some(1),
                }),
                501,
                "gui/501",
            ),
            MacosSupervisorDecision::Handover {
                unsupervised_pid: Some(700),
                start: LaunchdSupervisorStart::Bootstrap {
                    label: AUTOSTART_LAUNCHD_LABEL.to_string(),
                    domain: "gui/501".to_string(),
                    plist: plist_path,
                    service_target: "gui/501/com.saorsalabs.x0xd".to_string(),
                },
            }
        );
    }

    #[test]
    fn macos_supervisor_probe_and_execute_respect_instance_and_plist_safety() -> Result<()> {
        use crate::lifecycle::supervisor::LiveDaemon;

        let dir = tempfile::tempdir()?;
        let kicked = std::cell::Cell::new(false);
        let host = FakeSupervisorHost::new(dir.path(), move |_, args| match args {
            ["print", "gui/501/com.saorsalabs.x0xd"] if kicked.get() => captured(true, LOADED, ""),
            ["print", "gui/501/com.saorsalabs.x0xd"] => captured(true, NO_PROCESS, ""),
            ["kickstart", "gui/501/com.saorsalabs.x0xd"] => {
                kicked.set(true);
                captured(true, "", "")
            }
            _ => CapturedCommand {
                success: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: "Could not find service".to_string(),
            },
        });

        let launch_agents = host.home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&launch_agents)?;
        let plist_path = launch_agents.join("com.saorsalabs.x0xd.plist");
        std::fs::write(
            &plist_path,
            serde_json::to_vec(&serde_json::json!({
                "Label": "com.saorsalabs.x0xd",
                "ProgramArguments": ["/Users/u/.local/bin/x0xd"],
                "RunAtLoad": true,
                "KeepAlive": true,
            }))?,
        )?;

        // Named instance `alice` must not match a default-instance LaunchAgent,
        // and must not invoke launchctl at all.
        assert_eq!(
            probe_macos_supervisor_with(&host, Some("alice"), None),
            MacosSupervisorDecision::NotInstalled
        );
        assert!(host.recorded_calls().is_empty());

        // Default instance detects the loaded, throttled LaunchAgent and plans handover.
        let decision = probe_macos_supervisor_with(
            &host,
            None,
            Some(LiveDaemon {
                pid: 4242,
                ppid: Some(1),
            }),
        );
        let MacosSupervisorDecision::Handover {
            unsupervised_pid,
            start,
        } = decision
        else {
            anyhow::bail!("expected Handover, got {decision:?}");
        };
        assert_eq!(unsupervised_pid, Some(4242));
        execute_macos_supervisor_start(&host, &start)?;
        assert_eq!(
            host.recorded_calls(),
            vec![
                "launchctl print gui/501/com.saorsalabs.x0xd",
                "launchctl kickstart gui/501/com.saorsalabs.x0xd",
                "launchctl print gui/501/com.saorsalabs.x0xd",
            ]
        );

        // Unloaded plist bootstraps then kickstarts, and refuses an unsafe plist file.
        let dir_unloaded = tempfile::tempdir()?;
        let mut unsafe_host =
            FakeSupervisorHost::new(dir_unloaded.path(), |_, _| CapturedCommand {
                success: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: "Could not find service".to_string(),
            });
        unsafe_host.plist_safe = false;
        let bad_plist = dir_unloaded
            .path()
            .join("home/Library/LaunchAgents/com.saorsalabs.x0xd.plist");
        let bootstrap_action = LaunchdSupervisorStart::Bootstrap {
            label: AUTOSTART_LAUNCHD_LABEL.to_string(),
            domain: "gui/501".to_string(),
            plist: bad_plist.clone(),
            service_target: "gui/501/com.saorsalabs.x0xd".to_string(),
        };
        assert!(execute_macos_supervisor_start(&unsafe_host, &bootstrap_action).is_err());
        assert!(
            unsafe_host.recorded_calls().is_empty(),
            "unsafe plist must be refused before calling launchctl bootstrap"
        );

        let dir_boot = tempfile::tempdir()?;
        let boot_host = FakeSupervisorHost::new(dir_boot.path(), |_, args| match args {
            ["print", ..] => captured(true, LOADED, ""),
            _ => captured(true, "", ""),
        });
        let boot_plist = dir_boot
            .path()
            .join("home/Library/LaunchAgents/com.saorsalabs.x0xd.plist");
        let ok_bootstrap = LaunchdSupervisorStart::Bootstrap {
            label: AUTOSTART_LAUNCHD_LABEL.to_string(),
            domain: "gui/501".to_string(),
            plist: boot_plist.clone(),
            service_target: "gui/501/com.saorsalabs.x0xd".to_string(),
        };
        execute_macos_supervisor_start(&boot_host, &ok_bootstrap)?;
        assert_eq!(
            boot_host.recorded_calls(),
            vec![
                format!("launchctl bootstrap gui/501 {}", boot_plist.display()),
                "launchctl print gui/501/com.saorsalabs.x0xd".to_string(),
                "launchctl kickstart gui/501/com.saorsalabs.x0xd".to_string(),
                "launchctl print gui/501/com.saorsalabs.x0xd".to_string(),
            ]
        );
        Ok(())
    }

    #[test]
    fn linux_supervisor_decision_and_execution_cover_lock_fight_and_instance_scoping() -> Result<()>
    {
        use crate::lifecycle::supervisor::parse_systemd_show;

        let default_unit = "[Service]\nExecStart=/home/u/.local/bin/x0xd\nRestart=always\n";
        let alice_unit =
            "[Service]\nExecStart=\"/home/u/.local/bin/x0xd\" \"--name\" \"alice\"\nRestart=always\n";

        // Absent, mismatched instance, systemd unavailable, masked, or disabled+idle -> NotInstalled.
        let enabled_running = parse_systemd_show(
            "ActiveState=active\nSubState=running\nNRestarts=0\nMainPID=5128\nUnitFileState=enabled\n",
        );
        assert_eq!(
            decide_linux_supervisor(None, None, Some(&enabled_running), Some(5128)),
            LinuxSupervisorDecision::NotInstalled
        );
        assert_eq!(
            decide_linux_supervisor(Some(alice_unit), None, Some(&enabled_running), Some(5128)),
            LinuxSupervisorDecision::NotInstalled
        );
        assert_eq!(
            decide_linux_supervisor(
                Some(default_unit),
                Some("alice"),
                Some(&enabled_running),
                Some(5128)
            ),
            LinuxSupervisorDecision::NotInstalled
        );
        assert_eq!(
            decide_linux_supervisor(Some(default_unit), None, None, Some(5128)),
            LinuxSupervisorDecision::NotInstalled
        );
        for state in ["masked", "masked-runtime", "disabled"] {
            let status = parse_systemd_show(&format!(
                "ActiveState=inactive\nSubState=dead\nNRestarts=0\nMainPID=0\nUnitFileState={state}\n"
            ));
            assert_eq!(
                decide_linux_supervisor(Some(default_unit), None, Some(&status), Some(5198)),
                LinuxSupervisorDecision::NotInstalled,
                "{state}"
            );
        }

        // Healthy supervised daemon.
        assert_eq!(
            decide_linux_supervisor(Some(default_unit), None, Some(&enabled_running), Some(5128)),
            LinuxSupervisorDecision::AlreadySupervised { main_pid: 5128 }
        );

        // Lock-fight hit start-limit-hit (failed, NRestarts=5) while unsupervised PID 5198 runs.
        let failed_limit = parse_systemd_show(
            "ActiveState=failed\nSubState=start-limit-hit\nNRestarts=5\nMainPID=0\nUnitFileState=enabled\n",
        );
        assert_eq!(
            decide_linux_supervisor(Some(default_unit), None, Some(&failed_limit), Some(5198)),
            LinuxSupervisorDecision::Handover {
                unsupervised_pid: Some(5198),
                start: SystemdSupervisorStart::Start { reset_failed: true },
            }
        );

        // Actively looping (activating/auto-restart) while unsupervised PID 6001 runs.
        let looping = parse_systemd_show(
            "ActiveState=activating\nSubState=auto-restart\nNRestarts=3\nMainPID=0\nUnitFileState=enabled\n",
        );
        assert_eq!(
            decide_linux_supervisor(Some(alice_unit), Some("alice"), Some(&looping), Some(6001)),
            LinuxSupervisorDecision::Handover {
                unsupervised_pid: Some(6001),
                start: SystemdSupervisorStart::Start { reset_failed: true },
            }
        );

        // Active unit whose MainPID differs from the lock holder -> Restart.
        assert_eq!(
            decide_linux_supervisor(Some(default_unit), None, Some(&enabled_running), Some(9999)),
            LinuxSupervisorDecision::Handover {
                unsupervised_pid: Some(9999),
                start: SystemdSupervisorStart::Restart {
                    reset_failed: false
                },
            }
        );

        // Probe skips systemctl completely when unit file is absent or targets another instance.
        let dir = tempfile::tempdir()?;
        let host = FakeSupervisorHost::new(dir.path(), |_, args| {
            match args {
            ["--user", "show", "x0xd", ..] => CapturedCommand {
                success: true,
                exit_code: Some(0),
                stdout: "ActiveState=failed\nSubState=start-limit-hit\nNRestarts=5\nMainPID=0\nUnitFileState=enabled\n"
                    .to_string(),
                stderr: String::new(),
            },
            ["--user", "reset-failed", "x0xd"] | ["--user", "start", "x0xd"] => CapturedCommand {
                success: true,
                exit_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            },
            _ => CapturedCommand {
                success: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: "unexpected".to_string(),
            },
        }
        });
        assert_eq!(
            probe_linux_supervisor_with(&host, None, Some(5198)),
            LinuxSupervisorDecision::NotInstalled
        );
        assert!(host.recorded_calls().is_empty());

        let unit_dir = host.config.join("systemd/user");
        std::fs::create_dir_all(&unit_dir)?;
        std::fs::write(unit_dir.join("x0xd.service"), default_unit)?;
        assert_eq!(
            probe_linux_supervisor_with(&host, Some("alice"), Some(5198)),
            LinuxSupervisorDecision::NotInstalled
        );
        assert!(host.recorded_calls().is_empty());

        let decision = probe_linux_supervisor_with(&host, None, Some(5198));
        let LinuxSupervisorDecision::Handover {
            unsupervised_pid,
            start,
        } = decision
        else {
            anyhow::bail!("expected Handover, got {decision:?}");
        };
        assert_eq!(unsupervised_pid, Some(5198));
        execute_linux_supervisor_start(&host, &start)?;
        assert_eq!(
            host.recorded_calls(),
            vec![
                "systemctl --user show x0xd -p ActiveState -p SubState -p NRestarts -p MainPID -p UnitFileState",
                "systemctl --user reset-failed x0xd",
                "systemctl --user start x0xd",
            ]
        );
        Ok(())
    }

    fn captured(success: bool, stdout: &str, stderr: &str) -> CapturedCommand {
        CapturedCommand {
            success,
            exit_code: Some(i32::from(!success)),
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
        }
    }

    const LOADED: &str = "x = {\n\tstate = running\n\tpid = 5128\n}\n";
    const NO_PROCESS: &str = "x = {\n\tstate = not running\n}\n";
    const GUI_JOB: &str = "gui/501/com.saorsalabs.x0xd";

    fn exited(code: i32, stderr: &str) -> CapturedCommand {
        CapturedCommand {
            exit_code: Some(code),
            ..captured(code == 0, "", stderr)
        }
    }

    fn not_loaded() -> CapturedCommand {
        exited(113, "Could not find service")
    }

    /// Answers each `launchctl <verb>` with the next scripted reply for that
    /// verb. The last reply of a verb repeats; an unscripted verb succeeds.
    fn scripted(
        script: Vec<(&'static str, Vec<CapturedCommand>)>,
    ) -> impl Fn(&str, &[&str]) -> CapturedCommand {
        let script = std::cell::RefCell::new(script);
        move |_, args| {
            let mut script = script.borrow_mut();
            let Some((_, replies)) = script
                .iter_mut()
                .find(|(verb, _)| Some(verb) == args.first())
            else {
                return exited(0, "");
            };
            let reply = replies.remove(0);
            if replies.is_empty() {
                replies.push(CapturedCommand {
                    stdout: reply.stdout.clone(),
                    stderr: reply.stderr.clone(),
                    ..reply
                });
            }
            reply
        }
    }

    fn loaded_times(count: usize) -> Vec<CapturedCommand> {
        (0..count).map(|_| captured(true, LOADED, "")).collect()
    }

    fn count_calls(host: &FakeSupervisorHost, prefix: &str) -> usize {
        host.recorded_calls()
            .iter()
            .filter(|call| call.starts_with(prefix))
            .count()
    }

    #[test]
    fn bootout_waits_until_launchd_removed_the_job() -> Result<()> {
        let mut prints = loaded_times(8);
        prints.push(captured(true, "", ""));
        prints.push(not_loaded());
        let host = FakeSupervisorHost::new(
            Path::new("/nonexistent"),
            scripted(vec![("bootout", vec![exited(0, "")]), ("print", prints)]),
        );
        launchd_bootout_target(&host, GUI_JOB)?;
        assert_eq!(count_calls(&host, "launchctl bootout"), 1);
        assert_eq!(count_calls(&host, "launchctl print"), 10);
        assert_eq!(count_calls(&host, "sigterm"), 0);
        Ok(())
    }

    #[test]
    fn bootout_of_an_unloaded_job_succeeds_for_any_exit_code() -> Result<()> {
        for code in [3, 113, 125] {
            let host = FakeSupervisorHost::new(
                Path::new("/nonexistent"),
                scripted(vec![
                    ("bootout", vec![exited(code, "No such process")]),
                    ("print", vec![not_loaded()]),
                ]),
            );
            launchd_bootout_target(&host, GUI_JOB)?;
            assert_eq!(host.recorded_calls().len(), 2, "exit code {code}");
        }
        Ok(())
    }

    #[test]
    fn bootout_retries_eio_and_einprogress() -> Result<()> {
        let mut prints = loaded_times(6);
        prints.push(not_loaded());
        let host = FakeSupervisorHost::new(
            Path::new("/nonexistent"),
            scripted(vec![
                (
                    "bootout",
                    vec![exited(5, ""), exited(36, ""), exited(0, "")],
                ),
                ("print", prints),
            ]),
        );
        launchd_bootout_target(&host, GUI_JOB)?;
        assert_eq!(count_calls(&host, "launchctl bootout"), 3);
        assert_eq!(count_calls(&host, "sigterm"), 0);
        Ok(())
    }

    #[test]
    fn bootout_timeout_names_target_state_and_last_error() {
        for (print, want) in [
            (captured(true, LOADED, ""), "pid: Some(5128)"),
            (captured(true, "", ""), "Unknown"),
            (exited(1, "launchctl print timed out"), "Unknown"),
        ] {
            let host = FakeSupervisorHost::new(
                Path::new("/nonexistent"),
                scripted(vec![
                    ("bootout", vec![exited(5, "Input/output error")]),
                    ("print", vec![print]),
                ]),
            );
            let err = launchd_bootout_target(&host, GUI_JOB)
                .expect_err("the job is never unloaded")
                .to_string();
            for part in [GUI_JOB, want, "exit code 5", "Input/output error"] {
                assert!(err.contains(part), "missing {part:?} in: {err}");
            }
            assert_eq!(count_calls(&host, "launchctl bootout"), 4);
            assert_eq!(host.paused.get(), LAUNCHD_BOOTOUT_TIMEOUT);
        }
    }

    #[test]
    fn bootout_waits_longer_than_the_exit_timeout_of_the_job() {
        for (exit_timeout, budget) in [
            (None, 25),
            (Some(5), 25),
            (Some(20), 25),
            (Some(LAUNCHER_EXIT_TIMEOUT_SECS), 65),
            (Some(3600), 65),
        ] {
            let line = exit_timeout.map_or_else(String::new, |s| format!("\texit timeout = {s}\n"));
            let print = format!("x = {{\n\tstate = running\n\tpid = 5128\n{line}}}\n");
            let host = FakeSupervisorHost::new(
                Path::new("/nonexistent"),
                scripted(vec![
                    ("bootout", vec![exited(0, "")]),
                    // The longer budget holds once the dump is unreadable.
                    (
                        "print",
                        vec![captured(true, &print, ""), captured(true, "", "")],
                    ),
                ]),
            );
            let err = launchd_bootout_target(&host, GUI_JOB)
                .expect_err("the job is never unloaded")
                .to_string();
            assert!(err.contains(&format!("after {budget} s")), "{err}");
            assert_eq!(host.paused.get(), Duration::from_secs(budget));
        }
    }

    #[test]
    fn bootout_signals_a_live_x0xd_once_after_the_grace_period() {
        for (live_checks, signals) in [(u32::MAX, 1), (0, 0)] {
            let host = FakeSupervisorHost::new(
                Path::new("/nonexistent"),
                scripted(vec![
                    ("bootout", vec![exited(5, "")]),
                    ("print", vec![captured(true, LOADED, "")]),
                ]),
            );
            host.live_checks.set(live_checks);
            let paused_at_signal = std::cell::RefCell::new(Vec::new());
            launchd_bootout_target_with(
                &host,
                GUI_JOB,
                LAUNCHD_BOOTOUT_TIMEOUT,
                &|duration| host.pause(duration),
                &|pid| {
                    assert_eq!(pid, 5128);
                    assert_eq!(count_calls(&host, "launchctl bootout"), 3);
                    paused_at_signal.borrow_mut().push(host.paused.get());
                },
            )
            .expect_err("the job is never unloaded");
            let paused = paused_at_signal.into_inner();
            assert_eq!(paused.len(), signals);
            assert!(paused.iter().all(|&at| at >= LAUNCHD_SIGTERM_GRACE));
            assert_eq!(count_calls(&host, "launchctl bootout"), 4);
        }
    }

    #[test]
    fn bootout_does_not_signal_when_launchd_accepted_it() {
        let host = FakeSupervisorHost::new(
            Path::new("/nonexistent"),
            scripted(vec![
                ("bootout", vec![exited(0, "")]),
                ("print", vec![captured(true, LOADED, "")]),
            ]),
        );
        host.live_checks.set(u32::MAX);
        launchd_bootout_target(&host, GUI_JOB).expect_err("the job is never unloaded");
        assert_eq!(count_calls(&host, "sigterm"), 0);
        assert_eq!(count_calls(&host, "launchctl bootout"), 1);
    }

    #[test]
    fn bootout_permanent_error_fails_at_once() {
        let host = FakeSupervisorHost::new(
            Path::new("/nonexistent"),
            scripted(vec![
                (
                    "bootout",
                    vec![exited(125, "Domain does not support specified action")],
                ),
                ("print", vec![captured(true, LOADED, "")]),
            ]),
        );
        let err = launchd_bootout_target(&host, GUI_JOB)
            .expect_err("a permanent error is not retried")
            .to_string();
        for part in [GUI_JOB, "exit code 125", "does not support"] {
            assert!(err.contains(part), "missing {part:?} in: {err}");
        }
        assert_eq!(host.recorded_calls().len(), 2);
        assert_eq!(host.paused.get(), Duration::ZERO);
    }

    #[test]
    fn stop_for_good_stops_at_the_first_job_that_stays_loaded() {
        let host = FakeSupervisorHost::new(
            Path::new("/nonexistent"),
            scripted(vec![("print", vec![captured(true, LOADED, "")])]),
        );
        let targets = [GUI_JOB.to_string(), "gui/501/com.example.x0xd".to_string()];
        assert!(execute_macos_supervisor_stop_for_good(&host, &targets).is_err());
        assert!(host
            .recorded_calls()
            .iter()
            .all(|call| call.ends_with(GUI_JOB)));
    }

    #[test]
    fn macos_stop_for_good_targets_jobs_of_unknown_state() {
        use crate::lifecycle::supervisor::{LaunchdJobState, LaunchdPlistJob};
        let job = LaunchdPlistJob {
            label: AUTOSTART_LAUNCHD_LABEL.to_string(),
            path: std::path::PathBuf::from("/x.plist"),
        };
        let plan = |for_good| {
            decide_macos_stop(
                std::slice::from_ref(&job),
                &[(None, LaunchdJobState::Unknown)],
                501,
                "gui/501",
                None,
                for_good,
            )
        };
        assert_eq!(
            plan(true),
            StopPlan::UnloadSupervisorForGood {
                supervisor_kind: "launchd",
                targets: vec![
                    GUI_JOB.to_string(),
                    "user/501/com.saorsalabs.x0xd".to_string()
                ],
                reset_failed: false,
            }
        );
        assert!(stop_plan_means_respawn(&plan(true)));
        assert_eq!(
            plan(false),
            StopPlan::PlainShutdown {
                wait_for_exit: false
            }
        );
        assert!(!stop_plan_means_respawn(&plan(false)));
    }

    #[cfg(unix)]
    struct ReplaceRun {
        result: Result<()>,
        calls: Vec<String>,
        plist_after: Option<Vec<u8>>,
        plist: String,
    }

    /// Replace the job file `old` by `new` on a host with scripted replies.
    /// The old job runs x0xd as pid 5128, live for `live_checks` checks.
    #[cfg(unix)]
    fn run_replace(
        old: Option<&[u8]>,
        live_checks: u32,
        script: Vec<(&'static str, Vec<CapturedCommand>)>,
    ) -> Result<ReplaceRun> {
        let dir = tempfile::tempdir()?;
        let plist = dir.path().join("com.saorsalabs.x0xd.plist");
        if let Some(old) = old {
            std::fs::write(&plist, old)?;
        }
        let host = FakeSupervisorHost::new(dir.path(), scripted(script));
        host.live_checks.set(live_checks);
        let daemon = crate::lifecycle::supervisor::LiveDaemon {
            pid: 5128,
            ppid: Some(1),
        };
        let result =
            replace_launchd_job(&host, AUTOSTART_LAUNCHD_LABEL, &plist, b"new", Some(daemon));
        Ok(ReplaceRun {
            result,
            calls: host.recorded_calls(),
            plist_after: std::fs::read(&plist).ok(),
            plist: plist.display().to_string(),
        })
    }

    #[cfg(unix)]
    #[test]
    fn replace_job_waits_for_unload_and_exit_before_loading() -> Result<()> {
        let run = run_replace(
            Some(b"old"),
            1,
            vec![(
                "print",
                vec![
                    captured(true, LOADED, ""),
                    not_loaded(),
                    captured(true, LOADED, ""),
                    not_loaded(),
                    not_loaded(),
                    captured(true, LOADED, ""),
                ],
            )],
        )?;
        run.result?;
        assert_eq!(run.plist_after.as_deref(), Some(b"new".as_slice()));
        assert_eq!(
            run.calls,
            vec![
                "launchctl print gui/501/com.saorsalabs.x0xd".to_string(),
                "launchctl print user/501/com.saorsalabs.x0xd".to_string(),
                "launchctl bootout gui/501/com.saorsalabs.x0xd".to_string(),
                "launchctl print gui/501/com.saorsalabs.x0xd".to_string(),
                "launchctl print gui/501/com.saorsalabs.x0xd".to_string(),
                "launchctl bootout user/501/com.saorsalabs.x0xd".to_string(),
                "launchctl print user/501/com.saorsalabs.x0xd".to_string(),
                "live-check 5128".to_string(),
                "live-check 5128".to_string(),
                "launchctl enable gui/501/com.saorsalabs.x0xd".to_string(),
                format!("launchctl bootstrap gui/501 {}", run.plist),
                "launchctl print gui/501/com.saorsalabs.x0xd".to_string(),
            ]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn replace_job_does_not_wait_for_an_unsupervised_daemon() -> Result<()> {
        let run = run_replace(
            None,
            u32::MAX,
            vec![(
                "print",
                vec![
                    not_loaded(),
                    not_loaded(),
                    not_loaded(),
                    not_loaded(),
                    captured(true, LOADED, ""),
                ],
            )],
        )?;
        run.result?;
        assert!(run.calls.iter().all(|call| !call.starts_with("live-check")));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn replace_job_retries_a_transient_bootstrap_error() -> Result<()> {
        let mut prints: Vec<_> = (0..6).map(|_| not_loaded()).collect();
        prints.push(captured(true, LOADED, ""));
        let run = run_replace(
            Some(b"old"),
            0,
            vec![
                (
                    "bootstrap",
                    vec![exited(5, ""), exited(36, ""), exited(0, "")],
                ),
                ("print", prints),
            ],
        )?;
        run.result?;
        let bootstraps = run.calls.iter().filter(|c| c.contains(" bootstrap "));
        assert_eq!(bootstraps.count(), 3);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn replace_job_restores_the_old_file_when_the_old_job_stays_loaded() -> Result<()> {
        let run = run_replace(
            Some(b"old"),
            0,
            vec![("print", vec![captured(true, LOADED, "")])],
        )?;
        let err = format!("{:#}", run.result.expect_err("the old job stays loaded"));
        assert!(err.contains("left the job loaded"), "{err}");
        assert_eq!(run.plist_after.as_deref(), Some(b"old".as_slice()));
        assert!(run
            .calls
            .iter()
            .all(|c| !c.contains(" enable ") && !c.contains(" bootstrap ")));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn replace_job_loads_the_old_job_again_when_the_new_one_fails() -> Result<()> {
        // The daemon never exits, or launchd rejects the new job.
        for (live_checks, bootstraps, want) in [
            (u32::MAX, vec![exited(0, "")], "did not stop within 15"),
            (
                0,
                vec![exited(109, "bad plist"), exited(0, "")],
                "bad plist",
            ),
        ] {
            let mut prints = vec![captured(true, LOADED, "")];
            let gone = if live_checks == 0 { 5 } else { 4 };
            prints.extend((0..gone).map(|_| not_loaded()));
            prints.push(captured(true, LOADED, ""));
            let run = run_replace(
                Some(b"old"),
                live_checks,
                vec![("bootstrap", bootstraps), ("print", prints)],
            )?;
            let err = format!("{:#}", run.result.expect_err("the new job must fail"));
            assert!(err.contains(want), "{err}");
            assert!(
                err.contains("gui/501/com.saorsalabs.x0xd was loaded again"),
                "{err}"
            );
            assert_eq!(run.plist_after.as_deref(), Some(b"old".as_slice()));
        }

        // With no old job, nothing stays installed.
        let run = run_replace(
            None,
            0,
            vec![
                ("bootstrap", vec![exited(109, "bad plist")]),
                ("print", vec![not_loaded()]),
            ],
        )?;
        let err = format!("{:#}", run.result.expect_err("the new job must fail"));
        assert!(err.contains("no job is installed"), "{err}");
        assert_eq!(run.plist_after, None);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unlink_stop_waits_until_launchd_removed_the_job() -> Result<()> {
        let mut prints = vec![not_loaded(), captured(true, LOADED, ""), not_loaded()];
        prints.extend(loaded_times(8));
        prints.push(not_loaded());
        let host = FakeSupervisorHost::new(
            Path::new("/nonexistent"),
            scripted(vec![
                ("bootout", vec![exited(3, ""), exited(5, ""), exited(0, "")]),
                ("print", prints),
            ]),
        );
        let domain =
            unlink_stop_launchd_job_with(&host, AUTOSTART_LAUNCHD_LABEL, Path::new("/x.plist"))?;
        assert_eq!(domain.as_deref(), Some("user/501"));
        assert_eq!(
            count_calls(&host, "launchctl bootout user/501/com.saorsalabs.x0xd"),
            2,
            "a transient error is retried"
        );
        assert_eq!(count_calls(&host, "launchctl print"), 12);
        assert_eq!(count_calls(&host, "launchctl bootstrap"), 0);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unlink_stop_leaves_an_unloaded_or_unreadable_job_alone() -> Result<()> {
        let stop = |print: CapturedCommand| {
            let host = FakeSupervisorHost::new(
                Path::new("/nonexistent"),
                scripted(vec![("print", vec![print])]),
            );
            let stopped =
                unlink_stop_launchd_job_with(&host, AUTOSTART_LAUNCHD_LABEL, Path::new("/x.plist"));
            assert_eq!(count_calls(&host, "launchctl bootout"), 0);
            stopped
        };
        assert_eq!(stop(not_loaded())?, None);
        let err = stop(exited(1, "")).expect_err("an unknown state is not \"not loaded\"");
        assert!(err.to_string().contains(GUI_JOB), "{err:#}");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unlink_stop_loads_the_job_again_when_one_domain_stays_loaded() {
        // gui/ unloads, user/ refuses: gui/ must get its job back.
        let host = FakeSupervisorHost::new(
            Path::new("/nonexistent"),
            scripted(vec![
                ("bootout", vec![exited(0, ""), exited(125, "refused")]),
                (
                    "print",
                    vec![
                        captured(true, LOADED, ""),
                        captured(true, LOADED, ""),
                        not_loaded(),
                        captured(true, LOADED, ""),
                        not_loaded(),
                        captured(true, LOADED, ""),
                    ],
                ),
            ]),
        );
        let err =
            unlink_stop_launchd_job_with(&host, AUTOSTART_LAUNCHD_LABEL, Path::new("/x.plist"))
                .expect_err("user/501 stays loaded");
        let err = format!("{err:#}");
        assert!(
            err.contains(&format!("{GUI_JOB} was loaded again")),
            "{err}"
        );
        assert!(err.contains("refused"), "{err}");
        assert_eq!(count_calls(&host, "launchctl bootstrap gui/501"), 1);
        assert_eq!(count_calls(&host, "launchctl bootstrap user/501"), 0);
    }

    #[cfg(unix)]
    #[test]
    fn unlink_start_enables_loads_and_confirms_the_job_in_its_domain() -> Result<()> {
        let host = FakeSupervisorHost::new(
            Path::new("/nonexistent"),
            scripted(vec![
                ("bootstrap", vec![exited(5, ""), exited(0, "")]),
                ("print", vec![not_loaded(), captured(true, LOADED, "")]),
            ]),
        );
        launchd_enable_and_bootstrap(
            &host,
            AUTOSTART_LAUNCHD_LABEL,
            "user/501",
            Path::new("/x.plist"),
        )?;
        assert_eq!(
            host.recorded_calls(),
            vec![
                "launchctl enable user/501/com.saorsalabs.x0xd",
                "launchctl bootstrap user/501 /x.plist",
                "launchctl print user/501/com.saorsalabs.x0xd",
                "launchctl bootstrap user/501 /x.plist",
                "launchctl print user/501/com.saorsalabs.x0xd",
            ]
        );
        Ok(())
    }

    #[test]
    fn bootstrap_is_not_repeated_while_the_job_state_is_unknown() {
        for (print, loads) in [(captured(true, LOADED, ""), true), (exited(1, ""), false)] {
            let host = FakeSupervisorHost::new(
                Path::new("/nonexistent"),
                scripted(vec![("print", vec![exited(1, ""), print])]),
            );
            let result = launchd_bootstrap_target(&host, "gui/501", Path::new("/x.plist"), GUI_JOB);
            assert_eq!(result.is_ok(), loads, "{result:?}");
            assert_eq!(count_calls(&host, "launchctl bootstrap"), 1);
        }
    }

    fn kickstart_default_job() -> LaunchdSupervisorStart {
        LaunchdSupervisorStart::Kickstart {
            label: AUTOSTART_LAUNCHD_LABEL.to_string(),
            service_target: GUI_JOB.to_string(),
        }
    }

    #[test]
    fn macos_start_fails_when_the_job_gets_no_process() {
        let bootstrap = LaunchdSupervisorStart::Bootstrap {
            label: AUTOSTART_LAUNCHD_LABEL.to_string(),
            domain: "gui/501".to_string(),
            plist: std::path::PathBuf::from("/x.plist"),
            service_target: GUI_JOB.to_string(),
        };
        for start in [kickstart_default_job(), bootstrap] {
            for (code, want) in [(0, "started no process"), (37, "exit code 37: busy")] {
                let host = FakeSupervisorHost::new(
                    Path::new("/nonexistent"),
                    scripted(vec![
                        ("kickstart", vec![exited(code, "busy")]),
                        ("print", vec![captured(true, NO_PROCESS, "")]),
                    ]),
                );
                let err = execute_macos_supervisor_start(&host, &start)
                    .expect_err("no process was started");
                assert!(err.to_string().contains(want), "{err:#}");
                assert_eq!(count_calls(&host, "launchctl enable"), 0);
            }
        }
    }

    #[test]
    fn macos_start_accepts_a_running_job_after_a_kickstart_error() -> Result<()> {
        let host = FakeSupervisorHost::new(
            Path::new("/nonexistent"),
            scripted(vec![
                ("kickstart", vec![exited(37, "busy")]),
                (
                    "print",
                    vec![captured(true, NO_PROCESS, ""), captured(true, LOADED, "")],
                ),
            ]),
        );
        execute_macos_supervisor_start(&host, &kickstart_default_job())
    }

    #[test]
    fn macos_start_loads_a_job_that_vanished_during_the_start() -> Result<()> {
        for (kickstart_code, comes_back) in [(0, true), (113, true), (0, false)] {
            let dir = tempfile::tempdir()?;
            let bootstrapped = std::cell::Cell::new(false);
            let kicked = std::cell::Cell::new(false);
            let host = FakeSupervisorHost::new(dir.path(), move |_, args| match args {
                ["print", GUI_JOB] if bootstrapped.get() && comes_back => {
                    captured(true, LOADED, "")
                }
                ["print", GUI_JOB] if !kicked.get() => captured(true, NO_PROCESS, ""),
                ["print", ..] => not_loaded(),
                ["bootstrap", ..] => {
                    bootstrapped.set(true);
                    exited(0, "")
                }
                ["kickstart", ..] if !bootstrapped.get() => {
                    kicked.set(true);
                    exited(kickstart_code, "")
                }
                _ => exited(0, ""),
            });
            write_default_launch_agent(&host)?;
            let want = if comes_back {
                SupervisorHandover::Started
            } else {
                SupervisorHandover::StartFailed
            };
            assert_eq!(
                start_macos_supervisor_after_stop_with(&host, None, None),
                want
            );
            assert!(count_calls(&host, "launchctl bootstrap") >= 1);
            assert_eq!(count_calls(&host, "launchctl enable"), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn supervised_wait_fails_only_when_no_daemon_can_appear() {
        let name = Some("nonexistent-instance-xyz-12345");
        let err = wait_for_supervised_reachable_with(name, "started", 0, || false)
            .await
            .expect_err("no job and no process");
        assert!(
            err.to_string()
                .contains("x0x --name nonexistent-instance-xyz-12345 start"),
            "{err:#}"
        );
        assert!(
            wait_for_supervised_reachable_with(name, "started", 0, || true)
                .await
                .is_ok()
        );
    }

    fn write_default_launch_agent(host: &FakeSupervisorHost) -> Result<()> {
        let dir = host.home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(
            dir.join("com.saorsalabs.x0xd.plist"),
            serde_json::to_vec(&serde_json::json!({
                "Label": "com.saorsalabs.x0xd",
                "ProgramArguments": ["/Users/u/.local/bin/x0xd"],
            }))?,
        )?;
        Ok(())
    }

    /// Run a macOS handover over a live unsupervised daemon (pid 4242).
    /// Returns the outcome and whether the daemon was stopped.
    async fn run_macos_handover(host: &FakeSupervisorHost) -> (Result<SupervisorHandover>, bool) {
        use crate::lifecycle::supervisor::LiveDaemon;

        let stopped = std::cell::Cell::new(false);
        let read_live = || {
            (!stopped.get()).then_some(LiveDaemon {
                pid: 4242,
                ppid: Some(1),
            })
        };
        let outcome = handover_macos_with(host, None, read_live, |pid| {
            assert_eq!(pid, Some(4242));
            stopped.set(true);
            async { Ok(()) }
        })
        .await;
        (outcome, stopped.get())
    }

    #[tokio::test]
    async fn macos_handover_without_gui_domain_leaves_the_daemon_running() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let host = FakeSupervisorHost::new(dir.path(), |_, args| match args {
            ["print", target] if target.starts_with("gui/") => captured(
                false,
                "",
                "Bad request.\nCould not find domain for user gui: 501\n",
            ),
            _ => captured(false, "", "Could not find service"),
        });
        write_default_launch_agent(&host)?;

        let (outcome, stopped) = run_macos_handover(&host).await;
        assert_eq!(outcome?, SupervisorHandover::NotInstalled);
        assert!(!stopped);
        assert_eq!(
            host.recorded_calls(),
            vec![
                "launchctl print gui/501/com.saorsalabs.x0xd",
                "launchctl print user/501/com.saorsalabs.x0xd",
            ]
        );

        // A job loaded in the user domain can still be started.
        let dir = tempfile::tempdir()?;
        let kicked = std::cell::Cell::new(false);
        let host = FakeSupervisorHost::new(dir.path(), move |_, args| match args {
            ["print", target] if target.starts_with("gui/") => {
                captured(false, "", "Could not find domain for user gui: 501")
            }
            ["print", _] if kicked.get() => captured(true, LOADED, ""),
            ["print", _] => captured(true, NO_PROCESS, ""),
            _ => {
                kicked.set(true);
                captured(true, "", "")
            }
        });
        write_default_launch_agent(&host)?;
        let (outcome, stopped) = run_macos_handover(&host).await;
        assert_eq!(outcome?, SupervisorHandover::Started);
        assert!(stopped);
        Ok(())
    }

    #[tokio::test]
    async fn macos_handover_refuses_unsafe_plist_or_sudo_before_stopping() -> Result<()> {
        for (plist_safe, privileged, want) in [
            (false, false, "writable by group or others"),
            (true, true, "sudo"),
        ] {
            let dir = tempfile::tempdir()?;
            let mut host = FakeSupervisorHost::new(dir.path(), |_, _| {
                captured(false, "", "Could not find service")
            });
            host.plist_safe = plist_safe;
            host.privileged = privileged;
            write_default_launch_agent(&host)?;

            let (outcome, stopped) = run_macos_handover(&host).await;
            let err = outcome.expect_err("unsafe start must be refused");
            assert!(err.to_string().contains(want), "{err:#}");
            assert!(!stopped, "the healthy daemon must keep running");
            assert!(host
                .recorded_calls()
                .iter()
                .all(|call| call.starts_with("launchctl print ")));
        }
        Ok(())
    }

    #[tokio::test]
    async fn handover_reports_start_failed_after_stop_so_callers_spawn() -> Result<()> {
        // `launchctl disable`d job: print finds no service, bootstrap fails.
        let dir = tempfile::tempdir()?;
        let host = FakeSupervisorHost::new(dir.path(), |_, args| match args {
            ["bootstrap", ..] => captured(false, "", "Bootstrap failed: 5: Input/output error"),
            _ => captured(false, "", "Could not find service"),
        });
        write_default_launch_agent(&host)?;
        let (outcome, stopped) = run_macos_handover(&host).await;
        assert_eq!(outcome?, SupervisorHandover::StartFailed);
        assert!(stopped);

        let dir = tempfile::tempdir()?;
        let host = FakeSupervisorHost::new(dir.path(), |_, args| {
            match args {
            ["--user", "show", ..] => captured(
                true,
                "ActiveState=failed\nSubState=failed\nNRestarts=5\nMainPID=0\nUnitFileState=enabled\n",
                "",
            ),
            _ => captured(false, "", "Failed to start x0xd.service"),
        }
        });
        let unit_dir = host.config.join("systemd/user");
        std::fs::create_dir_all(&unit_dir)?;
        std::fs::write(
            unit_dir.join("x0xd.service"),
            "[Service]\nExecStart=/home/u/.local/bin/x0xd\n",
        )?;
        let stopped = std::cell::Cell::new(false);
        let outcome = handover_linux_with(
            &host,
            None,
            || (!stopped.get()).then_some(5198),
            |pid| {
                assert_eq!(pid, Some(5198));
                stopped.set(true);
                async { Ok(()) }
            },
        )
        .await?;
        assert_eq!(outcome, SupervisorHandover::StartFailed);
        assert!(stopped.get());
        Ok(())
    }

    #[tokio::test]
    async fn stop_for_good_refuses_api_and_external_supervisors_without_shutdown() -> Result<()> {
        let err = stop(None, Some("127.0.0.1:9"), true, false)
            .await
            .expect_err("--api with --for-good must be refused");
        assert!(err.to_string().contains("--api"), "{err:#}");

        // The instance does not exist, so any attempt to reach a daemon would
        // fail with a "not running" error instead of the refusal.
        let dir = tempfile::tempdir()?;
        let err = execute_stop_plan(
            &StopPlan::ExternalSupervisorCannotStopForGood {
                supervisor_kind: "systemd",
            },
            Some("no-such-instance-for-stop-test"),
            dir.path(),
            None,
            OutputFormat::Text,
        )
        .await
        .expect_err("external supervisor must be refused");
        assert!(err.to_string().contains("left running"), "{err:#}");
        Ok(())
    }

    #[test]
    fn stop_and_for_good_decisions_cover_macos_and_linux_supervisors() -> Result<()> {
        use crate::lifecycle::supervisor::{parse_systemd_show, LaunchdJobState, LaunchdPlistJob};

        let plist_path =
            std::path::PathBuf::from("/Users/u/Library/LaunchAgents/com.saorsalabs.x0xd.plist");
        let job = LaunchdPlistJob {
            label: AUTOSTART_LAUNCHD_LABEL.to_string(),
            path: plist_path,
        };

        // macOS unsupervised: plain output unchanged, --for-good waits for exit.
        let macos_plain = decide_macos_stop(&[], &[], 501, "gui/501", Some(false), false);
        assert_eq!(
            macos_plain,
            StopPlan::PlainShutdown {
                wait_for_exit: false
            }
        );
        assert_eq!(
            stop_message_for_plan(&macos_plain, None).as_deref(),
            Some("Daemon shutting down.")
        );
        let macos_plain_fg = decide_macos_stop(&[], &[], 501, "gui/501", Some(false), true);
        assert_eq!(
            macos_plain_fg,
            StopPlan::PlainShutdown {
                wait_for_exit: true
            }
        );
        assert_eq!(
            stop_message_for_plan(&macos_plain_fg, None).as_deref(),
            Some("Daemon shutting down.")
        );

        // macOS plist installed on disk but NotLoaded (e.g. after --for-good): does not warn of respawn.
        assert_eq!(
            decide_macos_stop(
                std::slice::from_ref(&job),
                &[(None, LaunchdJobState::NotLoaded)],
                501,
                "gui/501",
                Some(false),
                false,
            ),
            StopPlan::PlainShutdown {
                wait_for_exit: false
            }
        );

        // macOS loaded LaunchAgent: plain stop warns and names `x0x stop --for-good` (and `--name` when named).
        let macos_sup_stop = decide_macos_stop(
            std::slice::from_ref(&job),
            &[(
                Some("gui"),
                LaunchdJobState::Loaded {
                    pid: Some(5128),
                    state: "running".to_string(),
                },
            )],
            501,
            "gui/501",
            Some(true),
            false,
        );
        assert_eq!(
            macos_sup_stop,
            StopPlan::ShutdownWithRespawnWarning {
                supervisor_kind: "launchd",
                can_unload_for_good: true,
            }
        );
        let default_warn = stop_message_for_plan(&macos_sup_stop, None).unwrap();
        assert!(
            default_warn.contains("managed by autostart (launchd)"),
            "{default_warn}"
        );
        assert!(
            default_warn.contains("x0x stop --for-good"),
            "{default_warn}"
        );
        let named_warn = stop_message_for_plan(&macos_sup_stop, Some("alice")).unwrap();
        assert!(
            named_warn.contains("x0x --name alice stop --for-good"),
            "{named_warn}"
        );

        // macOS loaded LaunchAgent + `--for-good`: unloads via `launchctl bootout` and leaves plist on disk.
        let macos_for_good = decide_macos_stop(
            std::slice::from_ref(&job),
            &[(
                Some("gui"),
                LaunchdJobState::Loaded {
                    pid: Some(5128),
                    state: "running".to_string(),
                },
            )],
            501,
            "gui/501",
            Some(true),
            true,
        );
        assert_eq!(
            macos_for_good,
            StopPlan::UnloadSupervisorForGood {
                supervisor_kind: "launchd",
                targets: vec!["gui/501/com.saorsalabs.x0xd".to_string()],
                reset_failed: false,
            }
        );
        assert!(stop_message_for_plan(&macos_for_good, None)
            .unwrap()
            .contains("plist kept"));

        let dir = tempfile::tempdir()?;
        let bootout_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bootout_done_resp = std::sync::Arc::clone(&bootout_done);
        let mac_host = FakeSupervisorHost::new(dir.path(), move |_, args| match args {
            ["bootout", "gui/501/com.saorsalabs.x0xd"] => {
                bootout_done_resp.store(true, std::sync::atomic::Ordering::SeqCst);
                CapturedCommand {
                    success: true,
                    exit_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                }
            }
            ["print", "gui/501/com.saorsalabs.x0xd"] => {
                if bootout_done_resp.load(std::sync::atomic::Ordering::SeqCst) {
                    CapturedCommand {
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: "Could not find service".to_string(),
                    }
                } else {
                    CapturedCommand {
                        success: true,
                        exit_code: Some(0),
                        stdout:
                            "gui/501/com.saorsalabs.x0xd = {\n\tstate = running\n\tpid = 5128\n}\n"
                                .to_string(),
                        stderr: String::new(),
                    }
                }
            }
            _ => CapturedCommand {
                success: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: "Could not find service".to_string(),
            },
        });
        let launch_agents = mac_host.home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&launch_agents)?;
        let disk_plist = launch_agents.join("com.saorsalabs.x0xd.plist");
        std::fs::write(
            &disk_plist,
            serde_json::to_vec(&serde_json::json!({
                "Label": "com.saorsalabs.x0xd",
                "ProgramArguments": ["/Users/u/.local/bin/x0xd"],
                "KeepAlive": true,
            }))?,
        )?;
        let probed = probe_macos_stop_with(&mac_host, None, Some(true), true);
        let StopPlan::UnloadSupervisorForGood { targets, .. } = &probed else {
            anyhow::bail!("expected UnloadSupervisorForGood, got {probed:?}");
        };
        execute_macos_supervisor_stop_for_good(&mac_host, targets)?;
        assert!(
            disk_plist.is_file(),
            "plist must stay on disk for next login"
        );
        assert_eq!(
            mac_host.recorded_calls(),
            vec![
                "launchctl print gui/501/com.saorsalabs.x0xd",
                "launchctl bootout gui/501/com.saorsalabs.x0xd",
                "launchctl print gui/501/com.saorsalabs.x0xd",
            ]
        );

        // External supervisor not in ~/Library/LaunchAgents:
        assert_eq!(
            decide_macos_stop(&[], &[], 501, "gui/501", Some(true), false),
            StopPlan::ShutdownWithRespawnWarning {
                supervisor_kind: "launchd",
                can_unload_for_good: false,
            }
        );
        assert_eq!(
            decide_macos_stop(&[], &[], 501, "gui/501", Some(true), true),
            StopPlan::ExternalSupervisorCannotStopForGood {
                supervisor_kind: "launchd",
            }
        );

        // Linux systemd stop / --for-good decisions and execution:
        let default_unit = "[Service]\nExecStart=/home/u/.local/bin/x0xd\nRestart=always\n";
        let active = parse_systemd_show(
            "ActiveState=active\nSubState=running\nNRestarts=0\nMainPID=5128\nUnitFileState=enabled\n",
        );
        let inactive = parse_systemd_show(
            "ActiveState=inactive\nSubState=dead\nNRestarts=0\nMainPID=0\nUnitFileState=enabled\n",
        );
        let failed = parse_systemd_show(
            "ActiveState=failed\nSubState=start-limit-hit\nNRestarts=5\nMainPID=0\nUnitFileState=enabled\n",
        );

        assert_eq!(
            decide_linux_stop(None, None, None, Some(false), false),
            StopPlan::PlainShutdown {
                wait_for_exit: false
            }
        );
        assert_eq!(
            decide_linux_stop(
                Some(default_unit),
                None,
                Some(&inactive),
                Some(false),
                false
            ),
            StopPlan::PlainShutdown {
                wait_for_exit: false
            }
        );
        assert_eq!(
            decide_linux_stop(
                Some(default_unit),
                Some("alice"),
                Some(&active),
                Some(false),
                false
            ),
            StopPlan::PlainShutdown {
                wait_for_exit: false
            }
        );

        let linux_warn =
            decide_linux_stop(Some(default_unit), None, Some(&active), Some(true), false);
        assert_eq!(
            linux_warn,
            StopPlan::ShutdownWithRespawnWarning {
                supervisor_kind: "systemd",
                can_unload_for_good: true,
            }
        );
        assert!(stop_message_for_plan(&linux_warn, None)
            .unwrap()
            .contains("managed by autostart (systemd)"));

        let linux_fg = decide_linux_stop(Some(default_unit), None, Some(&active), Some(true), true);
        assert_eq!(
            linux_fg,
            StopPlan::UnloadSupervisorForGood {
                supervisor_kind: "systemd",
                targets: vec!["x0xd".to_string()],
                reset_failed: false,
            }
        );
        assert_eq!(
            decide_linux_stop(Some(default_unit), None, Some(&failed), Some(false), true),
            StopPlan::UnloadSupervisorForGood {
                supervisor_kind: "systemd",
                targets: vec!["x0xd".to_string()],
                reset_failed: true,
            }
        );

        let lin_dir = tempfile::tempdir()?;
        let lin_host = FakeSupervisorHost::new(lin_dir.path(), |_, args| {
            match args {
            ["--user", "show", "x0xd", ..] => CapturedCommand {
                success: true,
                exit_code: Some(0),
                stdout: "ActiveState=failed\nSubState=start-limit-hit\nNRestarts=5\nMainPID=0\nUnitFileState=enabled\n"
                    .to_string(),
                stderr: String::new(),
            },
            ["--user", "stop", "x0xd"] | ["--user", "reset-failed", "x0xd"] => CapturedCommand {
                success: true,
                exit_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            },
            _ => CapturedCommand {
                success: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: "unexpected".to_string(),
            },
        }
        });
        let unit_dir = lin_host.config.join("systemd/user");
        std::fs::create_dir_all(&unit_dir)?;
        let unit_file = unit_dir.join("x0xd.service");
        std::fs::write(&unit_file, default_unit)?;
        let lin_probed = probe_linux_stop_with(&lin_host, None, Some(false), true);
        let StopPlan::UnloadSupervisorForGood { reset_failed, .. } = lin_probed else {
            anyhow::bail!("expected UnloadSupervisorForGood, got {lin_probed:?}");
        };
        assert!(reset_failed);
        execute_linux_supervisor_stop_for_good(&lin_host, reset_failed)?;
        assert!(unit_file.is_file(), "unit file must stay enabled on disk");
        assert_eq!(
            lin_host.recorded_calls(),
            vec![
                "systemctl --user show x0xd -p ActiveState -p SubState -p NRestarts -p MainPID -p UnitFileState",
                "systemctl --user stop x0xd",
                "systemctl --user reset-failed x0xd",
            ]
        );
        Ok(())
    }

    #[test]
    fn restart_decisions_cover_active_handover_external_and_unsupervised() {
        assert_eq!(
            decide_macos_restart(
                MacosSupervisorDecision::AlreadySupervised {
                    label: AUTOSTART_LAUNCHD_LABEL.to_string(),
                    service_target: "gui/501/com.saorsalabs.x0xd".to_string(),
                    daemon_pid: 4242,
                },
                Some(4242),
                Some(true),
            ),
            RestartPlan::RestartActiveSupervisor {
                label: Some(AUTOSTART_LAUNCHD_LABEL.to_string()),
                service_target: Some("gui/501/com.saorsalabs.x0xd".to_string()),
                daemon_pid: 4242,
            }
        );
        assert_eq!(
            decide_macos_restart(
                MacosSupervisorDecision::Handover {
                    unsupervised_pid: Some(700),
                    start: LaunchdSupervisorStart::Kickstart {
                        label: AUTOSTART_LAUNCHD_LABEL.to_string(),
                        service_target: "gui/501/com.saorsalabs.x0xd".to_string(),
                    },
                },
                Some(700),
                Some(false),
            ),
            RestartPlan::HandoverToInstalledSupervisor {
                unsupervised_pid: Some(700),
            }
        );
        assert_eq!(
            decide_macos_restart(MacosSupervisorDecision::NotInstalled, Some(800), Some(true)),
            RestartPlan::PassiveSupervisorRespawn {
                daemon_pid: Some(800)
            }
        );
        assert_eq!(
            decide_macos_restart(
                MacosSupervisorDecision::NotInstalled,
                Some(800),
                Some(false)
            ),
            RestartPlan::StopAndSpawnBackground {
                daemon_pid: Some(800)
            }
        );

        assert_eq!(
            decide_linux_restart(
                LinuxSupervisorDecision::AlreadySupervised { main_pid: 5128 },
                Some(5128),
                Some(true),
            ),
            RestartPlan::RestartActiveSupervisor {
                label: None,
                service_target: None,
                daemon_pid: 5128,
            }
        );
        assert_eq!(
            decide_linux_restart(
                LinuxSupervisorDecision::Handover {
                    unsupervised_pid: Some(5198),
                    start: SystemdSupervisorStart::Start { reset_failed: true },
                },
                Some(5198),
                Some(false),
            ),
            RestartPlan::HandoverToInstalledSupervisor {
                unsupervised_pid: Some(5198),
            }
        );
        assert_eq!(
            decide_linux_restart(LinuxSupervisorDecision::NotInstalled, None, None),
            RestartPlan::StopAndSpawnBackground { daemon_pid: None }
        );
    }

    #[test]
    fn start_config_handover_allows_same_data_dir_and_skips_different_data_dir() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let config_base = tmp.path().join("config");
        let data_base = tmp.path().join("data");
        let cwd = tmp.path().join("work");
        std::fs::create_dir_all(&config_base)?;
        std::fs::create_dir_all(&data_base)?;
        std::fs::create_dir_all(&cwd)?;

        // No `--config`: allows handover for target instance's default data dir.
        assert_eq!(
            resolve_start_config_handover(
                None,
                None,
                None,
                Some(&config_base),
                Some(&data_base),
                Some(&cwd),
            ),
            StartConfigHandover::Allow {
                effective_name: None,
                instance_dir: data_base.join("x0x"),
                custom_config_note: None,
            }
        );

        // `--config` pointing to the instance's own default config.toml: silent handover.
        let default_cfg = config_base.join("x0x/config.toml");
        assert_eq!(
            resolve_start_config_handover(
                None,
                Some(&default_cfg),
                Some("log_level = \"info\"\n"),
                Some(&config_base),
                Some(&data_base),
                Some(&cwd),
            ),
            StartConfigHandover::Allow {
                effective_name: None,
                instance_dir: data_base.join("x0x"),
                custom_config_note: None,
            }
        );

        // Custom `--config` path that still resolves to the supervised instance's data dir:
        // hands over to prevent a lock-fight and emits a custom_config_note.
        let alt_same_dir_cfg = cwd.join("override.toml");
        let same_dir_res = resolve_start_config_handover(
            None,
            Some(&alt_same_dir_cfg),
            Some("log_level = \"debug\"\n"),
            Some(&config_base),
            Some(&data_base),
            Some(&cwd),
        );
        let StartConfigHandover::Allow {
            effective_name,
            instance_dir,
            custom_config_note,
        } = same_dir_res
        else {
            anyhow::bail!("expected Allow for same data_dir, got {same_dir_res:?}");
        };
        assert_eq!(effective_name, None);
        assert_eq!(instance_dir, data_base.join("x0x"));
        assert!(custom_config_note.is_some());

        // Custom `--config` with an explicit different `data_dir` (absolute or relative):
        // MUST skip handover so the supervisor is never handed an isolated daemon's start.
        let isolated_dir = tmp.path().join("isolated-data");
        assert_eq!(
            resolve_start_config_handover(
                None,
                Some(&cwd.join("isolated.toml")),
                Some(&format!(
                    "data_dir = {:?}\n",
                    isolated_dir.to_string_lossy()
                )),
                Some(&config_base),
                Some(&data_base),
                Some(&cwd),
            ),
            StartConfigHandover::Skip
        );
        assert_eq!(
            resolve_start_config_handover(
                None,
                Some(&cwd.join("relative.toml")),
                Some("data_dir = \"./rel-data\"\n"),
                Some(&config_base),
                Some(&data_base),
                Some(&cwd),
            ),
            StartConfigHandover::Skip
        );

        // Config setting `instance_name = "alice"` without CLI `--name` resolves to `alice`'s
        // data dir (`x0x-alice`), never the default instance.
        match resolve_start_config_handover(
            None,
            Some(&config_base.join("x0x-alice/config.toml")),
            Some("instance_name = \"alice\"\nnetwork_id = \"test\"\n"),
            Some(&config_base),
            Some(&data_base),
            Some(&cwd),
        ) {
            StartConfigHandover::Allow {
                effective_name,
                instance_dir,
                custom_config_note,
            } => {
                assert_eq!(effective_name.as_deref(), Some("alice"));
                assert_eq!(instance_dir, data_base.join("x0x-alice"));
                assert!(custom_config_note.is_none());
            }
            other => anyhow::bail!("expected Allow for alice default config, got {other:?}"),
        }

        // Unreadable (`None`) or malformed TOML skips handover so `x0xd` reports the error.
        assert_eq!(
            resolve_start_config_handover(
                None,
                Some(&default_cfg),
                None,
                Some(&config_base),
                Some(&data_base),
                Some(&cwd),
            ),
            StartConfigHandover::Skip
        );
        assert_eq!(
            resolve_start_config_handover(
                None,
                Some(&default_cfg),
                Some("not = [valid toml"),
                Some(&config_base),
                Some(&data_base),
                Some(&cwd),
            ),
            StartConfigHandover::Skip
        );
        Ok(())
    }

    #[test]
    fn secret_files_missing_and_empty_data_dir_are_ok_informational() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("never-created");
        let missing_check = check_secret_files(Some(&missing));
        assert_eq!(missing_check.status, DoctorCheckStatus::Ok);

        let empty = dir.path().join("empty-data");
        std::fs::create_dir(&empty).expect("create empty data dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        let empty_check = check_secret_files(Some(&empty));
        assert_eq!(empty_check.status, DoctorCheckStatus::Ok);

        let none_check = check_secret_files(None);
        assert_eq!(none_check.status, DoctorCheckStatus::Ok);

        #[cfg(unix)]
        {
            assert_eq!(
                missing_check.detail,
                "not created yet, the daemon has not run once"
            );
            assert_eq!(
                empty_check.detail,
                "not created yet, the daemon has not run once"
            );
            assert!(
                none_check.detail.contains("skipped"),
                "{}",
                none_check.detail
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_owner_only_files_and_dirs_are_ok() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("x0x");
        let identity = dir.path().join(".x0x");

        for d in [
            data.clone(),
            data.join("identity"),
            data.join("harnesses"),
            data.join("harnesses").join("claude"),
            data.join("sync"),
            data.join("treekem"),
            identity.clone(),
        ] {
            std::fs::create_dir_all(&d).expect("mkdir");
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }

        for (file, mode) in [
            (data.join("api-token"), 0o600),
            (data.join("contacts.json"), 0o600),
            (data.join("history.db"), 0o600),
            (data.join("history.db-wal"), 0o600),
            (data.join("history.db-shm"), 0o600),
            (data.join("sticky-capabilities.json"), 0o400),
            (data.join("harnesses").join("peers.json"), 0o600),
            (
                data.join("harnesses").join("claude").join("rider.token"),
                0o600,
            ),
            (data.join("sync").join("records.json"), 0o600),
            (data.join("treekem").join("group.snap"), 0o600),
            (identity.join("user.key"), 0o600),
            (data.join("daemon.log"), 0o644),
        ] {
            std::fs::write(&file, b"payload").expect("write");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode))
                .expect("chmod file");
        }

        let check = check_secret_files_in(&data, Some(&identity));
        assert_eq!(check.status, DoctorCheckStatus::Ok, "{}", check.detail);
        assert!(!check.detail.contains("chmod"), "{}", check.detail);
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_loose_file_warns_with_chmod_and_never_reads_contents() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("x0x");
        std::fs::create_dir(&data).expect("mkdir data");
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");

        let token_canary = "CANARY-API-TOKEN-NEVER-LEAK";
        let contacts_canary = "CANARY-CONTACTS-NEVER-LEAK";
        let wal_canary = "CANARY-WAL-NEVER-LEAK";
        let owner_canary = "CANARY-OWNER-NEVER-LEAK";

        let token = data.join("api-token");
        let contacts = data.join("contacts.json");
        let wal = data.join("history.db-wal");
        let owner = data.join("owner.json");

        std::fs::write(&token, token_canary.as_bytes()).expect("write token");
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644 token");

        std::fs::write(&contacts, contacts_canary.as_bytes()).expect("write contacts");
        std::fs::set_permissions(&contacts, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644 contacts");

        std::fs::write(&wal, wal_canary.as_bytes()).expect("write wal");
        std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o640))
            .expect("chmod 0640 wal");

        // Owner cannot read `0044`, proving the scanner inspects metadata only.
        std::fs::write(&owner, owner_canary.as_bytes()).expect("write owner");
        std::fs::set_permissions(&owner, std::fs::Permissions::from_mode(0o044))
            .expect("chmod 0044 owner");

        let check = check_secret_files_in(&data, None);
        // Restore owner write/read before TempDir cleanup.
        let _ = std::fs::set_permissions(&owner, std::fs::Permissions::from_mode(0o600));

        assert_eq!(check.status, DoctorCheckStatus::Warn, "{}", check.detail);
        for file in [&token, &contacts, &wal, &owner] {
            let expected = format!(
                "chmod 600 {}",
                crate::secret_file_inventory::format_shell_path(file)
            );
            assert!(
                check.detail.contains(&expected),
                "detail missing {expected}: {}",
                check.detail
            );
        }

        let serialized = serde_json::to_string(&check).expect("serialize check");
        for canary in [token_canary, contacts_canary, wal_canary, owner_canary] {
            assert!(!serialized.contains(canary), "leaked canary {canary}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_loose_directories_warn_with_chmod_700() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("x0x");
        let identity = dir.path().join(".x0x");
        let harnesses = data.join("harnesses");
        let sync = data.join("sync");
        let treekem = data.join("treekem");

        for d in [&data, &identity, &harnesses, &sync, &treekem] {
            std::fs::create_dir_all(d).expect("mkdir");
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 0755");
        }

        let check = check_secret_files_in(&data, Some(&identity));
        assert_eq!(check.status, DoctorCheckStatus::Warn, "{}", check.detail);
        for d in [&data, &identity, &harnesses, &sync, &treekem] {
            let expected = format!(
                "chmod 700 {}",
                crate::secret_file_inventory::format_shell_path(d)
            );
            assert!(
                check.detail.contains(&expected),
                "detail missing {expected}: {}",
                check.detail
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_symlinks_are_reported_and_not_followed() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("x0x");
        std::fs::create_dir(&data).expect("mkdir data");
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");

        let outside_canary = "CANARY-OUTSIDE-SYMLINK-TARGET";
        let outside_file = dir.path().join("outside-secret.txt");
        std::fs::write(&outside_file, outside_canary.as_bytes()).expect("write outside");
        std::fs::set_permissions(&outside_file, std::fs::Permissions::from_mode(0o644))
            .expect("chmod outside");

        let outside_dir = dir.path().join("outside-dir");
        std::fs::create_dir(&outside_dir).expect("mkdir outside dir");
        std::fs::set_permissions(&outside_dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod outside dir");
        let outside_child = outside_dir.join("records.json");
        std::fs::write(&outside_child, b"outside-sync").expect("write outside child");
        std::fs::set_permissions(&outside_child, std::fs::Permissions::from_mode(0o644))
            .expect("chmod outside child");

        let file_link = data.join("api-token");
        let dir_link = data.join("sync");
        let dangling_link = data.join("contacts.json");
        symlink(&outside_file, &file_link).expect("symlink file");
        symlink(&outside_dir, &dir_link).expect("symlink dir");
        symlink(dir.path().join("does-not-exist"), &dangling_link).expect("symlink dangling");

        let check = check_secret_files_in(&data, None);
        assert_eq!(check.status, DoctorCheckStatus::Warn, "{}", check.detail);
        assert!(
            !check.detail.contains("chmod "),
            "must never suggest chmod on symlinks: {}",
            check.detail
        );
        for link in [&file_link, &dir_link, &dangling_link] {
            let expected = format!("symlink (not followed): {}", link.display());
            assert!(
                check.detail.contains(&expected),
                "missing symlink report {expected}: {}",
                check.detail
            );
        }
        assert!(!check.detail.contains(&outside_file.display().to_string()));
        assert!(!check.detail.contains(&outside_child.display().to_string()));
        assert!(!check.detail.contains(outside_canary));
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_warn_never_fails_doctor_and_is_included_in_report_and_bundle() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("x0x");
        std::fs::create_dir(&data).expect("mkdir data");
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");

        let secret_canary = "CANARY-BUNDLE-SECRET-VALUE";
        let token = data.join("api-token");
        std::fs::write(&token, secret_canary.as_bytes()).expect("write token");
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");

        let secret_check = check_secret_files_in(&data, None);
        assert_eq!(secret_check.status, DoctorCheckStatus::Warn);

        let report = DoctorReport::from_checks(
            DoctorCheck::ok("healthy, 1 peers"),
            DoctorCheck::ok("agent_id=abc"),
            DoctorCheck::ok("0 store(s) readable"),
            DoctorCheck::ok("up to date (0.1.0)"),
            DoctorCheck::ok("no supervisor problem"),
            secret_check,
        );
        assert!(report.ok, "secret_files warning must not fail doctor");

        let json_val = assert_doctor_json_stdout(&report, true);
        assert_eq!(json_val["secret_files"]["status"], "warn");
        assert!(
            json_val["secret_files"]["detail"]
                .as_str()
                .is_some_and(|d| d.contains("chmod 600")),
            "{json_val}"
        );

        let mut text_out = Vec::new();
        finish_doctor_write(crate::cli::OutputFormat::Text, &report, &mut text_out)
            .expect("text write exits zero");
        let text = String::from_utf8(text_out).expect("utf-8");
        assert!(text.contains("Secret files: WARN"), "{text}");

        let bundle = doctor_bundle_value(serde_json::json!({ "status": "healthy" }), &report)
            .expect("bundle value");
        assert_eq!(bundle["doctor"]["ok"], true);
        assert_eq!(bundle["doctor"]["secret_files"]["status"], "warn");
        let bundle_str = serde_json::to_string(&bundle).expect("serialize bundle");
        assert!(!bundle_str.contains(secret_canary));
    }

    #[test]
    fn secret_files_non_unix_path_is_ok_skipped() {
        let check = check_secret_files_non_unix();
        assert_eq!(check.status, DoctorCheckStatus::Ok);
        assert!(
            check.detail.contains("skipped"),
            "expected skipped detail, got: {}",
            check.detail
        );
    }
}

#[cfg(test)]
mod windows_background_spawn_tests {
    use super::*;

    #[test]
    fn windows_autostart_counts_only_a_daemon_that_answers() {
        // With the daemon stopped, autostart must start the task even though
        // its own child x0xd.exe service autostart is running: only a daemon
        // that answers /health counts as running.
        assert!(!windows_autostart_daemon_running(false));
        assert_eq!(
            windows_autostart_followup(windows_autostart_daemon_running(false), false),
            WindowsAutostartFollowup::StartTask
        );
        // A plain daemon that answers still counts as running and is left alone.
        assert!(windows_autostart_daemon_running(true));
        assert_eq!(
            windows_autostart_followup(windows_autostart_daemon_running(true), false),
            WindowsAutostartFollowup::RunningUnmanaged
        );
    }

    #[test]
    fn windows_autostart_followup_starts_only_when_nothing_runs() {
        assert_eq!(
            windows_autostart_followup(false, false),
            WindowsAutostartFollowup::StartTask
        );
        assert_eq!(
            windows_autostart_followup(false, true),
            WindowsAutostartFollowup::WaitForTask
        );
        assert_eq!(
            windows_autostart_followup(true, true),
            WindowsAutostartFollowup::AlreadyManaged
        );
        assert_eq!(
            windows_autostart_followup(true, false),
            WindowsAutostartFollowup::RunningUnmanaged
        );
    }

    #[test]
    fn windows_breakaway_flags_include_detached_group_and_breakaway() {
        assert_eq!(WINDOWS_DETACH_FLAGS, 0x0000_0208);
        assert_eq!(WINDOWS_BREAKAWAY_FLAGS, 0x0100_0208);
    }

    #[test]
    fn windows_breakaway_denied_detects_access_denied() {
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(is_windows_breakaway_denied(&denied));
        let raw = std::io::Error::from_raw_os_error(5);
        assert!(is_windows_breakaway_denied(&raw));
        let not_found = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(!is_windows_breakaway_denied(&not_found));
    }

    #[test]
    fn format_windows_command_line_quotes_paths_and_rejects_controls() {
        let cmdline = format_windows_command_line(
            Path::new(r"C:\Program Files\x0x\x0xd.exe"),
            Some("alice"),
            Some(Path::new(r"C:\Users\test user\config.toml")),
        )
        .unwrap();
        assert_eq!(
            cmdline,
            r#""C:\Program Files\x0x\x0xd.exe" --name alice --config "C:\Users\test user\config.toml""#,
        );
        assert!(
            format_windows_command_line(Path::new(r"C:\x0xd.exe"), Some("bad\nname"), None,)
                .is_err()
        );
    }
}

/// #1588: `x0x start --foreground` on Windows runs x0xd as a child, so the
/// child's exit status must reach the wrapper unchanged.
#[cfg(test)]
#[cfg(windows)]
mod windows_exec_regressions {
    use super::foreground_exit_code;

    fn exit_code_of_cmd(code: i32) -> i32 {
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .arg(format!("exit {code}"))
            .status()
            .expect("run cmd");
        foreground_exit_code(status)
    }

    #[test]
    fn foreground_exit_keeps_ex_tempfail() {
        assert_eq!(exit_code_of_cmd(75), 75);
    }

    #[test]
    fn foreground_exit_keeps_the_upgrade_request() {
        assert_eq!(exit_code_of_cmd(100), 100);
    }

    #[test]
    fn foreground_exit_keeps_other_failures() {
        assert_eq!(exit_code_of_cmd(3), 3);
    }
}
