//! Supervisor state check for `x0x doctor` (#2696, macOS #2367).

use std::path::Path;
#[cfg(any(test, target_os = "macos"))]
use std::path::PathBuf;
#[cfg(all(unix, any(test, target_os = "linux", target_os = "macos")))]
use std::time::Duration;

#[cfg(any(test, target_os = "linux"))]
use crate::cli::commands::purge::{
    daemon_name_argument, program_basename, systemd_directive, systemd_environment_words,
    systemd_service_lines, systemd_unquote,
};
#[cfg(any(test, target_os = "macos"))]
use crate::cli::commands::purge::{wrapper_x0xd_instance, AUTOSTART_LAUNCHD_LABEL};
#[cfg(target_os = "linux")]
use crate::lifecycle::service::instance_of_data_dir;
use crate::lifecycle::service::DoctorCheck;

#[cfg(all(unix, any(test, target_os = "linux")))]
pub(crate) const SYSTEMCTL_OUTPUT_CAP: usize = 16 * 1024;

/// Inspect the host service supervisor for the target `x0xd` instance.
/// Never returns `Fail` so supervisor warnings preserve exit code `0`.
pub(crate) fn supervisor_check(instance_dir: Option<&Path>) -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        probe_linux_supervisor(instance_dir)
    }
    #[cfg(target_os = "macos")]
    {
        probe_macos_supervisor(instance_dir)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = instance_dir;
        DoctorCheck::ok_with(
            "not checked on this platform",
            serde_json::json!({ "checked": false, "platform": std::env::consts::OS }),
        )
    }
}

/// Async wrapper around [`supervisor_check`] that offloads the bounded
/// `systemctl` probe onto Tokio's blocking pool so async worker threads are
/// never stalled if `systemd --user` or D-Bus is slow or wedged.
pub(crate) async fn supervisor_check_async(instance_dir: Option<&Path>) -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        let dir = instance_dir.map(Path::to_path_buf);
        tokio::task::spawn_blocking(move || probe_linux_supervisor(dir.as_deref()))
            .await
            .unwrap_or_else(|_| skipped_no_unit())
    }
    #[cfg(target_os = "macos")]
    {
        let dir = instance_dir.map(Path::to_path_buf);
        tokio::task::spawn_blocking(move || probe_macos_supervisor(dir.as_deref()))
            .await
            .unwrap_or_else(|_| {
                DoctorCheck::ok_with(
                    "skipped: could not read the launchd state of the x0xd LaunchAgent",
                    serde_json::json!({ "checked": false, "platform": "macos" }),
                )
            })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        supervisor_check(instance_dir)
    }
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct SystemdUnitStatus {
    pub(crate) active_state: String,
    pub(crate) sub_state: String,
    pub(crate) n_restarts: u64,
    pub(crate) main_pid: u32,
    pub(crate) unit_file_state: String,
}

/// Parse key-value lines emitted by `systemctl --user show x0xd -p ...`.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn parse_systemd_show(output: &str) -> SystemdUnitStatus {
    let mut s = SystemdUnitStatus::default();
    for line in output.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "ActiveState" => s.active_state = v.to_string(),
            "SubState" => s.sub_state = v.to_string(),
            "NRestarts" => s.n_restarts = v.parse().unwrap_or(0),
            "MainPID" => s.main_pid = v.parse().unwrap_or(0),
            "UnitFileState" => s.unit_file_state = v.to_string(),
            _ => {}
        }
    }
    s
}

#[cfg(any(test, target_os = "linux"))]
fn skipped_no_unit() -> DoctorCheck {
    DoctorCheck::ok_with(
        "skipped: no x0xd systemd user unit",
        serde_json::json!({ "checked": false }),
    )
}

/// Extract `--name` from the first `ExecStart=` invoking `x0xd`.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn systemd_unit_instance(unit: &str) -> Option<Option<String>> {
    systemd_service_lines(unit).into_iter().find_map(|line| {
        let ("ExecStart", value) = systemd_directive(&line)? else {
            return None;
        };
        let tokens: Vec<String> = systemd_environment_words(value)
            .into_iter()
            .map(systemd_unquote)
            .collect();
        let idx = tokens.iter().position(|t| program_basename(t) == "x0xd")?;
        Some(daemon_name_argument(&tokens[idx + 1..]))
    })
}

/// Evaluate parsed `systemctl --user show` state alongside any live `x0xd`
/// `instance.lock` holder PID. Always returns `ok` or `warn` (never `fail`).
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn evaluate_systemd_supervisor(
    s: &SystemdUnitStatus,
    lock_pid: Option<u32>,
) -> DoctorCheck {
    let absent = s.unit_file_state.is_empty()
        && matches!(s.active_state.as_str(), "" | "inactive")
        && matches!(s.sub_state.as_str(), "" | "dead")
        && s.n_restarts == 0
        && s.main_pid == 0;
    if absent {
        return skipped_no_unit();
    }
    let disabled = matches!(
        s.unit_file_state.as_str(),
        "disabled" | "masked" | "masked-runtime"
    );
    let actively_looping = s.active_state == "activating" || s.sub_state == "auto-restart";
    if disabled && !actively_looping {
        return DoctorCheck::ok_with(
            "skipped: no x0xd systemd user unit (unit disabled)",
            serde_json::json!({ "checked": false, "unit_file_state": s.unit_file_state }),
        );
    }

    let mut evidence = serde_json::json!({
        "checked": true, "active_state": s.active_state, "sub_state": s.sub_state,
        "n_restarts": s.n_restarts, "main_pid": s.main_pid, "unit_file_state": s.unit_file_state,
    });
    if let (Some(pid), Some(map)) = (lock_pid, evidence.as_object_mut()) {
        map.insert("lock_holder_pid".into(), serde_json::json!(pid));
    }

    let stably_running = s.active_state == "active" && s.sub_state == "running";
    let enabled = matches!(
        s.unit_file_state.as_str(),
        "enabled" | "enabled-runtime" | "static" | "linked" | "linked-runtime"
    );
    let other_pid = lock_pid.filter(|&pid| pid != s.main_pid);
    if disabled && actively_looping {
        let detail = match other_pid {
            Some(pid) => format!(
                "x0xd.service is {} but still crash-looping ({}/{}, NRestarts={}); \
                 data-dir lock is held by another x0xd (pid {pid}). Fix: systemctl --user stop x0xd",
                s.unit_file_state, s.active_state, s.sub_state, s.n_restarts
            ),
            None => format!(
                "x0xd.service is {} but still restarting ({}/{}, NRestarts={}). \
                 Fix: systemctl --user stop x0xd",
                s.unit_file_state, s.active_state, s.sub_state, s.n_restarts
            ),
        };
        return DoctorCheck::warn(detail, Some(evidence));
    }
    let failed = s.active_state == "failed";
    let looping = s.sub_state == "auto-restart"
        || s.active_state == "activating"
        || (s.n_restarts > 0 && !stably_running);

    if failed || looping {
        let state = match (failed, other_pid) {
            (true, _) => format!(
                "failed (SubState={}, NRestarts={})",
                s.sub_state, s.n_restarts
            ),
            (false, Some(_)) => format!(
                "crash-looping ({}/{}, NRestarts={})",
                s.active_state, s.sub_state, s.n_restarts
            ),
            (false, None) => format!(
                "restarting ({}/{}, NRestarts={})",
                s.active_state, s.sub_state, s.n_restarts
            ),
        };
        let detail = match other_pid {
            Some(pid) => format!(
                "x0xd.service is {state}; data-dir lock is held by another x0xd (pid {pid}). \
                 Fix: x0x stop && systemctl --user reset-failed x0xd && systemctl --user start x0xd"
            ),
            None if failed => format!(
                "x0xd.service is {state}. Fix: journalctl --user -u x0xd -n 50 && \
                 systemctl --user reset-failed x0xd && systemctl --user start x0xd"
            ),
            None => format!(
                "x0xd.service is {state}. Fix: journalctl --user -u x0xd -n 50 && systemctl --user restart x0xd"
            ),
        };
        return DoctorCheck::warn(detail, Some(evidence));
    }

    if enabled {
        if let Some(pid) = other_pid {
            return DoctorCheck::warn(
                format!(
                    "x0xd.service is {} ({}/{}, MainPID={}), but running x0xd (pid {pid}) \
                     is not the unit's MainPID. Fix: x0x stop && systemctl --user start x0xd",
                    s.unit_file_state, s.active_state, s.sub_state, s.main_pid
                ),
                Some(evidence),
            );
        }
    }

    let detail = if stably_running {
        format!(
            "supervised by systemd (MainPID={}, NRestarts={})",
            s.main_pid, s.n_restarts
        )
    } else {
        format!(
            "x0xd.service is {}/{} (UnitFileState={})",
            s.active_state, s.sub_state, s.unit_file_state
        )
    };
    DoctorCheck::ok_with(detail, evidence)
}

/// Spawn `cmd` with null stdin/stderr and piped stdout, collecting stdout
/// within `bound` and `cap` bytes via `collect_child_output_bounded`.
/// Kills and reaps the child on timeout or cap overflow and returns `None`
/// on any failure so callers degrade cleanly without hanging or panicking.
#[cfg(all(unix, any(test, target_os = "linux")))]
pub(crate) fn run_command_bounded(
    mut cmd: std::process::Command,
    bound: Duration,
    cap: usize,
) -> Option<String> {
    let child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    crate::upgrade::restart::collect_child_output_bounded(child, bound, cap)
        .ok()
        .flatten()
}

#[cfg(all(unix, any(test, target_os = "linux")))]
fn probe_systemd_with_command(
    cmd: std::process::Command,
    bound: Duration,
    cap: usize,
    lock_pid: Option<u32>,
) -> DoctorCheck {
    let Some(stdout) = run_command_bounded(cmd, bound, cap) else {
        return skipped_no_unit();
    };
    evaluate_systemd_supervisor(&parse_systemd_show(&stdout), lock_pid)
}

#[cfg(target_os = "linux")]
fn probe_linux_supervisor(instance_dir: Option<&Path>) -> DoctorCheck {
    let Some(dir) = instance_dir else {
        return skipped_no_unit();
    };
    if let Some(unit_instance) = unit_instance_mismatch(dir) {
        return DoctorCheck::ok_with(
            "skipped: no x0xd systemd user unit (targets another instance)",
            serde_json::json!({ "checked": false, "unit_instance": unit_instance }),
        );
    }
    let show_args =
        "--user show x0xd -p ActiveState -p SubState -p NRestarts -p MainPID -p UnitFileState";
    let mut cmd = std::process::Command::new("systemctl");
    cmd.args(show_args.split(' '));
    probe_systemd_with_command(
        cmd,
        crate::lifecycle::service::DOCTOR_HEALTH_TIMEOUT,
        SYSTEMCTL_OUTPUT_CAP,
        read_live_lock_holder_pid(dir),
    )
}

#[cfg(target_os = "linux")]
fn unit_instance_mismatch(instance_dir: &Path) -> Option<Option<String>> {
    let want = instance_of_data_dir(instance_dir.file_name()?.to_str()?)?;
    let unit_text =
        std::fs::read_to_string(dirs::config_dir()?.join("systemd/user/x0xd.service")).ok()?;
    let unit_instance = systemd_unit_instance(&unit_text)?;
    (unit_instance.as_deref() != want).then_some(unit_instance)
}

#[cfg(target_os = "linux")]
pub(crate) fn pid_is_live_x0xd(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        if stat
            .rfind(')')
            .and_then(|idx| stat.get(idx + 1..))
            .is_some_and(|rest| rest.trim_start().starts_with('Z'))
        {
            return false;
        }
    }
    if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        let text = exe.to_string_lossy();
        let clean = text.strip_suffix(" (deleted)").unwrap_or(&text);
        if Path::new(clean).file_name() == Some(std::ffi::OsStr::new("x0xd")) {
            return true;
        }
    }
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .is_some_and(|comm| comm.trim() == "x0xd")
}

#[cfg(target_os = "linux")]
pub(crate) fn read_live_lock_holder_pid(instance_dir: &Path) -> Option<u32> {
    let pid: u32 = std::fs::read_to_string(instance_dir.join("instance.lock"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    pid_is_live_x0xd(pid).then_some(pid)
}

// ---------------------------------------------------------------------------
// macOS launchd LaunchAgent supervisor check (#2367)
// ---------------------------------------------------------------------------

/// One launchd job file in `~/Library/LaunchAgents` that manages `x0xd` for
/// the instance under diagnosis: the `x0x autostart` job
/// (`com.saorsalabs.x0xd`), a legacy job such as `com.saorsa.x0xd`, or a
/// hand-written wrapper job.
#[cfg(any(test, target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchdPlistJob {
    pub(crate) label: String,
    pub(crate) path: PathBuf,
}

/// Loaded state of one launchd job, read from `launchctl print`.
#[cfg(any(test, target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LaunchdJobState {
    /// Not loaded in the `gui/<uid>` or `user/<uid>` domain.
    NotLoaded,
    /// Loaded. `pid` is the job's running process (`None` while launchd is
    /// not running it); for a job that runs `x0xd` through a wrapper or the
    /// stable launcher, that process is the wrapper or launcher.
    Loaded { pid: Option<u32>, state: String },
    /// `launchctl` could not be run, timed out, or printed something that is
    /// neither a job dump nor a "could not find service" error.
    Unknown,
}

/// The live `x0xd` of the instance, from `instance.lock`.
#[cfg(any(test, target_os = "macos"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LiveDaemon {
    pub(crate) pid: u32,
    /// Parent PID, when it could be read. A daemon started by the stable
    /// launcher or a wrapper script is that job's child.
    pub(crate) ppid: Option<u32>,
}

/// Whether a launchd job file (its label and parsed contents) manages
/// `x0xd` for instance `want` (`None` is the default instance). Mirrors the
/// `x0x autostart` conflict detection: a job that runs `x0xd` (directly or
/// through the launcher) belongs to the instance its `--name` selects; a
/// wrapper job belongs to the instance named in its arguments; otherwise
/// the label decides, which also covers legacy guard-script jobs such as
/// `com.saorsa.x0xd` and job files that cannot be parsed.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn launchd_plist_manages_instance(
    label: &str,
    job: Option<&serde_json::Value>,
    want: Option<&str>,
) -> bool {
    use crate::lifecycle::service::{label_matches_x0xd_instance, launchd_job_instance};
    if let Some(job) = job {
        if let Some(instance) = launchd_job_instance(job) {
            return instance.as_deref() == want;
        }
        if let Some(instance) = wrapper_x0xd_instance(job) {
            return instance.as_deref() == want;
        }
    }
    label_matches_x0xd_instance(label, want)
}

/// Whether `launchctl print <domain>/<uid>/<label>` failed because the domain
/// itself does not exist, as `gui/<uid>` does not without a GUI login.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn launchctl_domain_missing(output: &str, success: bool) -> bool {
    !success && output.contains("Could not find domain")
}

/// The value of a top-level `key` (written `"name = "`) in a `launchctl print`
/// job dump. Top-level keys are indented by exactly one tab; nested blocks
/// (coalitions, endpoints) are indented further.
#[cfg(any(test, target_os = "macos"))]
fn launchctl_print_value<'a>(output: &'a str, key: &str) -> Option<&'a str> {
    output.lines().find_map(|line| {
        let rest = line.strip_prefix('\t')?;
        if rest.starts_with(['\t', ' ']) {
            return None;
        }
        rest.strip_prefix(key).map(str::trim)
    })
}

/// The loaded job's `ExitTimeOut` from `launchctl print`: how long launchd
/// waits after SIGTERM before it sends SIGKILL.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn parse_launchctl_exit_timeout(output: &str) -> Option<std::time::Duration> {
    launchctl_print_value(output, "exit timeout = ")?
        .parse()
        .ok()
        .map(std::time::Duration::from_secs)
}

/// Classify combined `launchctl print <domain>/<uid>/<label>` output
/// (stdout and stderr together) and whether `launchctl` exited `0`.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn parse_launchctl_print(output: &str, success: bool) -> LaunchdJobState {
    if !success {
        // A domain that does not exist (for example `gui/<uid>` in an SSH
        // session) cannot hold the job either.
        return if output.contains("Could not find service")
            || launchctl_domain_missing(output, success)
        {
            LaunchdJobState::NotLoaded
        } else {
            LaunchdJobState::Unknown
        };
    }
    let Some(state) = launchctl_print_value(output, "state = ") else {
        return LaunchdJobState::Unknown;
    };
    let pid = launchctl_print_value(output, "pid = ")
        .and_then(|pid| pid.parse::<u32>().ok())
        .filter(|&pid| pid != 0);
    LaunchdJobState::Loaded {
        pid,
        state: state.to_string(),
    }
}

/// Whether loaded job process `job_pid` is the live daemon or its parent.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn job_runs_daemon(job_pid: Option<u32>, daemon: LiveDaemon) -> bool {
    job_pid.is_some_and(|pid| pid == daemon.pid || daemon.ppid == Some(pid))
}

#[cfg(any(test, target_os = "macos"))]
fn launchd_bootstrap_hint(job: &LaunchdPlistJob, x0x: &str) -> String {
    if job.label == AUTOSTART_LAUNCHD_LABEL {
        format!("{x0x} autostart")
    } else {
        format!("launchctl bootstrap gui/$(id -u) {}", job.path.display())
    }
}

/// Jobs paired with their states, the `x0x autostart` job first, so the
/// suggested fix names the standard job when several are installed.
#[cfg(any(test, target_os = "macos"))]
fn fix_order<'a>(
    jobs: &'a [LaunchdPlistJob],
    states: &'a [LaunchdJobState],
) -> Vec<(&'a LaunchdPlistJob, &'a LaunchdJobState)> {
    let mut pairs: Vec<_> = jobs.iter().zip(states).collect();
    pairs.sort_by_key(|(job, _)| job.label != AUTOSTART_LAUNCHD_LABEL);
    pairs
}

/// Evaluate the macOS supervisor state of one instance from the launchd
/// job files on disk that manage it, each job's loaded state (same order),
/// and the live daemon. `instance` is the instance name (`None` is the
/// default instance). Pure, so every state is unit-testable without
/// touching launchd. Always returns `ok` or `warn` (never `fail`).
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn evaluate_launchd_supervisor(
    jobs: &[LaunchdPlistJob],
    states: &[LaunchdJobState],
    daemon: Option<LiveDaemon>,
    instance: Option<&str>,
) -> DoctorCheck {
    let daemon_json = daemon.map(|d| d.pid);
    if jobs.is_empty() {
        let detail = match daemon {
            Some(d) => format!(
                "no x0xd LaunchAgent installed; x0xd (pid {}) is unsupervised and will not be \
                 restarted if it exits",
                d.pid
            ),
            None => "no x0xd LaunchAgent installed".to_string(),
        };
        return DoctorCheck::ok_with(
            detail,
            serde_json::json!({
                "checked": true, "platform": "macos", "state": "not_installed",
                "daemon_pid": daemon_json,
            }),
        );
    }

    let jobs_json: Vec<serde_json::Value> = jobs
        .iter()
        .enumerate()
        .map(|(i, job)| {
            let (loaded, pid, state) = match states.get(i) {
                Some(LaunchdJobState::NotLoaded) => (serde_json::json!(false), None, None),
                Some(LaunchdJobState::Loaded { pid, state }) => {
                    (serde_json::json!(true), *pid, Some(state.clone()))
                }
                Some(LaunchdJobState::Unknown) | None => (serde_json::Value::Null, None, None),
            };
            serde_json::json!({
                "label": job.label, "path": job.path.display().to_string(),
                "loaded": loaded, "pid": pid, "state": state,
            })
        })
        .collect();
    let evidence = |state: &str| {
        serde_json::json!({
            "checked": true, "platform": "macos", "state": state,
            "daemon_pid": daemon_json, "launchd_jobs": jobs_json,
        })
    };
    let labels = jobs
        .iter()
        .map(|job| job.label.as_str())
        .collect::<Vec<_>>()
        .join(", ");

    if let Some(d) = daemon {
        if let Some((job, pid)) = jobs
            .iter()
            .zip(states)
            .find_map(|(job, state)| match state {
                LaunchdJobState::Loaded { pid, .. } if job_runs_daemon(*pid, d) => {
                    Some((job, *pid))
                }
                _ => None,
            })
        {
            let via = if pid == Some(d.pid) {
                String::new()
            } else {
                format!(", via job process {}", pid.unwrap_or_default())
            };
            return DoctorCheck::ok_with(
                format!(
                    "supervised by launchd (LaunchAgent {}{}, x0xd pid {})",
                    job.label, via, d.pid
                ),
                evidence("supervised"),
            );
        }
    }

    if states.len() < jobs.len() || states.contains(&LaunchdJobState::Unknown) {
        return DoctorCheck::ok_with(
            format!("skipped: could not read the launchd state of x0xd LaunchAgent {labels}"),
            serde_json::json!({
                "checked": false, "platform": "macos", "state": "unknown",
                "daemon_pid": daemon_json, "launchd_jobs": jobs_json,
            }),
        );
    }

    let describe = |job: &LaunchdPlistJob, state: &LaunchdJobState| match state {
        LaunchdJobState::NotLoaded => format!("{} is installed but not loaded", job.label),
        LaunchdJobState::Loaded {
            pid: Some(pid),
            state,
        } => format!(
            "{} is loaded and {state} as pid {pid}, which is not this x0xd",
            job.label
        ),
        LaunchdJobState::Loaded { pid: None, state } => {
            format!("{} is loaded but {state}", job.label)
        }
        LaunchdJobState::Unknown => format!("{} has unknown launchd state", job.label),
    };
    let described = jobs
        .iter()
        .zip(states)
        .map(|(job, state)| describe(job, state))
        .collect::<Vec<_>>()
        .join("; ");
    let x0x = match instance {
        Some(name) => format!("x0x --name {name}"),
        None => "x0x".to_string(),
    };
    let fix = fix_order(jobs, states)
        .into_iter()
        .map(|(job, state)| match (state, daemon) {
            (LaunchdJobState::NotLoaded, Some(_)) => {
                format!("{x0x} stop && {}", launchd_bootstrap_hint(job, &x0x))
            }
            (LaunchdJobState::NotLoaded, None) => launchd_bootstrap_hint(job, &x0x),
            (_, Some(_)) => format!("{x0x} start"),
            (_, None) => format!("launchctl kickstart gui/$(id -u)/{}", job.label),
        })
        .next()
        .unwrap_or_default();

    match daemon {
        Some(d) => DoctorCheck::warn(
            format!(
                "x0xd (pid {}) is running unsupervised while an autostart LaunchAgent is \
                 installed: {described}. Nothing restarts x0xd if it exits. Fix: {fix}",
                d.pid
            ),
            Some(evidence("unsupervised")),
        ),
        None => {
            let any_loaded = states
                .iter()
                .any(|s| matches!(s, LaunchdJobState::Loaded { .. }));
            if any_loaded {
                DoctorCheck::warn(
                    format!(
                        "x0xd is not running and its LaunchAgent is not running it: {described}. \
                         Fix: {fix}"
                    ),
                    Some(evidence("daemon_not_running")),
                )
            } else {
                DoctorCheck::warn(
                    format!(
                        "x0xd is not running and its autostart LaunchAgent is not loaded: \
                         {described}. Nothing starts x0xd at login or restarts it. Fix: {fix}"
                    ),
                    Some(evidence("not_loaded")),
                )
            }
        }
    }
}

/// Plist files larger than this are not x0xd jobs worth parsing.
#[cfg(any(test, target_os = "macos"))]
pub(crate) const LAUNCHD_PLIST_CAP: u64 = 1024 * 1024;

#[cfg(target_os = "macos")]
const LAUNCHCTL_OUTPUT_CAP: usize = 64 * 1024;

/// Bounded wait for one `launchctl print`. The budget covers both domains.
#[cfg(target_os = "macos")]
const LAUNCHCTL_PRINT_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(target_os = "macos")]
fn read_capped(mut pipe: impl std::io::Read, cap: usize) -> Vec<u8> {
    use std::io::Read;
    let mut buf = Vec::new();
    let _ = pipe.by_ref().take(cap as u64 + 1).read_to_end(&mut buf);
    // Drain the rest so a chatty child never blocks on a full pipe.
    let _ = std::io::copy(&mut pipe, &mut std::io::sink());
    buf
}

/// Result of a bounded `launchctl` run: combined stdout and stderr, and the
/// exit code (`None` when a signal ended it).
#[cfg(target_os = "macos")]
pub(crate) struct BoundedLaunchctl {
    pub(crate) text: String,
    pub(crate) success: bool,
    pub(crate) exit_code: Option<i32>,
}

/// Run a read-only `launchctl print` command with a wall-clock bound.
/// `None` when `launchctl` cannot run, times out, or exceeds the output cap.
#[cfg(target_os = "macos")]
pub(crate) fn run_launchctl_print_bounded(cmd: std::process::Command) -> Option<BoundedLaunchctl> {
    run_launchctl_bounded(cmd, LAUNCHCTL_PRINT_TIMEOUT)
}

/// Run a `launchctl` command for at most `timeout`. `None` as for
/// [`run_launchctl_print_bounded`].
#[cfg(target_os = "macos")]
pub(crate) fn run_launchctl_bounded(
    mut cmd: std::process::Command,
    timeout: Duration,
) -> Option<BoundedLaunchctl> {
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let out_reader = std::thread::spawn(move || read_capped(stdout, LAUNCHCTL_OUTPUT_CAP));
    let err_reader = std::thread::spawn(move || read_capped(stderr, LAUNCHCTL_OUTPUT_CAP));
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                // Reap without an unbounded blocking wait.
                let reap_deadline = std::time::Instant::now() + Duration::from_millis(500);
                while matches!(child.try_wait(), Ok(None))
                    && std::time::Instant::now() < reap_deadline
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                return None;
            }
        }
    };
    let mut text = out_reader.join().ok()?;
    text.extend(err_reader.join().ok()?);
    if text.len() > LAUNCHCTL_OUTPUT_CAP {
        return None;
    }
    Some(BoundedLaunchctl {
        text: String::from_utf8_lossy(&text).into_owned(),
        success: status.success(),
        exit_code: status.code(),
    })
}

/// Run read-only `launchctl print <domain>/<uid>/<label>` with a wall-clock
/// bound. `None` when `launchctl` cannot run, times out, or exceeds the
/// output cap.
#[cfg(target_os = "macos")]
fn launchctl_print_bounded(domain: &str, uid: u32, label: &str) -> Option<BoundedLaunchctl> {
    let mut cmd = std::process::Command::new("launchctl");
    cmd.args(["print", &format!("{domain}/{uid}/{label}")]);
    run_launchctl_print_bounded(cmd)
}

#[cfg(target_os = "macos")]
fn launchd_job_state(uid: u32, label: &str) -> LaunchdJobState {
    let mut unknown = false;
    for domain in ["gui", "user"] {
        match launchctl_print_bounded(domain, uid, label) {
            Some(out) => match parse_launchctl_print(&out.text, out.success) {
                LaunchdJobState::NotLoaded => {}
                LaunchdJobState::Unknown => unknown = true,
                loaded => return loaded,
            },
            None => unknown = true,
        }
    }
    if unknown {
        LaunchdJobState::Unknown
    } else {
        LaunchdJobState::NotLoaded
    }
}

/// The launchd jobs in `dir` that manage `x0xd` for instance `want`, sorted
/// by label.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn installed_launchd_jobs_in(
    dir: &Path,
    want: Option<&str>,
    parse_plist: &dyn Fn(&Path) -> Option<serde_json::Value>,
) -> Vec<LaunchdPlistJob> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut jobs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("plist") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > LAUNCHD_PLIST_CAP) {
            continue;
        }
        let job = parse_plist(&path);
        let label = job
            .as_ref()
            .and_then(|job| job.get("Label"))
            .and_then(|label| label.as_str())
            .unwrap_or(stem)
            .to_string();
        if launchd_plist_manages_instance(&label, job.as_ref(), want) {
            jobs.push(LaunchdPlistJob { label, path });
        }
    }
    jobs.sort_by(|a, b| a.label.cmp(&b.label));
    jobs
}

/// The launchd jobs in `~/Library/LaunchAgents` that manage `x0xd` for the
/// instance, sorted by label.
#[cfg(target_os = "macos")]
fn installed_launchd_jobs(want: Option<&str>) -> Vec<LaunchdPlistJob> {
    use crate::cli::commands::purge::read_plist_as_json;
    let Some(dir) = dirs::home_dir().map(|home| home.join("Library/LaunchAgents")) else {
        return Vec::new();
    };
    installed_launchd_jobs_in(&dir, want, &|path| read_plist_as_json(path).ok().flatten())
}

#[cfg(target_os = "macos")]
pub(crate) fn live_daemon_for_pid(pid: u32) -> Option<LiveDaemon> {
    let raw_pid = libc::pid_t::try_from(pid).ok().filter(|&pid| pid > 0)?;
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
    let comm: Vec<u8> = info
        .pbi_comm
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    if comm != b"x0xd" {
        return None;
    }
    Some(LiveDaemon {
        pid,
        ppid: Some(info.pbi_ppid),
    })
}

/// The live `x0xd` recorded in the instance's `instance.lock`, when that
/// process is alive and is `x0xd`.
#[cfg(target_os = "macos")]
pub(crate) fn read_live_daemon(instance_dir: &Path) -> Option<LiveDaemon> {
    let pid: u32 = std::fs::read_to_string(instance_dir.join("instance.lock"))
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    live_daemon_for_pid(pid)
}

/// The instance a doctor's data directory belongs to: `Some(None)` for the
/// default `x0x` instance, `Some(Some(name))` for `x0x-<name>`, and `None`
/// when there is no directory or it is not an x0x instance directory.
///
/// The outer `Option` must stay separate from the instance name:
/// `instance_of_data_dir` returns `Some(None)` for the default instance, so
/// flattening it (for example with `and_then`) would turn the default
/// instance into "unknown" and skip the check (#2367).
#[cfg(any(test, target_os = "macos"))]
fn macos_supervisor_instance(instance_dir: Option<&Path>) -> Option<Option<&str>> {
    let name = instance_dir?.file_name()?.to_str()?;
    crate::lifecycle::service::instance_of_data_dir(name)
}

#[cfg(target_os = "macos")]
fn probe_macos_supervisor(instance_dir: Option<&Path>) -> DoctorCheck {
    let Some(want) = macos_supervisor_instance(instance_dir) else {
        return DoctorCheck::ok_with(
            "skipped: cannot tell which x0xd instance to check",
            serde_json::json!({ "checked": false, "platform": "macos" }),
        );
    };
    let jobs = installed_launchd_jobs(want);
    if jobs.is_empty() {
        return evaluate_launchd_supervisor(
            &[],
            &[],
            instance_dir.and_then(read_live_daemon),
            want,
        );
    }
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    let states: Vec<LaunchdJobState> = jobs
        .iter()
        .map(|job| launchd_job_state(uid, &job.label))
        .collect();
    evaluate_launchd_supervisor(
        &jobs,
        &states,
        instance_dir.and_then(read_live_daemon),
        want,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::service::DoctorCheckStatus::{Ok, Warn};

    fn check(a: &str, sub: &str, r: u64, mp: u32, u: &str, lp: Option<u32>) -> DoctorCheck {
        let raw = format!(
            "ActiveState={a}\nSubState={sub}\nNRestarts={r}\nMainPID={mp}\nUnitFileState={u}\n"
        );
        evaluate_systemd_supervisor(&parse_systemd_show(&raw), lp)
    }

    fn assert_warn(c: DoctorCheck, needles: &[&str]) {
        assert_eq!(c.status, Warn);
        for n in needles {
            assert!(c.detail.contains(n), "missing {n:?} in {:?}", c.detail);
        }
    }

    #[test]
    fn parse_systemd_show_extracts_fields_and_ignores_noise() {
        let s = parse_systemd_show("\nActiveState=active\nSubState=running\nNRestarts=2\nMainPID=4242\nUnitFileState=enabled\nX=1\n");
        assert_eq!(s.active_state, "active");
        assert_eq!(s.sub_state, "running");
        assert_eq!(
            (s.n_restarts, s.main_pid, s.unit_file_state.as_str()),
            (2, 4242, "enabled")
        );
        assert_eq!(
            parse_systemd_show("NRestarts=x\nMainPID=y\nbad\n"),
            SystemdUnitStatus::default()
        );
    }

    #[test]
    fn healthy_and_restarted_units_are_ok() {
        let c1 = check("active", "running", 0, 5128, "enabled", Some(5128));
        assert!(c1.status == Ok && c1.detail.contains("MainPID=5128"));
        let c2 = check("active", "running", 3, 5128, "enabled", Some(5128));
        assert!(c2.status == Ok && c2.detail.contains("NRestarts=3"));
    }

    #[test]
    fn missing_empty_and_disabled_units_skip_ok() {
        for c in [
            check("inactive", "dead", 0, 0, "", Some(9)),
            evaluate_systemd_supervisor(&parse_systemd_show(""), None),
            check("inactive", "dead", 0, 0, "disabled", Some(9)),
        ] {
            assert!(c.status == Ok && c.detail.starts_with("skipped: no x0xd systemd user unit"));
        }
    }

    #[test]
    fn failed_unit_with_lock_holder_warns_with_cause_and_fix() {
        assert_warn(
            check("failed", "failed", 5, 0, "enabled", Some(5198)),
            &["pid 5198", "reset-failed x0xd"],
        );
    }

    #[test]
    fn failed_unit_without_lock_holder_warns_with_journalctl_fix() {
        assert_warn(
            check("failed", "start-limit-hit", 5, 0, "enabled", None),
            &["journalctl --user -u x0xd", "reset-failed"],
        );
    }

    #[test]
    fn auto_restart_loop_with_lock_holder_warns() {
        assert_warn(
            check("activating", "auto-restart", 4, 0, "enabled", Some(6001)),
            &["crash-looping", "pid 6001", "x0x stop"],
        );
    }

    #[test]
    fn nonzero_restarts_while_inactive_warns() {
        assert_warn(
            check("inactive", "dead", 2, 0, "enabled", None),
            &["restarting", "NRestarts=2"],
        );
    }

    #[test]
    fn enabled_stopped_unit_with_unsupervised_daemon_warns() {
        assert_warn(
            check("inactive", "dead", 0, 0, "enabled", Some(5198)),
            &["pid 5198", "not the unit's MainPID"],
        );
    }

    #[test]
    fn enabled_active_unit_with_mismatched_main_pid_warns() {
        assert_warn(
            check("active", "running", 0, 4100, "enabled", Some(5198)),
            &["MainPID=4100", "pid 5198"],
        );
    }

    #[test]
    fn systemd_unit_instance_parses_default_named_and_unrelated() {
        assert_eq!(
            systemd_unit_instance("[Service]\nExecStart=/usr/local/bin/x0xd\n"),
            Some(None)
        );
        assert_eq!(
            systemd_unit_instance(
                "[Service]\nExecStart=\"/opt/x0x tools/x0xd\" \"--name\" \"alice\"\n"
            ),
            Some(Some("alice".into()))
        );
        assert_eq!(
            systemd_unit_instance("[Service]\nExecStart=/usr/bin/sleep 60\n"),
            None
        );
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn non_linux_supervisor_check_reports_not_checked_explicitly() {
        let c = supervisor_check(None);
        assert!(c.status == Ok && c.detail == "not checked on this platform");
        assert_eq!(
            c.evidence,
            Some(serde_json::json!({ "checked": false, "platform": std::env::consts::OS }))
        );
    }

    #[test]
    fn masked_units_skip_ok() {
        for state in ["masked", "masked-runtime"] {
            let c = check("inactive", "dead", 0, 0, state, Some(9));
            assert!(
                c.status == Ok && c.detail.starts_with("skipped: no x0xd systemd user unit"),
                "expected skip for {state}: {c:?}"
            );
            assert_eq!(
                c.evidence
                    .as_ref()
                    .and_then(|e| e["unit_file_state"].as_str()),
                Some(state)
            );
        }
    }

    #[test]
    fn static_linked_and_enabled_runtime_lock_mismatch_interpolate_state() {
        for state in ["static", "linked", "linked-runtime", "enabled-runtime"] {
            let c = check("inactive", "dead", 0, 0, state, Some(5198));
            assert_warn(
                c.clone(),
                &[
                    &format!("x0xd.service is {state} ("),
                    "pid 5198",
                    "not the unit's MainPID",
                ],
            );
            assert!(
                !c.detail.contains("is enabled ("),
                "must interpolate {state}, not hardcode enabled: {}",
                c.detail
            );
        }
    }

    #[test]
    fn disabled_unit_activating_or_auto_restarting_warns_to_stop() {
        let with_holder = check("activating", "auto-restart", 3, 0, "disabled", Some(6001));
        assert_warn(
            with_holder.clone(),
            &[
                "disabled",
                "crash-looping",
                "pid 6001",
                "systemctl --user stop x0xd",
            ],
        );
        let ev = with_holder.evidence.expect("evidence");
        assert_eq!(ev["checked"], true);
        assert_eq!(ev["lock_holder_pid"], 6001);

        let without_holder = check("activating", "start-pre", 1, 0, "disabled", None);
        assert_warn(without_holder, &["disabled", "systemctl --user stop x0xd"]);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_probe_kills_slow_command_and_degrades_to_skipped() {
        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("10");
        let start = std::time::Instant::now();
        let c =
            probe_systemd_with_command(cmd, Duration::from_millis(120), SYSTEMCTL_OUTPUT_CAP, None);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "slow probe must be killed within bound, took {elapsed:?}"
        );
        assert_eq!(c.status, Ok);
        assert_eq!(c.detail, "skipped: no x0xd systemd user unit");
        assert_eq!(c.evidence, Some(serde_json::json!({ "checked": false })));
    }

    #[cfg(unix)]
    #[test]
    fn bounded_probe_caps_oversized_output_and_degrades_to_skipped() {
        let mut cmd = std::process::Command::new("sh");
        cmd.args([
            "-c",
            "i=0; while [ $i -lt 50 ]; do printf '0123456789'; i=$((i+1)); done",
        ]);
        let c = probe_systemd_with_command(cmd, Duration::from_secs(2), 64, None);
        assert_eq!(c.status, Ok);
        assert_eq!(c.detail, "skipped: no x0xd systemd user unit");
    }

    #[cfg(unix)]
    #[test]
    fn bounded_probe_parses_valid_output_and_degrades_on_errors() {
        let mut ok_cmd = std::process::Command::new("sh");
        ok_cmd.args([
            "-c",
            "printf 'ActiveState=active\\nSubState=running\\nNRestarts=0\\nMainPID=4242\\nUnitFileState=enabled\\n'",
        ]);
        let ok_check = probe_systemd_with_command(
            ok_cmd,
            Duration::from_secs(2),
            SYSTEMCTL_OUTPUT_CAP,
            Some(4242),
        );
        assert!(
            ok_check.status == Ok && ok_check.detail.contains("MainPID=4242"),
            "{ok_check:?}"
        );

        let mut fail_cmd = std::process::Command::new("sh");
        fail_cmd.args(["-c", "exit 1"]);
        let fail_check = probe_systemd_with_command(
            fail_cmd,
            Duration::from_secs(2),
            SYSTEMCTL_OUTPUT_CAP,
            None,
        );
        assert_eq!(fail_check.status, Ok);
        assert_eq!(fail_check.detail, "skipped: no x0xd systemd user unit");

        let missing_cmd = std::process::Command::new("/nonexistent-x0x-supervisor-probe-bin");
        let missing_check = probe_systemd_with_command(
            missing_cmd,
            Duration::from_secs(2),
            SYSTEMCTL_OUTPUT_CAP,
            None,
        );
        assert_eq!(missing_check.status, Ok);
        assert_eq!(missing_check.detail, "skipped: no x0xd systemd user unit");
    }
}

#[cfg(test)]
mod launchd_tests {
    use super::*;
    use crate::lifecycle::service::DoctorCheckStatus::{Ok, Warn};
    use std::path::PathBuf;

    fn job(label: &str) -> LaunchdPlistJob {
        LaunchdPlistJob {
            label: label.to_string(),
            path: PathBuf::from(format!("/Users/u/Library/LaunchAgents/{label}.plist")),
        }
    }

    fn loaded(pid: Option<u32>, state: &str) -> LaunchdJobState {
        LaunchdJobState::Loaded {
            pid,
            state: state.to_string(),
        }
    }

    fn daemon(pid: u32, ppid: u32) -> Option<LiveDaemon> {
        Some(LiveDaemon {
            pid,
            ppid: Some(ppid),
        })
    }

    fn state_of(c: &DoctorCheck) -> String {
        c.evidence.as_ref().unwrap()["state"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn issue2367_plist_installed_but_not_loaded_with_running_daemon_warns() {
        // The #2367 shape: the legacy job file is on disk, launchd does not
        // have it loaded, and x0xd runs as a manual detached process.
        let c = evaluate_launchd_supervisor(
            &[job("com.saorsa.x0xd")],
            &[LaunchdJobState::NotLoaded],
            daemon(4242, 1),
            None,
        );
        assert_eq!(c.status, Warn, "{c:?}");
        for needle in [
            "pid 4242",
            "running unsupervised",
            "com.saorsa.x0xd is installed but not loaded",
            "x0x stop && launchctl bootstrap gui/$(id -u) /Users/u/Library/LaunchAgents/com.saorsa.x0xd.plist",
        ] {
            assert!(c.detail.contains(needle), "missing {needle:?} in {}", c.detail);
        }
        assert_eq!(state_of(&c), "unsupervised");
        assert_eq!(
            c.evidence.as_ref().unwrap()["launchd_jobs"][0]["loaded"],
            false
        );
    }

    #[test]
    fn issue2367_standard_job_not_loaded_suggests_autostart() {
        let c = evaluate_launchd_supervisor(
            &[job("com.saorsalabs.x0xd")],
            &[LaunchdJobState::NotLoaded],
            daemon(77, 1),
            None,
        );
        assert_eq!(c.status, Warn);
        assert!(
            c.detail.contains("x0x stop && x0x autostart"),
            "{}",
            c.detail
        );
    }

    #[test]
    fn issue2367_loaded_job_running_the_daemon_is_supervised() {
        let c = evaluate_launchd_supervisor(
            &[job("com.saorsalabs.x0xd")],
            &[loaded(Some(5128), "running")],
            daemon(5128, 1),
            None,
        );
        assert_eq!(c.status, Ok, "{c:?}");
        assert!(c.detail.contains("supervised by launchd"), "{}", c.detail);
        assert!(c.detail.contains("com.saorsalabs.x0xd"), "{}", c.detail);
        assert_eq!(state_of(&c), "supervised");
    }

    #[test]
    fn issue2367_daemon_child_of_launcher_job_is_supervised() {
        let c = evaluate_launchd_supervisor(
            &[job("com.saorsalabs.x0xd")],
            &[loaded(Some(900), "running")],
            daemon(950, 900),
            None,
        );
        assert_eq!(c.status, Ok, "{c:?}");
        assert!(c.detail.contains("via job process 900"), "{}", c.detail);
    }

    #[test]
    fn issue2367_loaded_job_running_another_process_warns() {
        let c = evaluate_launchd_supervisor(
            &[job("com.saorsalabs.x0xd")],
            &[loaded(Some(600), "running")],
            daemon(700, 1),
            None,
        );
        assert_eq!(c.status, Warn, "{c:?}");
        assert!(c.detail.contains("pid 700"), "{}", c.detail);
        assert!(
            c.detail.contains(
                "com.saorsalabs.x0xd is loaded and running as pid 600, which is not this x0xd"
            ),
            "{}",
            c.detail
        );
        assert!(c.detail.contains("Fix: x0x start"), "{}", c.detail);
        assert!(!c.detail.contains("launchctl print"), "{}", c.detail);
    }

    #[test]
    fn issue2367_loaded_but_not_running_job_with_manual_daemon_warns() {
        let c = evaluate_launchd_supervisor(
            &[job("com.saorsalabs.x0xd")],
            &[loaded(None, "not running")],
            daemon(700, 1),
            None,
        );
        assert_eq!(c.status, Warn, "{c:?}");
        assert!(
            c.detail
                .contains("com.saorsalabs.x0xd is loaded but not running"),
            "{}",
            c.detail
        );
        assert!(c.detail.contains("Fix: x0x start"), "{}", c.detail);
        assert!(!c.detail.contains("launchctl print"), "{}", c.detail);
    }

    #[test]
    fn issue2367_fix_hints_name_the_instance() {
        for (instance, x0x) in [(None, "x0x"), (Some("alice"), "x0x --name alice")] {
            for (state, live, fix) in [
                (
                    loaded(None, "not running"),
                    daemon(700, 1),
                    format!("Fix: {x0x} start"),
                ),
                (
                    LaunchdJobState::NotLoaded,
                    daemon(700, 1),
                    format!("Fix: {x0x} stop && {x0x} autostart"),
                ),
                (
                    LaunchdJobState::NotLoaded,
                    None,
                    format!("Fix: {x0x} autostart"),
                ),
            ] {
                let c = evaluate_launchd_supervisor(
                    &[job("com.saorsalabs.x0xd")],
                    &[state],
                    live,
                    instance,
                );
                assert!(c.detail.ends_with(&fix), "want {fix:?} in {}", c.detail);
            }
        }
    }

    #[test]
    fn issue2367_no_plist_is_not_installed_ok() {
        let running = evaluate_launchd_supervisor(&[], &[], daemon(321, 1), None);
        assert_eq!(running.status, Ok);
        assert!(running.detail.starts_with("no x0xd LaunchAgent installed"));
        assert!(
            running.detail.contains("unsupervised"),
            "{}",
            running.detail
        );
        assert_eq!(state_of(&running), "not_installed");
        let stopped = evaluate_launchd_supervisor(&[], &[], None, None);
        assert_eq!(stopped.status, Ok);
        assert_eq!(stopped.detail, "no x0xd LaunchAgent installed");
    }

    #[test]
    fn issue2367_unknown_launchd_state_is_skipped_not_warned() {
        for states in [vec![LaunchdJobState::Unknown], vec![]] {
            let c = evaluate_launchd_supervisor(
                &[job("com.saorsalabs.x0xd")],
                &states,
                daemon(5, 1),
                None,
            );
            assert_eq!(c.status, Ok, "{c:?}");
            assert!(c
                .detail
                .starts_with("skipped: could not read the launchd state"));
            assert_eq!(state_of(&c), "unknown");
        }
    }

    #[test]
    fn issue2367_legacy_and_standard_jobs_supervised_by_either() {
        let jobs = [job("com.saorsa.x0xd"), job("com.saorsalabs.x0xd")];
        let c = evaluate_launchd_supervisor(
            &jobs,
            &[LaunchdJobState::NotLoaded, loaded(Some(42), "running")],
            daemon(42, 1),
            None,
        );
        assert_eq!(c.status, Ok, "{c:?}");
        let c = evaluate_launchd_supervisor(
            &jobs,
            &[LaunchdJobState::NotLoaded, LaunchdJobState::NotLoaded],
            daemon(42, 1),
            None,
        );
        assert_eq!(c.status, Warn, "{c:?}");
        assert!(c
            .detail
            .contains("com.saorsa.x0xd is installed but not loaded"));
        assert!(c
            .detail
            .contains("com.saorsalabs.x0xd is installed but not loaded"));
    }

    #[test]
    fn issue2367_daemon_down_states() {
        let not_loaded = evaluate_launchd_supervisor(
            &[job("com.saorsalabs.x0xd")],
            &[LaunchdJobState::NotLoaded],
            None,
            None,
        );
        assert_eq!(not_loaded.status, Warn);
        assert!(
            not_loaded.detail.contains("Fix: x0x autostart"),
            "{}",
            not_loaded.detail
        );
        assert_eq!(state_of(&not_loaded), "not_loaded");

        let loaded_idle = evaluate_launchd_supervisor(
            &[job("com.saorsalabs.x0xd")],
            &[loaded(None, "not running")],
            None,
            None,
        );
        assert_eq!(loaded_idle.status, Warn);
        assert!(
            loaded_idle.detail.contains("launchctl kickstart"),
            "{}",
            loaded_idle.detail
        );
    }

    #[test]
    fn issue2367_default_instance_directory_is_resolved_not_unknown() {
        // Regression: the default instance directory `x0x` maps to
        // `Some(None)`, which must not collapse into "unknown".
        assert_eq!(
            macos_supervisor_instance(Some(Path::new("/tmp/doctor/x0x"))),
            Some(None)
        );
        assert_eq!(
            macos_supervisor_instance(Some(Path::new("/tmp/doctor/x0x/"))),
            Some(None)
        );
        assert_eq!(
            macos_supervisor_instance(Some(Path::new("/tmp/doctor/x0x-alice"))),
            Some(Some("alice"))
        );
        for unknown in ["/tmp/doctor/other", "/tmp/doctor/x0x-", "/tmp/doctor/.x0x"] {
            assert_eq!(
                macos_supervisor_instance(Some(Path::new(unknown))),
                None,
                "{unknown}"
            );
        }
        assert_eq!(macos_supervisor_instance(None), None);
    }

    /// Live probe on a throwaway directory tree (never the real instance
    /// directory): the default and a named instance must be diagnosed, and
    /// only a non-instance directory or no directory may be skipped as
    /// "cannot tell".
    #[cfg(target_os = "macos")]
    #[test]
    fn issue2367_probe_diagnoses_default_and_named_instances() {
        let root = std::env::temp_dir().join(format!(
            "x0x-2367-probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        let default_dir = root.join("x0x");
        let named_dir = root.join("x0x-win2367");
        let other_dir = root.join("not-an-instance");
        for dir in [&default_dir, &named_dir, &other_dir] {
            std::fs::create_dir_all(dir).expect("create temp instance dir");
        }
        const CANNOT_TELL: &str = "skipped: cannot tell which x0xd instance to check";
        let default = probe_macos_supervisor(Some(&default_dir));
        let named = probe_macos_supervisor(Some(&named_dir));
        let other = probe_macos_supervisor(Some(&other_dir));
        let none = probe_macos_supervisor(None);
        let _ = std::fs::remove_dir_all(&root);
        assert_ne!(default.detail, CANNOT_TELL, "default instance: {default:?}");
        // Whatever launchd reports on this machine, the probe must have
        // resolved the instance rather than skipped it as unknown.
        assert_eq!(
            default
                .evidence
                .as_ref()
                .and_then(|e| e["platform"].as_str()),
            Some("macos"),
            "default instance: {default:?}"
        );
        assert_ne!(named.detail, CANNOT_TELL, "named instance: {named:?}");
        assert_eq!(other.detail, CANNOT_TELL, "{other:?}");
        assert_eq!(none.detail, CANNOT_TELL, "{none:?}");
    }

    #[test]
    fn issue2367_parse_launchctl_print_running_idle_missing_and_malformed() {
        let running = "gui/501/com.saorsalabs.x0xd = {\n\tactive count = 1\n\tstate = running\n\n\tprogram = /x/x0xd\n\tpid = 78388\n\tresource coalition = {\n\t\tstate = active\n\t}\n}\n";
        assert_eq!(
            parse_launchctl_print(running, true),
            loaded(Some(78388), "running")
        );
        let idle = "gui/501/x = {\n\tstate = not running\n\truns = 76\n\t\tstate = active\n}\n";
        assert_eq!(
            parse_launchctl_print(idle, true),
            loaded(None, "not running")
        );
        let missing =
            "Bad request.\nCould not find service \"com.saorsa.x0xd\" in domain for user gui: 501\n";
        assert_eq!(
            parse_launchctl_print(missing, false),
            LaunchdJobState::NotLoaded
        );
        assert_eq!(parse_launchctl_print("", true), LaunchdJobState::Unknown);
        assert_eq!(
            parse_launchctl_print("garbage", true),
            LaunchdJobState::Unknown
        );
        assert_eq!(
            parse_launchctl_print("Could not find domain for user gui: 501", false),
            LaunchdJobState::NotLoaded
        );
        assert_eq!(parse_launchctl_print("", false), LaunchdJobState::Unknown);
        // A nested `pid` never stands in for the job's own.
        let nested = "x = {\n\tstate = running\n\tblock = {\n\t\tpid = 5\n\t}\n}\n";
        assert_eq!(parse_launchctl_print(nested, true), loaded(None, "running"));
    }

    #[test]
    fn issue2367_plist_instance_matching_covers_standard_legacy_and_wrappers() {
        let standard = serde_json::json!({
            "Label": "com.saorsalabs.x0xd",
            "ProgramArguments": ["/Users/u/.local/bin/x0xd"],
        });
        assert!(launchd_plist_manages_instance(
            "com.saorsalabs.x0xd",
            Some(&standard),
            None
        ));
        assert!(!launchd_plist_manages_instance(
            "com.saorsalabs.x0xd",
            Some(&standard),
            Some("alice")
        ));

        let named = serde_json::json!({
            "Label": "com.saorsalabs.x0xd",
            "ProgramArguments": ["/Users/u/.local/bin/x0xd", "--name", "alice"],
        });
        assert!(launchd_plist_manages_instance(
            "com.saorsalabs.x0xd",
            Some(&named),
            Some("alice")
        ));
        assert!(!launchd_plist_manages_instance(
            "com.saorsalabs.x0xd",
            Some(&named),
            None
        ));

        let legacy_guard = serde_json::json!({
            "Label": "com.saorsa.x0xd",
            "ProgramArguments": ["/Users/u/.local/bin/x0xd-launchagent-guard.sh"],
            "KeepAlive": true,
        });
        assert!(launchd_plist_manages_instance(
            "com.saorsa.x0xd",
            Some(&legacy_guard),
            None
        ));
        // Unparseable job file: the file name decides.
        assert!(launchd_plist_manages_instance(
            "com.saorsa.x0xd",
            None,
            None
        ));

        let logrotate = serde_json::json!({
            "Label": "com.saorsa.x0xd-logrotate",
            "ProgramArguments": ["/usr/sbin/newsyslog"],
        });
        assert!(!launchd_plist_manages_instance(
            "com.saorsa.x0xd-logrotate",
            Some(&logrotate),
            None
        ));
        let other = serde_json::json!({
            "Label": "com.example.other",
            "ProgramArguments": ["/usr/bin/true"],
        });
        assert!(!launchd_plist_manages_instance(
            "com.example.other",
            Some(&other),
            None
        ));
    }

    #[test]
    fn linux_supervised_lock_conflict_exits_78_only_for_live_peer_x0xd() {
        use crate::server::{
            daemon_exit_status_for_error_with, InstanceLockError, LockTarget, OwnerMismatchError,
        };

        let held_by_peer = || {
            anyhow::Error::new(InstanceLockError::Held {
                target: LockTarget::DataDir,
                dir: PathBuf::from("/tmp/x0x"),
                path: PathBuf::from("/tmp/x0x/instance.lock"),
                holder_pid: Some(2000),
            })
        };

        // Supervised Linux x0xd hitting a lock held by a live peer x0xd -> 78 (stops Restart=always loop).
        assert_eq!(
            daemon_exit_status_for_error_with(&held_by_peer(), true, true, 1000, |pid| pid == 2000),
            78
        );
        let wrapped = held_by_peer().context("failed to start x0xd");
        assert_eq!(
            daemon_exit_status_for_error_with(&wrapped, true, true, 1000, |pid| pid == 2000),
            78
        );

        // Unsupervised Linux x0xd, non-Linux platform, dead/non-x0xd holder, or self-PID -> 1.
        assert_eq!(
            daemon_exit_status_for_error_with(&held_by_peer(), true, false, 1000, |pid| pid
                == 2000),
            1
        );
        assert_eq!(
            daemon_exit_status_for_error_with(&held_by_peer(), false, true, 1000, |pid| pid
                == 2000),
            1
        );
        assert_eq!(
            daemon_exit_status_for_error_with(&held_by_peer(), true, true, 1000, |_| false),
            1
        );
        assert_eq!(
            daemon_exit_status_for_error_with(&held_by_peer(), true, true, 2000, |_| true),
            1
        );

        // Unknown holder PID or open/permission failure -> 1 even when supervised on Linux.
        let held_unknown_pid = anyhow::Error::new(InstanceLockError::Held {
            target: LockTarget::DataDir,
            dir: PathBuf::from("/tmp/x0x"),
            path: PathBuf::from("/tmp/x0x/instance.lock"),
            holder_pid: None,
        });
        assert_eq!(
            daemon_exit_status_for_error_with(&held_unknown_pid, true, true, 1000, |_| true),
            1
        );

        let open_err = anyhow::Error::new(InstanceLockError::Open {
            target: LockTarget::DataDir,
            dir: PathBuf::from("/tmp/x0x"),
            path: PathBuf::from("/tmp/x0x/instance.lock"),
            source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
        });
        assert_eq!(
            daemon_exit_status_for_error_with(&open_err, true, true, 1000, |_| true),
            1
        );

        // Unrelated errors stay 1; OwnerMismatchError stays 78 everywhere.
        let unrelated = anyhow::anyhow!("address already in use");
        assert_eq!(
            daemon_exit_status_for_error_with(&unrelated, true, true, 1000, |_| true),
            1
        );
        let mismatch = anyhow::Error::new(OwnerMismatchError {
            recorded_owner: "aa".repeat(32),
            key_path: PathBuf::from("/tmp/user.key"),
            loaded_user_id: "bb".repeat(32),
        });
        for (is_linux, supervised) in [(true, true), (true, false), (false, true), (false, false)] {
            assert_eq!(
                daemon_exit_status_for_error_with(&mismatch, is_linux, supervised, 1000, |_| false),
                78
            );
        }
    }
}
