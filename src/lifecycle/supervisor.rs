//! Supervisor state check for `x0x doctor` (#2696).

use std::path::Path;

#[cfg(any(test, target_os = "linux"))]
use crate::cli::commands::purge::{
    daemon_name_argument, program_basename, systemd_directive, systemd_environment_words,
    systemd_service_lines, systemd_unquote,
};
#[cfg(target_os = "linux")]
use crate::lifecycle::service::instance_of_data_dir;
use crate::lifecycle::service::DoctorCheck;

/// Inspect the host service supervisor for the target `x0xd` instance.
/// Never returns `Fail` so supervisor warnings preserve exit code `0`.
pub(crate) fn supervisor_check(instance_dir: Option<&Path>) -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        probe_linux_supervisor(instance_dir)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = instance_dir;
        DoctorCheck::ok_with(
            "not checked on this platform",
            serde_json::json!({ "checked": false, "platform": std::env::consts::OS }),
        )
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
    if matches!(
        s.unit_file_state.as_str(),
        "disabled" | "masked" | "masked-runtime"
    ) {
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
                    "x0xd.service is enabled ({}/{}, MainPID={}), but running x0xd (pid {pid}) \
                     is not the unit's MainPID. Fix: x0x stop && systemctl --user start x0xd",
                    s.active_state, s.sub_state, s.main_pid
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
    let Ok(out) = std::process::Command::new("systemctl")
        .args(show_args.split(' '))
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return skipped_no_unit();
    };
    if !out.status.success() {
        return skipped_no_unit();
    }
    evaluate_systemd_supervisor(
        &parse_systemd_show(&String::from_utf8_lossy(&out.stdout)),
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
fn read_live_lock_holder_pid(instance_dir: &Path) -> Option<u32> {
    let pid: u32 = std::fs::read_to_string(instance_dir.join("instance.lock"))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let comm = (pid != 0)
        .then(|| std::fs::read_to_string(format!("/proc/{pid}/comm")).ok())
        .flatten()?;
    (comm.trim() == "x0xd").then_some(pid)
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

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_supervisor_check_reports_not_checked_explicitly() {
        let c = supervisor_check(None);
        assert!(c.status == Ok && c.detail == "not checked on this platform");
        assert_eq!(
            c.evidence,
            Some(serde_json::json!({ "checked": false, "platform": std::env::consts::OS }))
        );
    }
}
