//! Path discovery and daemon-stop targeting for destructive CLI purge.

use anyhow::Context;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PurgePathKind {
    Data,
    InstanceData,
    Keys,
    InstanceKeys,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PurgePath {
    pub kind: PurgePathKind,
    pub path: PathBuf,
}

/// Collect purgeable paths across all instances. `x0x_home` is the RESOLVED
/// default identity directory (issue #456: `$X0X_HOME` when set — which may be
/// any path the operator chose, NOT necessarily `<something>/.x0x` — else
/// `<home>/.x0x`). The keys dir is that directory itself; named-instance key
/// dirs (`.x0x-<name>`, via [`x0x_identity::storage::resolve_x0x_instance_dir`])
/// are its siblings.
pub fn collect_purge_paths(data_dir: Option<&Path>, x0x_home: Option<&Path>) -> Vec<PurgePath> {
    let mut paths = Vec::new();

    if let Some(data_dir) = data_dir {
        push_existing_dir(&mut paths, PurgePathKind::Data, data_dir.join("x0x"));

        if let Ok(entries) = std::fs::read_dir(data_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with("x0x-") && entry.path().is_dir() {
                    paths.push(PurgePath {
                        kind: PurgePathKind::InstanceData,
                        path: entry.path(),
                    });
                }
            }
        }
    }

    if let Some(x0x_home) = x0x_home {
        push_existing_dir(&mut paths, PurgePathKind::Keys, x0x_home.to_path_buf());

        if let Some(parent) = x0x_home.parent() {
            if let Ok(entries) = std::fs::read_dir(parent) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if name_str.starts_with(".x0x-") && entry.path().is_dir() {
                        paths.push(PurgePath {
                            kind: PurgePathKind::InstanceKeys,
                            path: entry.path(),
                        });
                    }
                }
            }
        }
    }

    paths
}

/// Collect purgeable paths, scoped to `instance` when `Some(name)` is given,
/// or across all instances when `instance` is `None`.
pub fn collect_purge_paths_for(
    data_dir: Option<&Path>,
    x0x_home: Option<&Path>,
    instance: Option<&str>,
) -> anyhow::Result<Vec<PurgePath>> {
    let Some(name) = instance else {
        return Ok(collect_purge_paths(data_dir, x0x_home));
    };
    crate::cli::validate_instance_name(name)?;

    let mut paths = Vec::new();
    if let Some(data_dir) = data_dir {
        push_existing_dir(
            &mut paths,
            PurgePathKind::InstanceData,
            data_dir.join(format!("x0x-{name}")),
        );
    }
    if let Some(instance_keys) =
        x0x_identity::storage::resolve_x0x_instance_dir(x0x_home.map(Path::to_path_buf), name)
    {
        push_existing_dir(&mut paths, PurgePathKind::InstanceKeys, instance_keys);
    }

    Ok(paths)
}

/// Resolve the identity directory whose `agent.key` provides the confirmation
/// hint for this purge target.
pub fn target_keys_dir(
    x0x_home: Option<&Path>,
    instance: Option<&str>,
) -> anyhow::Result<Option<PathBuf>> {
    let Some(name) = instance else {
        return Ok(x0x_home.map(Path::to_path_buf));
    };
    crate::cli::validate_instance_name(name)?;
    Ok(x0x_identity::storage::resolve_x0x_instance_dir(
        x0x_home.map(Path::to_path_buf),
        name,
    ))
}

/// Determine which daemon instances (`None` = default, `Some(name)` = named)
/// must be stopped before deleting `paths`.
pub fn collect_stop_targets(
    paths: &[PurgePath],
    instance: Option<&str>,
) -> anyhow::Result<Vec<Option<String>>> {
    if let Some(name) = instance {
        crate::cli::validate_instance_name(name)?;
        return Ok(if paths.is_empty() {
            Vec::new()
        } else {
            vec![Some(name.to_string())]
        });
    }

    let mut include_default = false;
    let mut named = BTreeSet::new();
    for purge_path in paths {
        match purge_path.kind {
            PurgePathKind::Data | PurgePathKind::Keys => {
                include_default = true;
            }
            PurgePathKind::InstanceData => {
                if let Some(dir_name) = purge_path.path.file_name().and_then(|n| n.to_str()) {
                    if let Some(inst) = dir_name.strip_prefix("x0x-") {
                        if crate::cli::validate_instance_name(inst).is_ok() {
                            named.insert(inst.to_string());
                        }
                    }
                }
            }
            PurgePathKind::InstanceKeys => {
                if let Some(dir_name) = purge_path.path.file_name().and_then(|n| n.to_str()) {
                    if let Some(inst) = dir_name.strip_prefix(".x0x-") {
                        if crate::cli::validate_instance_name(inst).is_ok() {
                            named.insert(inst.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut targets = Vec::new();
    if include_default {
        targets.push(None);
    }
    targets.extend(named.into_iter().map(Some));
    Ok(targets)
}

/// Whether `purge` must run `autostart --remove` before stopping daemons.
///
/// Unscoped purge always removes autostart. A named purge removes autostart
/// when the single host autostart job launches that same named instance (so
/// launchd/systemd/Task Scheduler will not restart the daemon during deletion).
pub fn should_remove_autostart(instance: Option<&str>, autostart_matches_instance: bool) -> bool {
    instance.is_none() || autostart_matches_instance
}

/// CLI arguments to invoke `x0x stop` for one purge target.
pub fn stop_command_args(instance: Option<&str>) -> Vec<String> {
    match instance {
        Some(name) => vec!["--name".to_string(), name.to_string(), "stop".to_string()],
        None => vec!["stop".to_string()],
    }
}

/// Confirmation hint read from the resolved target identity directory
/// (see [`collect_purge_paths_for`] and [`target_keys_dir`]).
pub fn agent_id_confirmation_hint(x0x_home: Option<&Path>) -> anyhow::Result<String> {
    let x0x_home =
        x0x_home.ok_or_else(|| anyhow::anyhow!("default identity directory is unavailable"))?;
    let key_path = x0x_home.join("agent.key");
    let data = std::fs::read(&key_path)
        .with_context(|| format!("failed to read {}", key_path.display()))?;
    let keypair = x0x_identity::storage::deserialize_agent_keypair(&data)
        .with_context(|| format!("failed to parse {}", key_path.display()))?;

    Ok(hex::encode(&keypair.agent_id().as_bytes()[..4]))
}

fn push_existing_dir(paths: &mut Vec<PurgePath>, kind: PurgePathKind, path: PathBuf) {
    if path.is_dir() {
        paths.push(PurgePath { kind, path });
    }
}

/// Label of the launchd job `x0x autostart` installs.
#[cfg(any(test, target_os = "macos"))]
pub(crate) const AUTOSTART_LAUNCHD_LABEL: &str = "com.saorsalabs.x0xd";

/// File name of the generated Windows supervision wrapper inside the config directory.
/// Kept local so CLI code stays free of core paths (matching `src/lifecycle/service.rs`).
#[cfg(target_os = "windows")]
const WINDOWS_WRAPPER_FILE_NAME: &str = "x0xd-wrapper.ps1";

/// Basename of an executable path (`ProgramArguments[0]` / `ExecStart`),
/// ignoring any directory prefix.
#[cfg(any(test, target_os = "macos", target_os = "linux"))]
pub(crate) fn program_basename(program: &str) -> &str {
    program.rsplit('/').next().unwrap_or(program)
}

/// The first `--name value` or `--name=value` in a daemon's arguments.
#[cfg(any(test, target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(crate) fn daemon_name_argument(args: &[String]) -> Option<String> {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--name" {
            return args.next().cloned();
        }
        if let Some(value) = arg.strip_prefix("--name=") {
            return Some(value.to_owned());
        }
    }
    None
}

#[cfg(any(test, target_os = "linux"))]
fn systemd_logical_lines(unit: &str) -> Vec<String> {
    let mut logical = Vec::new();
    let mut pending: Option<String> = None;
    for raw in unit.lines() {
        let stripped = raw.trim_start();
        if stripped.starts_with('#') || stripped.starts_with(';') {
            continue;
        }
        let mut line = pending.take().unwrap_or_default();
        let backslashes = raw.len() - raw.trim_end_matches('\\').len();
        if !backslashes.is_multiple_of(2) {
            line.push_str(&raw[..raw.len() - 1]);
            line.push(' ');
            pending = Some(line);
        } else {
            line.push_str(raw);
            logical.push(line.trim().to_string());
        }
    }
    logical.extend(pending.map(|line| line.trim().to_string()));
    logical
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn systemd_service_lines(unit: &str) -> Vec<String> {
    let mut in_service = false;
    systemd_logical_lines(unit)
        .into_iter()
        .filter(|line| {
            if line.starts_with('[') {
                in_service = line == "[Service]";
                false
            } else {
                in_service && !line.is_empty()
            }
        })
        .collect()
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn systemd_directive(line: &str) -> Option<(&str, &str)> {
    line.split_once('=')
        .map(|(key, value)| (key.trim(), value.trim()))
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn systemd_environment_words(value: &str) -> Vec<&str> {
    let mut words = Vec::new();
    let mut chars = value.char_indices().peekable();
    while let Some(&(start, c)) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let mut end = value.len();
        let mut quote = None;
        while let Some((index, c)) = chars.next() {
            match (c, quote) {
                ('\\', _) => {
                    chars.next();
                }
                ('"' | '\'', None) => quote = Some(c),
                (c, Some(q)) if c == q => quote = None,
                (c, None) if c.is_whitespace() => {
                    end = index;
                    break;
                }
                _ => {}
            }
        }
        words.push(&value[start..end]);
    }
    words
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn systemd_unquote(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut quote = None;
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        match (c, quote) {
            ('\\', _) => out.extend(chars.next()),
            ('"' | '\'', None) => quote = Some(c),
            (c, Some(q)) if c == q => quote = None,
            (c, _) => out.push(c),
        }
    }
    out
}

#[cfg(test)]
pub(crate) fn systemd_unit_targets_instance(unit: &str, instance: &str) -> bool {
    systemd_unit_targets(unit, Some(instance))
}

/// Whether the unit's `ExecStart` runs `x0xd` for `instance` (`None` is the
/// default instance, started without `--name`).
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn systemd_unit_targets(unit: &str, instance: Option<&str>) -> bool {
    systemd_service_lines(unit).into_iter().any(|line| {
        let Some(("ExecStart", value)) = systemd_directive(&line) else {
            return false;
        };
        let tokens: Vec<String> = systemd_environment_words(value)
            .into_iter()
            .map(systemd_unquote)
            .collect();
        let Some(idx) = tokens
            .iter()
            .position(|tok| program_basename(tok) == "x0xd")
        else {
            return false;
        };
        daemon_name_argument(&tokens[idx + 1..]).as_deref() == instance
    })
}

#[cfg(test)]
pub(crate) fn windows_wrapper_targets_instance(script: &str, instance: &str) -> bool {
    windows_wrapper_targets(script, Some(instance))
}

/// Whether the wrapper's `$x0xArguments` start `x0xd` for `instance`
/// (`None` is the default instance).
#[cfg(any(test, target_os = "windows"))]
pub(crate) fn windows_wrapper_targets(script: &str, instance: Option<&str>) -> bool {
    let Some(line) = script
        .lines()
        .find(|line| line.trim_start().starts_with("$x0xArguments"))
    else {
        return false;
    };
    let Some(start) = line.find("@(") else {
        return false;
    };
    let rest = &line[start + 2..];
    let Some(end) = rest.rfind(')') else {
        return false;
    };
    let inner = &rest[..end];
    let mut args = Vec::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\'' {
            continue;
        }
        let mut item = String::new();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    item.push('\'');
                } else {
                    break;
                }
            } else {
                item.push(ch);
            }
        }
        args.push(item);
    }
    daemon_name_argument(&args).as_deref() == instance
}

/// Convert a plist to JSON via `plutil`. `Ok(None)` when the file is not a
/// parseable plist (deliberately not an error — the directory holds other
/// people's agents).
#[cfg(target_os = "macos")]
pub(crate) fn read_plist_as_json(path: &Path) -> anyhow::Result<Option<serde_json::Value>> {
    let out = std::process::Command::new("plutil")
        .args(["-convert", "json", "-o", "-", "--"])
        .arg(path)
        .output()
        .context("failed to run plutil")?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(serde_json::from_slice(&out.stdout).ok())
}

/// The arguments of a launchd job (`ProgramArguments`), if they are text.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn launchd_job_arguments(job: &serde_json::Value) -> Option<Vec<String>> {
    job.get("ProgramArguments")?
        .as_array()?
        .iter()
        .map(|value| value.as_str().map(str::to_owned))
        .collect()
}

/// The arguments launchd passes: `ProgramArguments`, or none for a job
/// that sets only `Program`. `None` when they are not text.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn launchd_job_argv(job: &serde_json::Value) -> Option<Vec<String>> {
    match job.get("ProgramArguments") {
        None => Some(Vec::new()),
        Some(_) => launchd_job_arguments(job),
    }
}

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn wrapper_x0xd_instance(job: &serde_json::Value) -> Option<Option<String>> {
    let mut tokens: Vec<String> = Vec::new();
    if let Some(program) = job.get("Program").and_then(|v| v.as_str()) {
        tokens.push(program.to_owned());
    }
    if let Some(args) = launchd_job_arguments(job) {
        for arg in args {
            if arg.chars().any(char::is_whitespace) {
                for sub in arg.split_whitespace() {
                    let cleaned = sub.trim_matches(|c| matches!(c, '"' | '\'' | ';' | '&' | '|'));
                    if !cleaned.is_empty() {
                        tokens.push(cleaned.to_owned());
                    }
                }
            } else {
                tokens.push(arg);
            }
        }
    }
    let idx = tokens
        .iter()
        .position(|tok| program_basename(tok) == "x0xd")?;
    Some(daemon_name_argument(&tokens[idx + 1..]))
}

#[cfg(any(test, target_os = "macos"))]
fn launchd_launcher_daemon_argv(launcher_args: &[String]) -> Option<(&str, &[String])> {
    if launcher_args.first().map(String::as_str) != Some("--host-root") {
        let (exe, args) = launcher_args.split_first()?;
        return exe.starts_with('/').then_some((exe.as_str(), args));
    }
    let [_, root, flag, instance, after @ ..] = launcher_args else {
        return None;
    };
    let (plan_anchor, separator, rest) = match after {
        [anchor_flag, anchor, separator, rest @ ..] if anchor_flag == "--plan-anchor" => {
            if !anchor.starts_with('/') {
                return None;
            }
            (Some(anchor), separator, rest)
        }
        [separator, rest @ ..] => (None, separator, rest),
        [] => return None,
    };
    let _ = plan_anchor;
    if flag != "--instance" || separator != "--" || !root.starts_with('/') {
        return None;
    }
    let valid_instance = !instance.is_empty()
        && instance.len() <= 128
        && instance != "."
        && instance != ".."
        && instance
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid_instance {
        return None;
    }
    let (exe, args) = rest.split_first()?;
    exe.starts_with('/').then_some((exe.as_str(), args))
}

#[cfg(any(test, target_os = "macos"))]
fn launchd_direct_or_launcher_x0xd_instance(job: &serde_json::Value) -> Option<Option<String>> {
    let arguments = launchd_job_argv(job)?;
    let program = job.get("Program").and_then(|p| p.as_str());
    let executable = program.or_else(|| arguments.first().map(String::as_str))?;
    let (daemon_exe, daemon_args) = if program_basename(executable) == "x0x-launcher" {
        let launcher_args = arguments.get(1..).unwrap_or_default();
        launchd_launcher_daemon_argv(launcher_args)?
    } else {
        (executable, arguments.get(1..).unwrap_or_default())
    };
    if program_basename(daemon_exe) != "x0xd" {
        return None;
    }
    Some(daemon_name_argument(daemon_args))
}

#[cfg(test)]
pub(crate) fn launchd_job_targets_instance(job: &serde_json::Value, instance: &str) -> bool {
    launchd_job_targets(job, Some(instance))
}

/// Whether the launchd job starts `x0xd` for `instance` (`None` is the
/// default instance).
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn launchd_job_targets(job: &serde_json::Value, instance: Option<&str>) -> bool {
    launchd_direct_or_launcher_x0xd_instance(job)
        .or_else(|| wrapper_x0xd_instance(job))
        .is_some_and(|found| found.as_deref() == instance)
}

/// `true` when the single host autostart job is configured to launch
/// `--name <instance>`.
///
/// Used by `x0x --name <n> purge` so it removes autostart before stopping
/// `<n>`; otherwise `KeepAlive` / `Restart=always` would respawn `<n>` and
/// recreate its identity directories while purge deletes them.
pub fn autostart_targets_instance(instance: &str) -> bool {
    autostart_targets_instance_in(
        dirs::home_dir().as_deref(),
        dirs::config_dir().as_deref(),
        instance,
    )
}

pub(crate) fn autostart_targets_instance_in(
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    instance: &str,
) -> bool {
    autostart_targets_in(home_dir, config_dir, Some(instance))
}

/// `true` when the single host autostart job launches `instance` (`None` is
/// the default instance, started without `--name`).
pub(crate) fn autostart_targets_in(
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    instance: Option<&str>,
) -> bool {
    #[cfg(target_os = "macos")]
    {
        let _ = config_dir;
        let Some(home) = home_dir else {
            return false;
        };
        let plist_path = home
            .join("Library/LaunchAgents")
            .join(format!("{AUTOSTART_LAUNCHD_LABEL}.plist"));
        if !plist_path.is_file() {
            return false;
        }
        read_plist_as_json(&plist_path)
            .ok()
            .flatten()
            .is_some_and(|job| launchd_job_targets(&job, instance))
    }

    #[cfg(target_os = "linux")]
    {
        let _ = home_dir;
        let Some(config) = config_dir else {
            return false;
        };
        let unit_path = config.join("systemd/user/x0xd.service");
        std::fs::read_to_string(unit_path)
            .ok()
            .is_some_and(|unit| systemd_unit_targets(&unit, instance))
    }

    #[cfg(target_os = "windows")]
    {
        let _ = home_dir;
        let Some(config) = config_dir else {
            return false;
        };
        let wrapper_path = config.join("x0x").join(WINDOWS_WRAPPER_FILE_NAME);
        std::fs::read_to_string(wrapper_path)
            .ok()
            .is_some_and(|script| windows_wrapper_targets(&script, instance))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (home_dir, config_dir, instance);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{
        agent_id_confirmation_hint, collect_purge_paths, collect_purge_paths_for,
        collect_stop_targets, stop_command_args, target_keys_dir, PurgePath, PurgePathKind,
    };
    use x0x_identity::identity::AgentKeypair;
    use x0x_identity::storage::serialize_agent_keypair;

    #[test]
    fn includes_named_instance_data_dirs() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let data_dir = tmp.path().join("data");
        let home_dir = tmp.path().join("home");
        let default_data = data_dir.join("x0x");
        let alice_data = data_dir.join("x0x-alice");
        let bob_data = data_dir.join("x0x-bob");
        let unrelated_data = data_dir.join("not-x0x");
        let named_data_file = data_dir.join("x0x-file");
        let keys = home_dir.join(".x0x");
        let alice_keys = home_dir.join(".x0x-alice");
        let misleading_home_data = home_dir.join("x0x-charlie");

        std::fs::create_dir_all(&default_data)?;
        std::fs::create_dir_all(&alice_data)?;
        std::fs::create_dir_all(&bob_data)?;
        std::fs::create_dir_all(&unrelated_data)?;
        std::fs::write(&named_data_file, b"not a directory")?;
        std::fs::create_dir_all(&keys)?;
        std::fs::create_dir_all(&alice_keys)?;
        std::fs::create_dir_all(&misleading_home_data)?;

        let paths = collect_purge_paths(Some(&data_dir), Some(&keys));

        assert!(paths
            .iter()
            .any(|path| { path.kind == PurgePathKind::Data && path.path == default_data }));
        assert!(paths
            .iter()
            .any(|path| { path.kind == PurgePathKind::InstanceData && path.path == alice_data }));
        assert!(paths
            .iter()
            .any(|path| { path.kind == PurgePathKind::InstanceData && path.path == bob_data }));
        assert!(paths
            .iter()
            .any(|path| { path.kind == PurgePathKind::Keys && path.path == keys }));
        assert!(paths
            .iter()
            .any(|path| { path.kind == PurgePathKind::InstanceKeys && path.path == alice_keys }));
        assert!(!paths.iter().any(|path| path.path == unrelated_data));
        assert!(!paths.iter().any(|path| path.path == named_data_file));
        assert!(!paths.iter().any(|path| path.path == misleading_home_data));

        Ok(())
    }

    #[test]
    fn named_purge_collects_only_target_instance_dirs() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let data_dir = tmp.path().join("data");
        let home_dir = tmp.path().join("home");
        let default_data = data_dir.join("x0x");
        let alice_data = data_dir.join("x0x-alice");
        let bob_data = data_dir.join("x0x-bob");
        let default_keys = home_dir.join(".x0x");
        let alice_keys = home_dir.join(".x0x-alice");
        let bob_keys = home_dir.join(".x0x-bob");

        for dir in [
            &default_data,
            &alice_data,
            &bob_data,
            &default_keys,
            &alice_keys,
            &bob_keys,
        ] {
            std::fs::create_dir_all(dir)?;
        }

        let paths = collect_purge_paths_for(Some(&data_dir), Some(&default_keys), Some("alice"))?;
        assert_eq!(
            paths,
            vec![
                PurgePath {
                    kind: PurgePathKind::InstanceData,
                    path: alice_data,
                },
                PurgePath {
                    kind: PurgePathKind::InstanceKeys,
                    path: alice_keys,
                },
            ]
        );

        let missing =
            collect_purge_paths_for(Some(&data_dir), Some(&default_keys), Some("charlie"))?;
        assert!(missing.is_empty());

        Ok(())
    }

    #[test]
    fn named_purge_rejects_invalid_instance_names() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let data_dir = tmp.path().join("data");
        let keys = tmp.path().join("home").join(".x0x");

        for bad in ["", "../etc", "a/b", "-leading-dash", "has space"] {
            assert!(
                collect_purge_paths_for(Some(&data_dir), Some(&keys), Some(bad)).is_err(),
                "expected {bad:?} to be rejected"
            );
            assert!(target_keys_dir(Some(&keys), Some(bad)).is_err());
            assert!(collect_stop_targets(&[], Some(bad)).is_err());
        }
        Ok(())
    }

    #[test]
    fn target_keys_dir_resolves_named_instance_key_dir() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let default_keys = tmp.path().join("home").join(".x0x");
        let alice_keys = tmp.path().join("home").join(".x0x-alice");
        std::fs::create_dir_all(&default_keys)?;
        std::fs::create_dir_all(&alice_keys)?;

        let default_kp = AgentKeypair::generate()?;
        let alice_kp = AgentKeypair::generate()?;
        std::fs::write(
            default_keys.join("agent.key"),
            serialize_agent_keypair(&default_kp)?,
        )?;
        std::fs::write(
            alice_keys.join("agent.key"),
            serialize_agent_keypair(&alice_kp)?,
        )?;

        assert_eq!(
            target_keys_dir(Some(&default_keys), None)?,
            Some(default_keys.clone())
        );
        assert_eq!(
            target_keys_dir(Some(&default_keys), Some("alice"))?,
            Some(alice_keys.clone())
        );

        let resolved_alice_dir = target_keys_dir(Some(&default_keys), Some("alice"))?;
        assert_eq!(
            agent_id_confirmation_hint(resolved_alice_dir.as_deref())?,
            hex::encode(&alice_kp.agent_id().as_bytes()[..4])
        );
        assert_ne!(
            agent_id_confirmation_hint(resolved_alice_dir.as_deref())?,
            hex::encode(&default_kp.agent_id().as_bytes()[..4])
        );

        Ok(())
    }

    #[test]
    fn stop_targets_for_named_and_full_purge() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let data_dir = tmp.path().join("data");
        let home_dir = tmp.path().join("home");
        let default_keys = home_dir.join(".x0x");
        std::fs::create_dir_all(data_dir.join("x0x"))?;
        std::fs::create_dir_all(data_dir.join("x0x-bob"))?;
        std::fs::create_dir_all(data_dir.join("x0x-alice"))?;
        std::fs::create_dir_all(&default_keys)?;
        std::fs::create_dir_all(home_dir.join(".x0x-alice"))?;
        std::fs::create_dir_all(home_dir.join(".x0x-carol"))?;

        let named_paths =
            collect_purge_paths_for(Some(&data_dir), Some(&default_keys), Some("alice"))?;
        let named_stops = collect_stop_targets(&named_paths, Some("alice"))?;
        assert_eq!(named_stops, vec![Some("alice".to_string())]);
        assert_eq!(
            stop_command_args(named_stops[0].as_deref()),
            vec!["--name", "alice", "stop"]
        );

        let all_paths = collect_purge_paths_for(Some(&data_dir), Some(&default_keys), None)?;
        let all_stops = collect_stop_targets(&all_paths, None)?;
        assert_eq!(
            all_stops,
            vec![
                None,
                Some("alice".to_string()),
                Some("bob".to_string()),
                Some("carol".to_string()),
            ]
        );
        assert_eq!(stop_command_args(None), vec!["stop"]);

        Ok(())
    }

    #[test]
    fn named_purge_removes_autostart_only_when_autostart_targets_same_instance() {
        assert!(super::should_remove_autostart(None, false));
        assert!(super::should_remove_autostart(None, true));
        assert!(super::should_remove_autostart(Some("alice"), true));
        assert!(!super::should_remove_autostart(Some("alice"), false));
    }

    #[test]
    fn agent_id_confirmation_hint_errors_when_key_is_missing() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let result = agent_id_confirmation_hint(Some(&tmp.path().join(".x0x")));

        assert!(result.is_err());
        assert!(!matches!(result.as_deref(), Ok("unknown")));

        Ok(())
    }

    #[test]
    fn agent_id_confirmation_hint_errors_when_key_is_corrupt() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let key_dir = tmp.path().join(".x0x");
        std::fs::create_dir_all(&key_dir)?;
        std::fs::write(key_dir.join("agent.key"), b"not an agent key")?;

        let result = agent_id_confirmation_hint(Some(&key_dir));

        assert!(result.is_err());
        assert!(!matches!(result.as_deref(), Ok("unknown")));

        Ok(())
    }

    #[test]
    fn agent_id_confirmation_hint_returns_first_eight_hex_chars() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let key_dir = tmp.path().join(".x0x");
        std::fs::create_dir_all(&key_dir)?;

        let keypair = AgentKeypair::generate()?;
        let expected = hex::encode(&keypair.agent_id().as_bytes()[..4]);
        std::fs::write(
            key_dir.join("agent.key"),
            serialize_agent_keypair(&keypair)?,
        )?;

        assert_eq!(agent_id_confirmation_hint(Some(&key_dir))?, expected);

        Ok(())
    }

    /// Review r2 (#456): with an X0X_HOME override of arbitrary shape
    /// (e.g. `/tmp/site/x0x` — not `<parent>/.x0x`), the KEYS purge target
    /// is the override directory ITSELF; nothing may target
    /// `<parent>/.x0x`, and the confirmation hint reads the override's
    /// agent.key.
    #[test]
    fn override_shaped_x0x_home_is_purged_directly() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let site = tmp.path().join("site");
        let override_home = site.join("x0x"); // X0X_HOME=/…/site/x0x
        let decoy = site.join(".x0x"); // must NOT be targeted (does not exist)
        let sibling_instance = site.join(".x0x-alice"); // sibling instances still are
        std::fs::create_dir_all(&override_home)?;
        std::fs::create_dir_all(&sibling_instance)?;

        let paths = collect_purge_paths(None, Some(&override_home));

        assert!(paths
            .iter()
            .any(|path| path.kind == PurgePathKind::Keys && path.path == override_home));
        assert!(
            !paths.iter().any(|path| path.path == decoy),
            "the parent's .x0x must not be targeted when the override differs"
        );
        assert!(paths.iter().any(|path| {
            path.kind == PurgePathKind::InstanceKeys && path.path == sibling_instance
        }));
        Ok(())
    }

    #[test]
    fn named_purge_launchd_launcher_job_targets_instance() {
        let plain_alice = serde_json::json!({
            "Label": super::AUTOSTART_LAUNCHD_LABEL,
            "ProgramArguments": ["/usr/local/bin/x0x-launcher", "/usr/local/bin/x0xd", "--name", "alice"],
        });
        assert!(super::launchd_job_targets_instance(&plain_alice, "alice"));
        assert!(!super::launchd_job_targets_instance(&plain_alice, "bob"));

        let trial_alice = serde_json::json!({
            "Label": super::AUTOSTART_LAUNCHD_LABEL,
            "ProgramArguments": [
                "/usr/local/bin/x0x-launcher",
                "--host-root",
                "/Users/test/Library/Application Support/x0x-alice",
                "--instance",
                "alice",
                "--plan-anchor",
                "/Users/test/Library/LaunchAgents/com.saorsalabs.x0xd.anchor.json",
                "--",
                "/usr/local/bin/x0xd",
                "--name=alice",
            ],
        });
        assert!(super::launchd_job_targets_instance(&trial_alice, "alice"));
        assert!(!super::launchd_job_targets_instance(&trial_alice, "bob"));

        let trial_default = serde_json::json!({
            "Label": super::AUTOSTART_LAUNCHD_LABEL,
            "ProgramArguments": [
                "/usr/local/bin/x0x-launcher",
                "--host-root",
                "/Users/test/Library/Application Support/x0x",
                "--instance",
                "default",
                "--",
                "/usr/local/bin/x0xd",
            ],
        });
        assert!(!super::launchd_job_targets_instance(
            &trial_default,
            "alice"
        ));
    }
}
