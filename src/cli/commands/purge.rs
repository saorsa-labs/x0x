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
    crate::server::validate_instance_name(name)?;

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
    crate::server::validate_instance_name(name)?;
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
        crate::server::validate_instance_name(name)?;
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
                        if crate::server::validate_instance_name(inst).is_ok() {
                            named.insert(inst.to_string());
                        }
                    }
                }
            }
            PurgePathKind::InstanceKeys => {
                if let Some(dir_name) = purge_path.path.file_name().and_then(|n| n.to_str()) {
                    if let Some(inst) = dir_name.strip_prefix(".x0x-") {
                        if crate::server::validate_instance_name(inst).is_ok() {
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
}
