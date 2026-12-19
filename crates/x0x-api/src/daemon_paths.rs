//! Pure daemon data-dir and instance-name helpers shared by x0xd and the x0x CLI.

use std::path::{Path, PathBuf};

/// Return whether `name` is a valid daemon instance name (`--name`).
#[must_use]
pub fn is_valid_instance_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Default daemon data directory under `data_base` (or `/var/lib`) for an instance.
#[must_use]
pub fn default_data_dir_in(data_base: Option<&Path>, name: Option<&str>) -> PathBuf {
    let dir_name = match name {
        Some(instance) => format!("x0x-{instance}"),
        None => "x0x".to_string(),
    };
    match data_base {
        Some(base) => base.join(dir_name),
        None => Path::new("/var/lib").join(dir_name),
    }
}

/// Daemon `config.toml` path under `config_base` (or `/etc/x0x/config.toml`) for an instance.
#[must_use]
pub fn daemon_config_path_in(config_base: Option<&Path>, name: Option<&str>) -> PathBuf {
    let config_dir_name = match name {
        Some(instance) => format!("x0x-{instance}"),
        None => "x0x".to_string(),
    };
    match config_base {
        Some(base) => base.join(config_dir_name).join("config.toml"),
        None => PathBuf::from("/etc/x0x/config.toml"),
    }
}

/// Resolve the daemon data directory from parsed `instance_name` and `data_dir` config fields.
#[must_use]
pub fn resolve_daemon_data_dir_from_config(
    data_base: Option<&Path>,
    name: Option<&str>,
    config_instance_name: Option<&str>,
    config_data_dir: Option<&str>,
) -> PathBuf {
    let default_unnamed = default_data_dir_in(data_base, None);
    let effective_name: Option<&str> = match name {
        Some(n) => Some(n),
        None => config_instance_name.filter(|n| is_valid_instance_name(n)),
    };
    let configured = config_data_dir
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default_unnamed.clone());
    match effective_name {
        Some(eff) if configured == default_unnamed => default_data_dir_in(data_base, Some(eff)),
        _ => configured,
    }
}

/// Resolve the daemon data directory by reading `config.toml` and applying `parse_config`.
///
/// `parse_config` receives the file contents and returns `(instance_name, data_dir)`.
#[must_use]
pub fn resolve_daemon_data_dir_with<F>(
    config_base: Option<&Path>,
    data_base: Option<&Path>,
    name: Option<&str>,
    parse_config: F,
) -> PathBuf
where
    F: FnOnce(&str) -> (Option<String>, Option<String>),
{
    let config_path = daemon_config_path_in(config_base, name);
    let parsed = std::fs::read_to_string(config_path)
        .ok()
        .map(|text| parse_config(&text));
    let config_instance_name = parsed
        .as_ref()
        .and_then(|(instance_name, _)| instance_name.as_deref());
    let config_data_dir = parsed
        .as_ref()
        .and_then(|(_, data_dir)| data_dir.as_deref());
    resolve_daemon_data_dir_from_config(data_base, name, config_instance_name, config_data_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_instance_name_checks_length_and_characters() {
        assert!(is_valid_instance_name("alice"));
        assert!(is_valid_instance_name("a1-b2"));
        assert!(!is_valid_instance_name(""));
        assert!(!is_valid_instance_name("-alice"));
        assert!(!is_valid_instance_name("alice_1"));
        assert!(!is_valid_instance_name("alice/bob"));
        assert!(!is_valid_instance_name(&"a".repeat(65)));
        assert!(is_valid_instance_name(&"a".repeat(64)));
    }

    #[test]
    fn default_and_config_paths_handle_bases_and_instance_names() {
        let data_base = Path::new("/tmp/data");
        let config_base = Path::new("/tmp/config");

        assert_eq!(
            default_data_dir_in(Some(data_base), None),
            PathBuf::from("/tmp/data/x0x")
        );
        assert_eq!(
            default_data_dir_in(Some(data_base), Some("alice")),
            PathBuf::from("/tmp/data/x0x-alice")
        );
        assert_eq!(
            default_data_dir_in(None, Some("alice")),
            PathBuf::from("/var/lib/x0x-alice")
        );

        assert_eq!(
            daemon_config_path_in(Some(config_base), None),
            PathBuf::from("/tmp/config/x0x/config.toml")
        );
        assert_eq!(
            daemon_config_path_in(Some(config_base), Some("alice")),
            PathBuf::from("/tmp/config/x0x-alice/config.toml")
        );
        assert_eq!(
            daemon_config_path_in(None, Some("alice")),
            PathBuf::from("/etc/x0x/config.toml")
        );
    }

    #[test]
    fn resolve_daemon_data_dir_from_config_honors_overrides_and_instance_names() {
        let data_base = Path::new("/tmp/data");

        assert_eq!(
            resolve_daemon_data_dir_from_config(Some(data_base), None, None, None),
            PathBuf::from("/tmp/data/x0x")
        );
        assert_eq!(
            resolve_daemon_data_dir_from_config(Some(data_base), Some("alice"), None, None),
            PathBuf::from("/tmp/data/x0x-alice")
        );
        assert_eq!(
            resolve_daemon_data_dir_from_config(
                Some(data_base),
                Some("alice"),
                None,
                Some("/tmp/custom-alice"),
            ),
            PathBuf::from("/tmp/custom-alice")
        );
        assert_eq!(
            resolve_daemon_data_dir_from_config(Some(data_base), Some("alice"), None, Some("")),
            PathBuf::from("/tmp/data/x0x-alice")
        );
        assert_eq!(
            resolve_daemon_data_dir_from_config(Some(data_base), None, Some("carol"), None),
            PathBuf::from("/tmp/data/x0x-carol")
        );
        assert_eq!(
            resolve_daemon_data_dir_from_config(Some(data_base), None, Some("../bad"), None),
            PathBuf::from("/tmp/data/x0x")
        );
    }
}
