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

/// Parse `X0X_SHOW_PARKED` (`1/true/yes/on` -> `Some(true)`, `0/false/no/off` -> `Some(false)`).
///
/// Unrecognized or non-UTF-8 values return `None` without erroring so callers fail closed.
#[must_use]
pub fn parse_show_parked_env(raw: Option<&std::ffi::OsStr>) -> Option<bool> {
    let val = raw?.to_str()?.trim().to_ascii_lowercase();
    match val.as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Resolve `show_parked` with precedence: `X0X_SHOW_PARKED` > `config.toml` > `false`.
///
/// `parse_toml_show_parked` receives the config file contents and returns the
/// parsed top-level `show_parked` boolean if present and valid.
#[must_use]
pub fn resolve_show_parked_with<F>(
    env: Option<&std::ffi::OsStr>,
    config_path: Option<&Path>,
    parse_toml_show_parked: F,
) -> bool
where
    F: FnOnce(&str) -> Option<bool>,
{
    if let Some(flag) = parse_show_parked_env(env) {
        return flag;
    }
    config_path
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| parse_toml_show_parked(&text))
        .unwrap_or(false)
}

/// Read top-level `show_parked` from a TOML config string without failing on malformed TOML.
#[must_use]
pub fn parse_show_parked_from_toml_str(content: &str) -> Option<bool> {
    let root = toml::from_str::<toml::Table>(content).ok()?;
    root.get("show_parked").and_then(toml::Value::as_bool)
}

/// Resolve `show_parked` with precedence: `X0X_SHOW_PARKED` > `config.toml` > `false`.
#[must_use]
pub fn resolve_show_parked(env: Option<&std::ffi::OsStr>, config_path: Option<&Path>) -> bool {
    resolve_show_parked_with(env, config_path, parse_show_parked_from_toml_str)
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

    #[test]
    fn parse_show_parked_env_handles_bools_and_garbage() {
        use std::ffi::OsStr;

        for truthy in ["1", "true", "TRUE", " yes ", "On"] {
            assert_eq!(
                parse_show_parked_env(Some(OsStr::new(truthy))),
                Some(true),
                "{truthy:?}"
            );
        }
        for falsy in ["0", "false", "FALSE", " No ", "off"] {
            assert_eq!(
                parse_show_parked_env(Some(OsStr::new(falsy))),
                Some(false),
                "{falsy:?}"
            );
        }
        for invalid in ["", "   ", "garbage", "2", "maybe"] {
            assert_eq!(
                parse_show_parked_env(Some(OsStr::new(invalid))),
                None,
                "{invalid:?}"
            );
        }
        assert_eq!(parse_show_parked_env(None), None);
    }

    #[test]
    fn resolve_show_parked_with_respects_precedence_and_missing_files() {
        use std::ffi::OsStr;

        let dir =
            std::env::temp_dir().join(format!("x0x-api-show-parked-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");

        let missing = dir.join("missing.toml");
        assert!(!resolve_show_parked_with(None, Some(&missing), |_| Some(
            true
        )));

        let cfg_true = dir.join("true.toml");
        std::fs::write(&cfg_true, "show_parked = true\n").expect("write true.toml");
        let parse_stub = |text: &str| {
            if text.contains("show_parked = true") {
                Some(true)
            } else if text.contains("show_parked = false") {
                Some(false)
            } else {
                None
            }
        };

        assert!(resolve_show_parked_with(None, Some(&cfg_true), parse_stub));
        assert!(!resolve_show_parked_with(
            Some(OsStr::new("0")),
            Some(&cfg_true),
            parse_stub
        ));
        assert!(resolve_show_parked_with(
            Some(OsStr::new("garbage")),
            Some(&cfg_true),
            parse_stub
        ));

        let malformed = dir.join("bad.toml");
        std::fs::write(&malformed, "show_parked = [bad").expect("write bad.toml");
        assert!(!resolve_show_parked_with(
            None,
            Some(&malformed),
            parse_stub
        ));
        assert!(resolve_show_parked_with(
            Some(OsStr::new("1")),
            Some(&malformed),
            parse_stub
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
