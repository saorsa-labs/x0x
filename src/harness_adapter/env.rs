//! Environment plan construction and never-pass scrub lists for harness wakes.

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path};

use super::builtin::{all_builtin_auth_env_vars, all_builtin_session_markers, ForeignTextOnlySpec};
use super::plan::PlanError;

/// Validates that `rel` is a non-empty relative path containing only normal components.
pub(crate) fn validate_safe_rel_path(rel: &str) -> Result<&Path, PlanError> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(PlanError::InvalidConfigPath(format!(
            "config path {rel:?} must be non-empty and contain no NUL bytes"
        )));
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(PlanError::InvalidConfigPath(format!(
            "config path {rel:?} must be relative"
        )));
    }
    let mut saw_component = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => saw_component = true,
            _ => {
                return Err(PlanError::InvalidConfigPath(format!(
                    "config path {rel:?} must contain only normal components"
                )));
            }
        }
    }
    if !saw_component {
        return Err(PlanError::InvalidConfigPath(format!(
            "config path {rel:?} must contain at least one path component"
        )));
    }
    Ok(path)
}

/// Environment variable set on every x0x-managed harness wake.
pub(crate) const X0X_HARNESS_WAKE_ENV: &str = "X0X_HARNESS_WAKE";

/// Base environment variables allowed through cross-owner env clearing on Unix.
pub(crate) const UNIX_BASE_ENV_VARS: &[&str] = &["HOME", "USER", "XDG_CONFIG_HOME"];

/// Base environment variables allowed through cross-owner env clearing on Windows.
pub(crate) const WINDOWS_BASE_ENV_VARS: &[&str] = &[
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
];

/// Environment variable prefixes that must NEVER be passed to a cross-owner child.
///
/// Checked in addition to the allowlist so a future built-in spec cannot accidentally
/// re-export daemon credentials, cloud keys, or dynamic-linker overrides.
pub(crate) const NEVER_PASS_PREFIXES: &[&str] = &[
    "X0X_",
    "AWS_",
    "AZURE_",
    "GOOGLE_APPLICATION_",
    "GCP_",
    "GCLOUD_",
    "CLOUDSDK_",
    "CLOUDFLARE_",
    "DIGITALOCEAN_",
    "SSH_",
    "GPG_",
    "DOCKER_",
    "KUBE",
    "VAULT_",
    "OP_",
    "NPM_",
    "CARGO_REGISTRY",
    "TWINE_",
    "PYPI_",
    "LD_",
    "DYLD_",
    "BUNDLE_",
    "TF_VAR_",
    "ANSIBLE_",
    "NUGET_",
];

/// Exact environment variable names that must NEVER be passed to a cross-owner child.
pub(crate) const NEVER_PASS_EXACT: &[&str] = &[
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GPG_AGENT_INFO",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_PAT",
    "COPILOT_GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "HF_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
    "KUBECONFIG",
    "NETRC",
    "RIDER_TOKEN",
    "CODEX_SANDBOX",
    "STRIPE_API_KEY",
    "DATABASE_URL",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "RUBYOPT",
    "PERL5OPT",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "PROMPT_COMMAND",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "GIT_ASKPASS",
    "SUDO_ASKPASS",
    "BW_SESSION",
    "PYTHONHOME",
    "PERL5LIB",
    "GEM_HOME",
    "GEM_PATH",
    "HOMEBREW_GITHUB_API_TOKEN",
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "DENO_AUTH_TOKENS",
    "COMPOSER_AUTH",
    "FACTORY_API_KEY",
];

/// Environment delta applied to a child `Command` before spawning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EnvPlan {
    /// Same-owner wake: inherit the daemon environment, set wake/PATH overrides, and
    /// remove verified session markers.
    Inherit {
        /// Key-value pairs applied via `cmd.env(k, v)`.
        set: Vec<(OsString, OsString)>,
        /// Variable names removed via `cmd.env_remove(k)`.
        remove: Vec<String>,
    },
    /// Cross-owner wake: `cmd.env_clear()`, then set only the explicit allowlist.
    Cleared {
        /// Exact key-value pairs applied after `cmd.env_clear()`.
        set: Vec<(OsString, OsString)>,
    },
}

/// Returns whether `name` is forbidden by the cross-owner never-pass list.
///
/// The literal `X0X_HARNESS_WAKE` is exempt because the adapter sets it to `"1"` itself.
pub(crate) fn is_never_pass_env(name: &str) -> bool {
    if name == X0X_HARNESS_WAKE_ENV {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    NEVER_PASS_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
        || NEVER_PASS_EXACT.iter().any(|&exact| upper == exact)
}

/// Returns whether `name` is protected and therefore forbidden in a custom profile's
/// `session_marker_env` list (F1).
pub(crate) fn is_protected_custom_session_marker(name: &str) -> bool {
    if name.eq_ignore_ascii_case("PATH") || name.eq_ignore_ascii_case(X0X_HARNESS_WAKE_ENV) {
        return true;
    }
    if UNIX_BASE_ENV_VARS
        .iter()
        .chain(WINDOWS_BASE_ENV_VARS.iter())
        .any(|v| v.eq_ignore_ascii_case(name))
    {
        return true;
    }
    all_builtin_auth_env_vars()
        .into_iter()
        .any(|v| v.eq_ignore_ascii_case(name))
}

/// Builds the same-owner [`EnvPlan`] (`Inherit`), setting `X0X_HARNESS_WAKE=1` and `PATH`
/// (when present) and removing all built-in session markers plus `extra_markers`.
///
/// Design note: [`super::plan::plan_launch`] intentionally passes only the resolved
/// profile's own `session_marker_env` as `extra_markers` alongside the union of all
/// built-in session markers, rather than scanning unrelated custom TOML files on disk on
/// every wake (keeping `plan_launch` pure and I/O-free).
pub(crate) fn same_owner_env(child_path: Option<&OsStr>, extra_markers: &[String]) -> EnvPlan {
    let mut set = vec![(OsString::from(X0X_HARNESS_WAKE_ENV), OsString::from("1"))];
    if let Some(path) = child_path {
        set.push((OsString::from("PATH"), path.to_os_string()));
    }

    let mut remove: Vec<String> = all_builtin_session_markers()
        .into_iter()
        .map(str::to_string)
        .collect();
    for marker in extra_markers {
        if !remove.iter().any(|existing| existing == marker) {
            remove.push(marker.clone());
        }
    }

    EnvPlan::Inherit { set, remove }
}

/// Builds the cross-owner [`EnvPlan`] (`Cleared`), matching #2638 `build_foreign_scrubbed_env`
/// plus optional `config_dir_env` isolation and hard-failing with [`PlanError::DeniedEnv`] on
/// any collision with the never-pass list.
pub(crate) fn cross_owner_env(
    spec: ForeignTextOnlySpec,
    child_path: Option<&OsStr>,
    temp_cwd: &Path,
    lookup_env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<EnvPlan, PlanError> {
    let mut vars: Vec<(OsString, OsString)> = Vec::new();
    let push_unique = |vars: &mut Vec<(OsString, OsString)>, key: &str, value: OsString| {
        let k = OsString::from(key);
        if !vars.iter().any(|(existing, _)| existing == &k) {
            vars.push((k, value));
        }
    };
    let set_var = |vars: &mut Vec<(OsString, OsString)>, key: &str, value: OsString| {
        let k = OsString::from(key);
        if let Some((_, existing_val)) = vars.iter_mut().find(|(existing, _)| existing == &k) {
            *existing_val = value;
        } else {
            vars.push((k, value));
        }
    };

    if let Some(path) = child_path {
        push_unique(&mut vars, "PATH", path.to_os_string());
    }
    push_unique(&mut vars, X0X_HARNESS_WAKE_ENV, OsString::from("1"));

    if spec.isolate_home {
        #[cfg(unix)]
        {
            push_unique(&mut vars, "HOME", temp_cwd.join(".home").into_os_string());
            if !is_never_pass_env("USER") {
                if let Some(val) = lookup_env("USER") {
                    push_unique(&mut vars, "USER", val);
                }
            }
            push_unique(
                &mut vars,
                "XDG_CONFIG_HOME",
                temp_cwd.join(".xdg").into_os_string(),
            );
        }
        #[cfg(windows)]
        {
            push_unique(
                &mut vars,
                "USERPROFILE",
                temp_cwd.join(".home").into_os_string(),
            );
            let xdg = temp_cwd.join(".xdg").into_os_string();
            push_unique(&mut vars, "APPDATA", xdg.clone());
            push_unique(&mut vars, "LOCALAPPDATA", xdg);
            for &key in &["SYSTEMROOT", "TEMP", "TMP"] {
                if is_never_pass_env(key) {
                    return Err(PlanError::DeniedEnv(key.to_string()));
                }
                if let Some(val) = lookup_env(key) {
                    push_unique(&mut vars, key, val);
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            push_unique(&mut vars, "HOME", temp_cwd.join(".home").into_os_string());
            push_unique(
                &mut vars,
                "XDG_CONFIG_HOME",
                temp_cwd.join(".xdg").into_os_string(),
            );
        }
    } else {
        #[cfg(unix)]
        let base_vars = UNIX_BASE_ENV_VARS;
        #[cfg(windows)]
        let base_vars = WINDOWS_BASE_ENV_VARS;
        #[cfg(not(any(unix, windows)))]
        let base_vars = UNIX_BASE_ENV_VARS;

        for &key in base_vars {
            if is_never_pass_env(key) {
                return Err(PlanError::DeniedEnv(key.to_string()));
            }
            if let Some(val) = lookup_env(key) {
                push_unique(&mut vars, key, val);
            }
        }
    }

    for &key in spec.auth_env_vars {
        if is_never_pass_env(key) || key.eq_ignore_ascii_case(X0X_HARNESS_WAKE_ENV) {
            return Err(PlanError::DeniedEnv(key.to_string()));
        }
        if let Some(val) = lookup_env(key) {
            push_unique(&mut vars, key, val);
        }
    }

    let cfg_root = temp_cwd.join(".cfg");
    if let Some(cfg_var) = spec.config_dir_env {
        if is_never_pass_env(cfg_var) || cfg_var.eq_ignore_ascii_case(X0X_HARNESS_WAKE_ENV) {
            return Err(PlanError::DeniedEnv(cfg_var.to_string()));
        }
        set_var(&mut vars, cfg_var, cfg_root.clone().into_os_string());
    }

    for entry in spec.config_file_env {
        if is_never_pass_env(entry.env_var)
            || entry.env_var.eq_ignore_ascii_case(X0X_HARNESS_WAKE_ENV)
        {
            return Err(PlanError::DeniedEnv(entry.env_var.to_string()));
        }
        let rel = validate_safe_rel_path(entry.rel_path)?;
        set_var(
            &mut vars,
            entry.env_var,
            cfg_root.join(rel).into_os_string(),
        );
    }

    Ok(EnvPlan::Cleared { set: vars })
}
