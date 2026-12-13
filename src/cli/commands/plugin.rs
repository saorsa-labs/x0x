//! Companion plugin installation and lifecycle CLI commands (`x0x plugin ...`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use serde::Serialize;
use x0x_api::plugins::{
    canonical_plugin_name, fae_config_path, fae_dir, fae_socket_path, plugins_dir,
    plugins_lock_path, read_plugins_lock, render_fae_toml, write_plugins_lock, FaePluginConfig,
    PluginInstallRecord, DEFAULT_FAE_MODEL, DEFAULT_FAE_REPO_URL, FAE_PLUGIN_ID,
};

use crate::cli::{print_value, OutputFormat};

/// Outcome emitted by `x0x plugin install`.
#[derive(Debug, Clone, Serialize)]
pub struct PluginInstallOutcome {
    /// Canonical plugin identifier.
    pub id: String,
    /// Source repository URL or local directory path.
    pub source: String,
    /// Installed checkout path.
    pub install_dir: String,
    /// Isolated Python virtual environment path, if created.
    pub venv_dir: Option<String>,
    /// Written plugin TOML configuration path.
    pub config_path: String,
    /// Unix domain socket path for the plugin sidecar.
    pub socket_path: String,
    /// Model identifier configured for the plugin.
    pub model: String,
}

/// Summary row emitted by `x0x plugin list`.
#[derive(Debug, Clone, Serialize)]
pub struct PluginListOutcome {
    /// Installed plugin records.
    pub plugins: Vec<PluginInstallRecord>,
}

/// Outcome emitted by `x0x plugin status <name>`.
#[derive(Debug, Clone, Serialize)]
pub struct PluginStatusOutcome {
    /// Canonical plugin identifier.
    pub id: String,
    /// Whether the plugin is recorded in `plugins.lock` and present on disk.
    pub installed: bool,
    /// Whether the plugin config file exists on disk.
    pub config_exists: bool,
    /// Whether the plugin Unix socket is present on disk.
    pub socket_present: bool,
    /// Full lock record when installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<PluginInstallRecord>,
}

/// Outcome emitted by `x0x plugin remove <name>`.
#[derive(Debug, Clone, Serialize)]
pub struct PluginRemoveOutcome {
    /// Canonical plugin identifier.
    pub id: String,
    /// Whether an installation record was removed.
    pub removed: bool,
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("create {}", dst.display()))?;
    for entry in fs::read_dir(src).with_context(|| format!("read {}", src.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | ".venv" | "data" | "artifacts" | "__pycache__"
        ) {
            continue;
        }
        let target = dst.join(&name);
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), &target).with_context(|| {
                format!("copy {} -> {}", entry.path().display(), target.display())
            })?;
        }
    }
    Ok(())
}

fn run_step(program: &str, args: &[&str], cwd: Option<&Path>) -> Result<()> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd
        .output()
        .with_context(|| format!("failed to execute `{program}`"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        anyhow::bail!(
            "`{program} {}` exited with {}: {}",
            args.join(" "),
            output.status,
            if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            }
        );
    }
    Ok(())
}

/// Options for `x0x plugin install`.
#[derive(Debug, Clone)]
pub struct PluginInstallOpts<'a> {
    /// Plugin identifier (`fae` or alias `personal-helper`).
    pub name: &'a str,
    /// Optional git repository URL override.
    pub repo: Option<&'a str>,
    /// Optional local source checkout directory.
    pub from_path: Option<&'a Path>,
    /// Skip Python virtual environment creation.
    pub skip_venv: bool,
    /// Base model identifier override.
    pub model: Option<&'a str>,
    /// Optional LoRA adapter path override.
    pub adapter: Option<&'a Path>,
}

/// `x0x plugin install <name>` — clone/update plugin repo, create isolated uv venv, and write default config.
pub fn install(x0x_home: &Path, opts: &PluginInstallOpts<'_>, format: OutputFormat) -> Result<()> {
    let id = canonical_plugin_name(opts.name).map_err(|e| anyhow::anyhow!(e))?;
    if id != FAE_PLUGIN_ID {
        anyhow::bail!("unsupported plugin `{id}`");
    }

    let install_dir = fae_dir(x0x_home);
    let plugins_root = plugins_dir(x0x_home);
    fs::create_dir_all(&plugins_root)
        .with_context(|| format!("create {}", plugins_root.display()))?;

    let source_label = if let Some(local_src) = opts.from_path {
        if !local_src.exists() {
            anyhow::bail!("--from-path does not exist: {}", local_src.display());
        }
        if install_dir.exists() {
            fs::remove_dir_all(&install_dir)
                .with_context(|| format!("clean {}", install_dir.display()))?;
        }
        copy_dir_recursive(local_src, &install_dir)?;
        local_src.display().to_string()
    } else {
        let repo_url = opts.repo.unwrap_or(DEFAULT_FAE_REPO_URL);
        if install_dir.join(".git").exists() {
            run_step("git", &["pull", "--ff-only"], Some(&install_dir))?;
        } else {
            if install_dir.exists() {
                fs::remove_dir_all(&install_dir)
                    .with_context(|| format!("clean {}", install_dir.display()))?;
            }
            let dest = install_dir.display().to_string();
            run_step("git", &["clone", "--depth", "1", repo_url, &dest], None)?;
        }
        repo_url.to_string()
    };

    let venv_dir = if opts.skip_venv {
        None
    } else {
        let venv = install_dir.join(".venv");
        let venv_str = venv.display().to_string();
        if which::which("uv").is_ok() {
            run_step(
                "uv",
                &["venv", "--python", "3.12", &venv_str],
                Some(&install_dir),
            )?;
            let py = venv.join("bin").join("python");
            let py_str = py.display().to_string();
            run_step(
                "uv",
                &["pip", "install", "--python", &py_str, "-e", "."],
                Some(&install_dir),
            )?;
        } else {
            run_step("python3", &["-m", "venv", &venv_str], Some(&install_dir))?;
            let pip = venv.join("bin").join("pip");
            let pip_str = pip.display().to_string();
            run_step(&pip_str, &["install", "-e", "."], Some(&install_dir))?;
        }
        Some(venv)
    };

    let cfg = FaePluginConfig {
        enabled: true,
        model: opts.model.unwrap_or(DEFAULT_FAE_MODEL).to_string(),
        adapter_path: opts.adapter.map(PathBuf::from),
        ..FaePluginConfig::default()
    };
    cfg.validate().map_err(|e| anyhow::anyhow!(e))?;

    let cfg_path = fae_config_path(x0x_home);
    fs::write(&cfg_path, render_fae_toml(&cfg, x0x_home))
        .with_context(|| format!("write {}", cfg_path.display()))?;

    let sock_path = fae_socket_path(x0x_home);
    let lock_path = plugins_lock_path(x0x_home);
    let mut lock = read_plugins_lock(&lock_path).map_err(|e| anyhow::anyhow!(e))?;
    let record = PluginInstallRecord {
        id: id.to_string(),
        source: source_label.clone(),
        install_dir: install_dir.clone(),
        venv_dir: venv_dir.clone(),
        config_path: cfg_path.clone(),
        socket_path: sock_path.clone(),
        model: cfg.model.clone(),
        adapter_path: cfg.adapter_path.clone(),
    };
    lock.plugins.insert(id.to_string(), record);
    write_plugins_lock(&lock_path, &lock).map_err(|e| anyhow::anyhow!(e))?;

    let outcome = PluginInstallOutcome {
        id: id.to_string(),
        source: source_label,
        install_dir: install_dir.display().to_string(),
        venv_dir: venv_dir.map(|v| v.display().to_string()),
        config_path: cfg_path.display().to_string(),
        socket_path: sock_path.display().to_string(),
        model: cfg.model,
    };
    if matches!(format, OutputFormat::Json) {
        let val = serde_json::to_value(&outcome)?;
        print_value(format, &val);
    } else {
        println!(
            "Installed plugin `{}` from {} -> {}",
            outcome.id, outcome.source, outcome.install_dir
        );
        println!("Config written: {}", outcome.config_path);
        println!("Start voice helper with: x0x voice start");
    }
    Ok(())
}

/// `x0x plugin list` — list installed companion plugins from `plugins.lock`.
pub fn list(x0x_home: &Path, format: OutputFormat) -> Result<()> {
    let lock = read_plugins_lock(&plugins_lock_path(x0x_home)).map_err(|e| anyhow::anyhow!(e))?;
    let plugins: Vec<PluginInstallRecord> = lock.plugins.into_values().collect();
    if matches!(format, OutputFormat::Json) {
        let val = serde_json::to_value(&PluginListOutcome { plugins })?;
        print_value(format, &val);
    } else if plugins.is_empty() {
        println!("No x0x plugins installed. Install Fae with: x0x plugin install fae");
    } else {
        for p in &plugins {
            println!("{} ({}) -> {}", p.id, p.model, p.install_dir.display());
        }
    }
    Ok(())
}

/// `x0x plugin status <name>` — inspect installation and sidecar state for a plugin.
pub fn status(x0x_home: &Path, name: &str, format: OutputFormat) -> Result<()> {
    let id = canonical_plugin_name(name).map_err(|e| anyhow::anyhow!(e))?;
    let lock = read_plugins_lock(&plugins_lock_path(x0x_home)).map_err(|e| anyhow::anyhow!(e))?;
    let record = lock.plugins.get(id).cloned();
    let installed = record.as_ref().is_some_and(|r| r.install_dir.exists());
    let cfg_exists = fae_config_path(x0x_home).exists();
    let sock_exists = fae_socket_path(x0x_home).exists();

    let out = PluginStatusOutcome {
        id: id.to_string(),
        installed,
        config_exists: cfg_exists,
        socket_present: sock_exists,
        record,
    };
    if matches!(format, OutputFormat::Json) {
        let val = serde_json::to_value(&out)?;
        print_value(format, &val);
    } else {
        println!(
            "plugin {}: installed={}, config={}, socket_active={}",
            out.id, out.installed, out.config_exists, out.socket_present
        );
    }
    Ok(())
}

/// `x0x plugin remove <name>` — remove an installed plugin checkout and lockfile entry.
pub fn remove(x0x_home: &Path, name: &str, format: OutputFormat) -> Result<()> {
    let id = canonical_plugin_name(name).map_err(|e| anyhow::anyhow!(e))?;
    let lock_path = plugins_lock_path(x0x_home);
    let mut lock = read_plugins_lock(&lock_path).map_err(|e| anyhow::anyhow!(e))?;
    let removed_rec = lock.plugins.remove(id);
    if let Some(rec) = &removed_rec {
        if rec.install_dir.exists() {
            fs::remove_dir_all(&rec.install_dir)
                .with_context(|| format!("remove {}", rec.install_dir.display()))?;
        }
        write_plugins_lock(&lock_path, &lock).map_err(|e| anyhow::anyhow!(e))?;
    }
    let out = PluginRemoveOutcome {
        id: id.to_string(),
        removed: removed_rec.is_some(),
    };
    if matches!(format, OutputFormat::Json) {
        let val = serde_json::to_value(&out)?;
        print_value(format, &val);
    } else if out.removed {
        println!("Removed plugin `{}`.", out.id);
    } else {
        println!("Plugin `{}` is not installed.", out.id);
    }
    Ok(())
}
