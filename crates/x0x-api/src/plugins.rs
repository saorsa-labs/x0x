//! Shared plugin configuration, registry lockfile, and path helpers for x0x companion plugins.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Canonical plugin identifier for `x0x-Fae`.
pub const FAE_PLUGIN_ID: &str = "fae";

/// Backward-compatible alias for `x0x-Fae`.
pub const PERSONAL_HELPER_ALIAS: &str = "personal-helper";

/// Default GitHub repository URL for `x0x-Fae`.
pub const DEFAULT_FAE_REPO_URL: &str = "https://github.com/saorsa-labs/x0x-Fae.git";

/// Default model identifier for `x0x-Fae`.
pub const DEFAULT_FAE_MODEL: &str = "Qwen/Qwen3-Omni-30B-A3B-Instruct";

/// Default speaker voice for the frozen Talker.
pub const DEFAULT_FAE_SPEAKER: &str = "Chelsie";

/// Default wake phrase when `trigger_mode = "wake_word"`.
pub const DEFAULT_FAE_WAKE_WORD: &str = "hey fae";

/// Supported microphone activation modes for `x0x-Fae` (ADR-A13).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaeTriggerMode {
    /// Explicit local push-to-talk (safe default per ADR-A13).
    #[default]
    PushToTalk,
    /// Wake-word activation after explicit local user start.
    WakeWord,
    /// Continuous local VAD listening after explicit local user start.
    AlwaysListening,
}

impl FaeTriggerMode {
    /// Wire/TOML string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PushToTalk => "push_to_talk",
            Self::WakeWord => "wake_word",
            Self::AlwaysListening => "always_listening",
        }
    }
}

/// Configuration for the `[plugins.fae]` (alias `[plugins.personal_helper]`) section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaePluginConfig {
    /// Whether the Fae plugin is enabled on this node.
    #[serde(default)]
    pub enabled: bool,

    /// Microphone trigger mode (`push_to_talk`, `wake_word`, `always_listening`).
    #[serde(default)]
    pub trigger_mode: FaeTriggerMode,

    /// Wake word used when `trigger_mode = "wake_word"`.
    #[serde(default = "default_wake_word")]
    pub wake_word: String,

    /// Inference backend (`transformers`, `vllm`, `mlx`, or `mock`).
    #[serde(default = "default_backend")]
    pub backend: String,

    /// Base multimodal model repository or local directory.
    #[serde(default = "default_model")]
    pub model: String,

    /// Optional Thinker+AuT LoRA adapter path.
    #[serde(default)]
    pub adapter_path: Option<PathBuf>,

    /// Optional 4-bit quantized merged checkpoint path.
    #[serde(default)]
    pub quantized_model_path: Option<PathBuf>,

    /// Optional Unix domain socket path override (`~/.x0x/plugins/fae/fae.sock`).
    #[serde(default)]
    pub socket_path: Option<PathBuf>,

    /// Optional OS microphone device name.
    #[serde(default)]
    pub input_device: Option<String>,

    /// Optional OS audio output device name.
    #[serde(default)]
    pub output_device: Option<String>,

    /// Talker voice (`Chelsie`, `Ethan`, or `Aiden`).
    #[serde(default = "default_speaker")]
    pub speaker: String,

    /// Optional Named Group ID for "the Fae" cooperative circle.
    #[serde(default)]
    pub circle_group_id: Option<String>,

    /// CRDT KV store name used for Fae Diary entries.
    #[serde(default = "default_diary_store_name")]
    pub diary_store_name: String,

    /// Upstream git repository URL for `x0x-Fae`.
    #[serde(default = "default_repo_url")]
    pub repo_url: String,
}

fn default_wake_word() -> String {
    DEFAULT_FAE_WAKE_WORD.to_string()
}

fn default_backend() -> String {
    "transformers".to_string()
}

fn default_model() -> String {
    DEFAULT_FAE_MODEL.to_string()
}

fn default_speaker() -> String {
    DEFAULT_FAE_SPEAKER.to_string()
}

fn default_diary_store_name() -> String {
    "fae.diary".to_string()
}

fn default_repo_url() -> String {
    DEFAULT_FAE_REPO_URL.to_string()
}

impl Default for FaePluginConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            trigger_mode: FaeTriggerMode::default(),
            wake_word: default_wake_word(),
            backend: default_backend(),
            model: default_model(),
            adapter_path: None,
            quantized_model_path: None,
            socket_path: None,
            input_device: None,
            output_device: None,
            speaker: default_speaker(),
            circle_group_id: None,
            diary_store_name: default_diary_store_name(),
            repo_url: default_repo_url(),
        }
    }
}

impl FaePluginConfig {
    /// Validate `[plugins.fae]` settings.
    ///
    /// # Errors
    /// Returns an error string when `wake_word`, `speaker`, or `backend` is invalid.
    pub fn validate(&self) -> Result<(), String> {
        if self.trigger_mode == FaeTriggerMode::WakeWord && self.wake_word.trim().is_empty() {
            return Err("`wake_word` cannot be empty when `trigger_mode = \"wake_word\"`".into());
        }
        if !matches!(self.speaker.as_str(), "Chelsie" | "Ethan" | "Aiden") {
            return Err(format!(
                "unsupported Fae speaker `{}`; expected Chelsie, Ethan, or Aiden",
                self.speaker
            ));
        }
        if !matches!(
            self.backend.as_str(),
            "transformers" | "vllm" | "mlx" | "mock"
        ) {
            return Err(format!(
                "unsupported Fae backend `{}`; expected transformers, vllm, mlx, or mock",
                self.backend
            ));
        }
        if self.diary_store_name.trim().is_empty() {
            return Err("`diary_store_name` cannot be empty".into());
        }
        Ok(())
    }
}

/// Top-level `[plugins]` table in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginsConfig {
    /// Configuration for `[plugins.fae]` (also accepts `[plugins.personal_helper]`).
    #[serde(default, alias = "personal_helper")]
    pub fae: Option<FaePluginConfig>,
}

impl PluginsConfig {
    /// Validate all configured plugins.
    ///
    /// # Errors
    /// Returns the validation failure from any configured plugin section.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(fae) = &self.fae {
            fae.validate()?;
        }
        Ok(())
    }
}

/// Lockfile record for one installed companion plugin (`~/.x0x/plugins/plugins.lock`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginInstallRecord {
    /// Canonical plugin ID (e.g. `fae`).
    pub id: String,
    /// Source repository or local path used to install the plugin.
    pub source: String,
    /// Checkout directory on disk.
    pub install_dir: PathBuf,
    /// Path to the plugin's isolated virtual environment, if created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub venv_dir: Option<PathBuf>,
    /// Path to the plugin's TOML config file.
    pub config_path: PathBuf,
    /// Unix domain socket path for sidecar control.
    pub socket_path: PathBuf,
    /// Base model configured at install time.
    pub model: String,
    /// Optional LoRA adapter path configured at install time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_path: Option<PathBuf>,
}

/// Lockfile tracking installed x0x companion plugins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginsLock {
    /// Lockfile format version.
    pub version: u32,
    /// Installed plugins keyed by canonical ID.
    #[serde(default)]
    pub plugins: BTreeMap<String, PluginInstallRecord>,
}

/// Normalize a user-supplied plugin name or alias to its canonical ID.
///
/// # Errors
/// Returns an error when the plugin name is not recognized.
pub fn canonical_plugin_name(name: &str) -> Result<&'static str, String> {
    match name.trim().to_ascii_lowercase().as_str() {
        "fae" | "x0x-fae" | "personal-helper" | "personal_helper" => Ok(FAE_PLUGIN_ID),
        other => Err(format!(
            "unknown plugin `{other}`; supported plugins: {FAE_PLUGIN_ID} (alias: {PERSONAL_HELPER_ALIAS})"
        )),
    }
}

/// Return `<x0x_home>/plugins`.
#[must_use]
pub fn plugins_dir(x0x_home: &Path) -> PathBuf {
    x0x_home.join("plugins")
}

/// Return `<x0x_home>/plugins/fae`.
#[must_use]
pub fn fae_dir(x0x_home: &Path) -> PathBuf {
    plugins_dir(x0x_home).join(FAE_PLUGIN_ID)
}

/// Return `<x0x_home>/plugins/fae.toml`.
#[must_use]
pub fn fae_config_path(x0x_home: &Path) -> PathBuf {
    plugins_dir(x0x_home).join("fae.toml")
}

/// Return `<x0x_home>/plugins/fae/fae.sock`.
#[must_use]
pub fn fae_socket_path(x0x_home: &Path) -> PathBuf {
    fae_dir(x0x_home).join("fae.sock")
}

/// Return `<x0x_home>/plugins/fae/fae.pid`.
#[must_use]
pub fn fae_pid_path(x0x_home: &Path) -> PathBuf {
    fae_dir(x0x_home).join("fae.pid")
}

/// Return `<x0x_home>/plugins/plugins.lock`.
#[must_use]
pub fn plugins_lock_path(x0x_home: &Path) -> PathBuf {
    plugins_dir(x0x_home).join("plugins.lock")
}

/// Render a clean `fae.toml` document for `~/.x0x/plugins/fae.toml`.
#[must_use]
pub fn render_fae_toml(cfg: &FaePluginConfig, x0x_home: &Path) -> String {
    let socket = cfg
        .socket_path
        .clone()
        .unwrap_or_else(|| fae_socket_path(x0x_home));
    let pid = fae_pid_path(x0x_home);
    let mut lines = vec![
        "# x0x-Fae plugin configuration".to_string(),
        format!("enabled = {}", cfg.enabled),
        "name = \"Fae\"".to_string(),
        format!("trigger_mode = \"{}\"", cfg.trigger_mode.as_str()),
        format!("wake_word = {:?}", cfg.wake_word),
        format!("backend = {:?}", cfg.backend),
        format!("model = {:?}", cfg.model),
        format!("speaker = {:?}", cfg.speaker),
        format!("diary_store_name = {:?}", cfg.diary_store_name),
        format!("socket_path = {:?}", socket.display().to_string()),
        format!("pid_path = {:?}", pid.display().to_string()),
    ];
    if let Some(adapter) = &cfg.adapter_path {
        lines.push(format!(
            "adapter_path = {:?}",
            adapter.display().to_string()
        ));
    }
    if let Some(quant) = &cfg.quantized_model_path {
        lines.push(format!(
            "quantized_model_path = {:?}",
            quant.display().to_string()
        ));
    }
    if let Some(dev) = &cfg.input_device {
        lines.push(format!("input_device = {:?}", dev));
    }
    if let Some(dev) = &cfg.output_device {
        lines.push(format!("output_device = {:?}", dev));
    }
    if let Some(gid) = &cfg.circle_group_id {
        lines.push(format!("circle_group_id = {:?}", gid));
    }
    lines.push(String::new());
    lines.join("\n")
}

/// Read `plugins.lock`, returning an empty lock when the file does not exist yet.
///
/// # Errors
/// Returns an error if the lockfile exists but cannot be read or parsed as JSON.
pub fn read_plugins_lock(path: &Path) -> Result<PluginsLock, String> {
    if !path.exists() {
        return Ok(PluginsLock {
            version: 1,
            plugins: BTreeMap::new(),
        });
    }
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid {}: {e}", path.display()))
}

/// Atomically write `plugins.lock`.
///
/// # Errors
/// Returns an error if parent directories or file writes fail.
pub fn write_plugins_lock(path: &Path, lock: &PluginsLock) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("lockfile path {} has no parent", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    let json = serde_json::to_string_pretty(lock)
        .map_err(|e| format!("failed to serialize plugins lock: {e}"))?;
    let tmp = parent.join(format!(".plugins.lock.{}.tmp", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
        f.write_all(json.as_bytes())
            .and_then(|()| f.write_all(b"\n"))
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("failed to move {} into place: {e}", tmp.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_name_accepts_fae_and_personal_helper_alias() {
        assert_eq!(canonical_plugin_name("fae"), Ok("fae"));
        assert_eq!(canonical_plugin_name("x0x-fae"), Ok("fae"));
        assert_eq!(canonical_plugin_name("personal-helper"), Ok("fae"));
        assert_eq!(canonical_plugin_name("personal_helper"), Ok("fae"));
        assert!(canonical_plugin_name("unknown").is_err());
    }

    #[test]
    fn fae_config_validation_rejects_empty_wake_word_or_bad_speaker() {
        let mut cfg = FaePluginConfig::default();
        assert!(cfg.validate().is_ok());

        cfg.trigger_mode = FaeTriggerMode::WakeWord;
        cfg.wake_word = "   ".to_string();
        assert!(cfg.validate().is_err());

        cfg.wake_word = "hey fae".to_string();
        cfg.speaker = "InvalidVoice".to_string();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn plugins_lock_roundtrip() {
        let dir = PathBuf::from(format!("/tmp/x0x_api_plugins_test_{}", std::process::id()));
        let lock_path = plugins_lock_path(&dir);
        let mut lock = PluginsLock {
            version: 1,
            plugins: BTreeMap::new(),
        };
        lock.plugins.insert(
            "fae".to_string(),
            PluginInstallRecord {
                id: "fae".to_string(),
                source: DEFAULT_FAE_REPO_URL.to_string(),
                install_dir: fae_dir(&dir),
                venv_dir: None,
                config_path: fae_config_path(&dir),
                socket_path: fae_socket_path(&dir),
                model: DEFAULT_FAE_MODEL.to_string(),
                adapter_path: None,
            },
        );
        write_plugins_lock(&lock_path, &lock).expect("write lock");
        let loaded = read_plugins_lock(&lock_path).expect("read lock");
        assert_eq!(loaded, lock);
        let _ = fs::remove_dir_all(&dir);
    }
}
