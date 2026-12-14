//! Shared plugin configuration, registry lockfile, and path helpers for x0x companion plugins.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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

/// Supported schema version for [`PluginWeightManifest`].
pub const PLUGIN_WEIGHT_MANIFEST_SCHEMA: u32 = 1;

const SHA256_HEX_LEN: usize = 64;
const MAX_PLUGIN_ID_LEN: usize = 64;
const MAX_WEIGHT_PATH_LEN: usize = 512;
const HASH_CHUNK_SIZE: usize = 64 * 1024;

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

    /// Optional pinned 40-character hex commit SHA for remote Hugging Face `model` snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_revision: Option<String>,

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
            model_revision: None,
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
        if self.model.trim().is_empty()
            || self.model != self.model.trim()
            || self.model.bytes().any(|b| b.is_ascii_control())
        {
            return Err("`model` cannot be empty or contain control characters".into());
        }
        if let Some(ref rev) = self.model_revision {
            validate_git_commit_sha(rev).map_err(|e| e.to_string())?;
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
    /// Source repository, artifact path/URL, or local bundle used to install the plugin.
    pub source: String,
    /// Checkout or installed directory on disk.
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
    /// Installed plugin release version (used as an anti-rollback floor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_version: Option<String>,
    /// Optional LoRA adapter path configured at install time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_path: Option<PathBuf>,
    /// Whether the installed plugin artifact and weight manifest signatures were verified.
    #[serde(default)]
    pub verified_signature: bool,
    /// Lowercase hex SHA-256 digest of the verified `weights.manifest.json`, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    /// Lowercase hex SHA-256 digest of the verified plugin archive artifact, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
}

/// Validation and on-disk verification errors for [`PluginWeightManifest`].
#[derive(Debug, thiserror::Error)]
pub enum WeightManifestError {
    /// Manifest `schema_version` is unsupported.
    #[error("unsupported weight manifest schema_version: expected {expected}, got {actual}")]
    UnsupportedSchema {
        /// Expected schema version.
        expected: u32,
        /// Actual schema version in the manifest.
        actual: u32,
    },

    /// Required metadata field (`plugin_id`, `plugin_version`, or `model_id`) is invalid.
    #[error("invalid {field} in weight manifest: {reason}")]
    InvalidField {
        /// Name of the invalid field.
        field: &'static str,
        /// Reason validation failed.
        reason: String,
    },

    /// Weight file path failed safety validation.
    #[error("invalid weight file path {path:?}: {reason}")]
    InvalidPath {
        /// Offending relative path.
        path: String,
        /// Reason validation failed.
        reason: &'static str,
    },

    /// Manifest declared an empty `files` list.
    #[error("weight manifest must declare at least one weight file")]
    EmptyFiles,

    /// Duplicate weight file path in manifest.
    #[error("duplicate weight file path in manifest: {0:?}")]
    DuplicatePath(String),

    /// SHA-256 digest is not 64 lowercase hexadecimal characters.
    #[error("invalid sha256 {0:?}: must be 64 lowercase hexadecimal characters")]
    InvalidSha256(String),

    /// Filesystem I/O failure.
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        /// Path where the I/O error occurred.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Weights root directory is missing or not a directory.
    #[error("weights root is not a directory: {}", path.display())]
    InvalidWeightsRoot {
        /// Path checked as weights root.
        path: PathBuf,
    },

    /// Weight file declared in the manifest does not exist on disk.
    #[error("missing weight file: {}", path.display())]
    MissingFile {
        /// Missing file path.
        path: PathBuf,
    },

    /// Weight file or an ancestor component is a symlink or resolves outside `weights_root`.
    #[error(
        "unsafe weight file path (symlink or escape outside weights root): {}",
        path.display()
    )]
    UnsafeSymlinkOrEscape {
        /// Offending path.
        path: PathBuf,
    },

    /// Weight path exists on disk but is not a regular file.
    #[error("weight path is not a regular file: {}", path.display())]
    NotAFile {
        /// Offending path.
        path: PathBuf,
    },

    /// Weight file size does not match `size_bytes`.
    #[error(
        "weight file size mismatch at {}: expected {expected} bytes, got {actual} bytes",
        path.display()
    )]
    SizeMismatch {
        /// Checked file path.
        path: PathBuf,
        /// Expected byte length.
        expected: u64,
        /// Actual byte length observed on disk.
        actual: u64,
    },

    /// Weight file SHA-256 digest does not match `sha256`.
    #[error(
        "weight file SHA-256 mismatch at {}: expected {expected}, got {actual}",
        path.display()
    )]
    Sha256Mismatch {
        /// Checked file path.
        path: PathBuf,
        /// Expected 64-char lowercase hex SHA-256.
        expected: String,
        /// Computed 64-char lowercase hex SHA-256.
        actual: String,
    },
}

/// One weight file entry inside a signed [`PluginWeightManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeightFileEntry {
    /// Relative POSIX path under the plugin weights root.
    pub path: String,
    /// Exact 64-character lowercase hexadecimal SHA-256 digest.
    pub sha256: String,
    /// Exact byte length of the file.
    pub size_bytes: u64,
}

/// Signed SHA-256 manifest covering plugin model/adapter weights (`weights.manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginWeightManifest {
    /// Manifest schema version (must be `1`).
    pub schema_version: u32,
    /// Canonical plugin identifier (e.g. `fae`).
    pub plugin_id: String,
    /// Plugin release version string (`MAJOR.MINOR.PATCH[-prerelease]`).
    pub plugin_version: String,
    /// Model identifier covered by these weights.
    pub model_id: String,
    /// Optional pinned 40-character lowercase hex commit SHA for remote model repos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_revision: Option<String>,
    /// Lowercase hex SHA-256 digest of the paired signed plugin archive.
    /// Required when the manifest is distributed alongside the archive; optional only when
    /// the manifest is embedded inside the signed archive itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    /// Weight files and their expected SHA-256 digests and sizes.
    pub files: Vec<WeightFileEntry>,
}

impl PluginWeightManifest {
    /// Validate manifest schema, metadata, archive binding digest, relative paths, uniqueness, and SHA-256 digests.
    ///
    /// # Errors
    /// Returns [`WeightManifestError`] if any field, path, or digest violates safety rules.
    pub fn validate(&self) -> Result<(), WeightManifestError> {
        if self.schema_version != PLUGIN_WEIGHT_MANIFEST_SCHEMA {
            return Err(WeightManifestError::UnsupportedSchema {
                expected: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
                actual: self.schema_version,
            });
        }
        validate_plugin_id(&self.plugin_id)?;
        parse_semver(&self.plugin_version)?;
        validate_nonempty_label("model_id", &self.model_id, 256)?;
        if let Some(ref rev) = self.model_revision {
            validate_git_commit_sha(rev)?;
        }
        if let Some(ref artifact_sha256) = self.artifact_sha256 {
            validate_sha256_lower_hex(artifact_sha256)?;
        }

        if self.files.is_empty() {
            return Err(WeightManifestError::EmptyFiles);
        }

        let mut seen = BTreeSet::new();
        for entry in &self.files {
            validate_weight_relative_path(&entry.path)?;
            validate_sha256_lower_hex(&entry.sha256)?;
            if !seen.insert(entry.path.as_str()) {
                return Err(WeightManifestError::DuplicatePath(entry.path.clone()));
            }
        }
        Ok(())
    }
}

fn validate_git_commit_sha(sha: &str) -> Result<(), WeightManifestError> {
    if sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err(WeightManifestError::InvalidField {
            field: "model_revision",
            reason: format!(
                "invalid git commit SHA {sha:?}; expected 40 lowercase hexadecimal characters"
            ),
        })
    }
}

/// One dot-separated pre-release identifier per SemVer 2.0.0 §9 and §11.4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemverPreIdent {
    /// Numeric identifier (no leading zeros unless `"0"`).
    Numeric(u64),
    /// Alphanumeric identifier containing at least one non-digit ASCII character.
    Alpha(String),
}

/// Parsed semantic version (`MAJOR.MINOR.PATCH[-prerelease]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSemver {
    /// Major version number.
    pub major: u64,
    /// Minor version number.
    pub minor: u64,
    /// Patch version number.
    pub patch: u64,
    /// Optional dot-separated pre-release identifiers.
    pub prerelease: Option<Vec<SemverPreIdent>>,
}

/// Parse a strict semantic version `MAJOR.MINOR.PATCH` with optional `-prerelease` per SemVer 2.0.0.
///
/// # Errors
/// Returns [`WeightManifestError::InvalidField`] if `version` is not valid semver.
pub fn parse_semver(version: &str) -> Result<ParsedSemver, WeightManifestError> {
    let invalid = |reason: String| WeightManifestError::InvalidField {
        field: "plugin_version",
        reason,
    };
    if version.is_empty()
        || version != version.trim()
        || version.len() > 128
        || version.bytes().any(|b| b.is_ascii_control())
    {
        return Err(invalid(format!("invalid version {version:?}")));
    }
    let (core, prerelease) = match version.split_once('-') {
        Some((c, pre)) => {
            if pre.is_empty() {
                return Err(invalid(format!("empty prerelease in {version:?}")));
            }
            let mut idents = Vec::new();
            for part in pre.split('.') {
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(invalid(format!(
                        "invalid prerelease identifier {part:?} in {version:?}"
                    )));
                }
                if part.bytes().all(|b| b.is_ascii_digit()) {
                    if part.len() > 1 && part.starts_with('0') {
                        return Err(invalid(format!(
                            "leading zero in numeric prerelease identifier {part:?}"
                        )));
                    }
                    let num = part.parse::<u64>().map_err(|e| {
                        invalid(format!("invalid numeric prerelease {part:?}: {e}"))
                    })?;
                    idents.push(SemverPreIdent::Numeric(num));
                } else {
                    idents.push(SemverPreIdent::Alpha(part.to_string()));
                }
            }
            (c, Some(idents))
        }
        None => (version, None),
    };
    let mut parts = core.split('.');
    let parse_part = |s: Option<&str>| -> Result<u64, WeightManifestError> {
        let raw = s.ok_or_else(|| invalid(format!("expected MAJOR.MINOR.PATCH in {version:?}")))?;
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid(format!("non-numeric version part {raw:?}")));
        }
        if raw.len() > 1 && raw.starts_with('0') {
            return Err(invalid(format!("leading zero in version part {raw:?}")));
        }
        raw.parse::<u64>()
            .map_err(|e| invalid(format!("invalid version number {raw:?}: {e}")))
    };
    let major = parse_part(parts.next())?;
    let minor = parse_part(parts.next())?;
    let patch = parse_part(parts.next())?;
    if parts.next().is_some() {
        return Err(invalid(format!(
            "unexpected extra version components in {version:?}"
        )));
    }
    Ok(ParsedSemver {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// Compare two semantic versions per SemVer 2.0.0 §11 (`Ordering::Less` means `candidate < floor`).
///
/// Pre-release versions sort before the corresponding final release (`1.0.0-rc.1 < 1.0.0`),
/// numeric pre-release identifiers compare numerically (`rc.2 < rc.10`), numeric identifiers
/// sort before alphanumeric identifiers (`1 < alpha`), and shorter prefix lists sort first
/// (`alpha < alpha.1`).
///
/// # Errors
/// Returns [`WeightManifestError`] if either version string is invalid.
pub fn compare_semver(
    candidate: &str,
    floor: &str,
) -> Result<std::cmp::Ordering, WeightManifestError> {
    let a = parse_semver(candidate)?;
    let b = parse_semver(floor)?;
    let core_ord = (a.major, a.minor, a.patch).cmp(&(b.major, b.minor, b.patch));
    if core_ord != std::cmp::Ordering::Equal {
        return Ok(core_ord);
    }
    Ok(match (&a.prerelease, &b.prerelease) {
        (None, None) => std::cmp::Ordering::Equal,
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(pa), Some(pb)) => {
            for (ia, ib) in pa.iter().zip(pb.iter()) {
                let ord = match (ia, ib) {
                    (SemverPreIdent::Numeric(x), SemverPreIdent::Numeric(y)) => x.cmp(y),
                    (SemverPreIdent::Numeric(_), SemverPreIdent::Alpha(_)) => {
                        std::cmp::Ordering::Less
                    }
                    (SemverPreIdent::Alpha(_), SemverPreIdent::Numeric(_)) => {
                        std::cmp::Ordering::Greater
                    }
                    (SemverPreIdent::Alpha(x), SemverPreIdent::Alpha(y)) => x.cmp(y),
                };
                if ord != std::cmp::Ordering::Equal {
                    return Ok(ord);
                }
            }
            pa.len().cmp(&pb.len())
        }
    })
}

fn validate_plugin_id(id: &str) -> Result<(), WeightManifestError> {
    let bytes = id.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= MAX_PLUGIN_ID_LEN
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && !bytes.iter().all(|&b| b == b'.')
        && bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if !valid {
        return Err(WeightManifestError::InvalidField {
            field: "plugin_id",
            reason: format!("invalid plugin identifier {id:?}"),
        });
    }
    Ok(())
}

fn validate_nonempty_label(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), WeightManifestError> {
    if value.trim().is_empty()
        || value != value.trim()
        || value.len() > max_len
        || value.bytes().any(|b| b.is_ascii_control())
    {
        return Err(WeightManifestError::InvalidField {
            field,
            reason: format!("invalid value {value:?}"),
        });
    }
    Ok(())
}

/// Validate a relative POSIX path inside a [`PluginWeightManifest`].
///
/// Rejects empty paths, absolute paths, `..` traversal, `.` segments, empty
/// segments, backslashes, colons, null bytes, and ASCII control characters.
///
/// # Errors
/// Returns [`WeightManifestError::InvalidPath`] if the path is unsafe.
pub fn validate_weight_relative_path(path: &str) -> Result<(), WeightManifestError> {
    let invalid = |reason: &'static str| WeightManifestError::InvalidPath {
        path: path.to_string(),
        reason,
    };

    if path.is_empty() {
        return Err(invalid("path cannot be empty"));
    }
    if path.len() > MAX_WEIGHT_PATH_LEN {
        return Err(invalid("path exceeds maximum length"));
    }
    if path.contains('\0') {
        return Err(invalid("path cannot contain null bytes"));
    }
    if path.bytes().any(|b| b.is_ascii_control()) {
        return Err(invalid("path cannot contain control characters"));
    }
    if path.contains('\\') {
        return Err(invalid("path cannot contain backslashes"));
    }
    if path.contains(':') {
        return Err(invalid("path cannot contain colons"));
    }
    if path.starts_with('/') || Path::new(path).is_absolute() {
        return Err(invalid("path must be relative, not absolute"));
    }
    if path.ends_with('/') {
        return Err(invalid("path cannot end with '/'"));
    }
    for segment in path.split('/') {
        if segment.is_empty() {
            return Err(invalid("path cannot contain empty segments"));
        }
        if segment == "." {
            return Err(invalid("path cannot contain '.' segments"));
        }
        if segment == ".." {
            return Err(invalid("path cannot contain '..' traversal segments"));
        }
    }
    for comp in Path::new(path).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(invalid("path must contain only normal relative components"));
        }
    }
    Ok(())
}

/// Validate a 64-character lowercase hexadecimal SHA-256 digest string.
///
/// # Errors
/// Returns [`WeightManifestError::InvalidSha256`] when the digest format is invalid.
pub fn validate_sha256_lower_hex(sha256: &str) -> Result<(), WeightManifestError> {
    if sha256.len() == SHA256_HEX_LEN
        && sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(WeightManifestError::InvalidSha256(sha256.to_string()))
    }
}

/// Compute lowercase hexadecimal SHA-256 digest for an in-memory byte slice.
#[must_use]
pub fn sha256_hex_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Compute lowercase hexadecimal SHA-256 digest for a regular file by streaming.
///
/// # Errors
/// Returns [`WeightManifestError`] if the path is not a regular file or cannot be read.
pub fn sha256_hex_file(path: &Path) -> Result<String, WeightManifestError> {
    let meta = fs::symlink_metadata(path).map_err(|source| WeightManifestError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(WeightManifestError::UnsafeSymlinkOrEscape {
            path: path.to_path_buf(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(WeightManifestError::NotAFile {
            path: path.to_path_buf(),
        });
    }
    let mut file = File::open(path).map_err(|source| WeightManifestError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK_SIZE];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|source| WeightManifestError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verify all weight files declared in `manifest` under `weights_root`.
///
/// Enforces:
/// - manifest validation (`schema_version`, safe relative paths, unique entries, lowercase hex SHA-256)
/// - no symlink components or escapes outside canonical `weights_root`
/// - every entry resolves to an existing regular file
/// - exact byte length matches `size_bytes`
/// - streaming SHA-256 matches `sha256`
///
/// # Errors
/// Returns [`WeightManifestError`] on the first validation, path, size, or digest failure.
pub fn verify_weight_manifest_files(
    weights_root: &Path,
    manifest: &PluginWeightManifest,
) -> Result<(), WeightManifestError> {
    manifest.validate()?;

    let root_meta = fs::metadata(weights_root).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            WeightManifestError::InvalidWeightsRoot {
                path: weights_root.to_path_buf(),
            }
        } else {
            WeightManifestError::Io {
                path: weights_root.to_path_buf(),
                source: err,
            }
        }
    })?;
    if !root_meta.is_dir() {
        return Err(WeightManifestError::InvalidWeightsRoot {
            path: weights_root.to_path_buf(),
        });
    }

    let canonical_root =
        fs::canonicalize(weights_root).map_err(|source| WeightManifestError::Io {
            path: weights_root.to_path_buf(),
            source,
        })?;

    for entry in &manifest.files {
        verify_single_weight_file(weights_root, &canonical_root, entry)?;
    }
    Ok(())
}

fn verify_single_weight_file(
    weights_root: &Path,
    canonical_root: &Path,
    entry: &WeightFileEntry,
) -> Result<(), WeightManifestError> {
    let mut cur = weights_root.to_path_buf();
    let segments: Vec<&str> = entry.path.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(WeightManifestError::MissingFile {
                    path: weights_root.join(&entry.path),
                });
            }
            Err(source) => {
                return Err(WeightManifestError::Io { path: cur, source });
            }
        };
        if meta.file_type().is_symlink() {
            return Err(WeightManifestError::UnsafeSymlinkOrEscape { path: cur });
        }
        if idx + 1 < segments.len() && !meta.is_dir() {
            return Err(WeightManifestError::NotAFile {
                path: weights_root.join(&entry.path),
            });
        }
    }

    let canonical_file = fs::canonicalize(&cur).map_err(|source| WeightManifestError::Io {
        path: cur.clone(),
        source,
    })?;
    if !canonical_file.starts_with(canonical_root) || canonical_file == *canonical_root {
        return Err(WeightManifestError::UnsafeSymlinkOrEscape { path: cur });
    }

    let lmeta = fs::symlink_metadata(&cur).map_err(|source| WeightManifestError::Io {
        path: cur.clone(),
        source,
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(WeightManifestError::UnsafeSymlinkOrEscape { path: cur });
    }
    if !lmeta.file_type().is_file() {
        return Err(WeightManifestError::NotAFile { path: cur });
    }

    let reported_size = lmeta.len();
    if reported_size != entry.size_bytes {
        return Err(WeightManifestError::SizeMismatch {
            path: cur,
            expected: entry.size_bytes,
            actual: reported_size,
        });
    }

    let mut file = File::open(&cur).map_err(|source| WeightManifestError::Io {
        path: cur.clone(),
        source,
    })?;
    let opened_meta = file.metadata().map_err(|source| WeightManifestError::Io {
        path: cur.clone(),
        source,
    })?;
    if !opened_meta.is_file() {
        return Err(WeightManifestError::NotAFile { path: cur });
    }

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK_SIZE];
    let mut total_read = 0u64;
    loop {
        let max_remaining = entry
            .size_bytes
            .saturating_sub(total_read)
            .saturating_add(1);
        let to_read = (buf.len() as u64).min(max_remaining) as usize;
        let n = file
            .read(&mut buf[..to_read])
            .map_err(|source| WeightManifestError::Io {
                path: cur.clone(),
                source,
            })?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > entry.size_bytes {
            return Err(WeightManifestError::SizeMismatch {
                path: cur,
                expected: entry.size_bytes,
                actual: total_read,
            });
        }
        hasher.update(&buf[..n]);
    }

    if total_read != entry.size_bytes {
        return Err(WeightManifestError::SizeMismatch {
            path: cur,
            expected: entry.size_bytes,
            actual: total_read,
        });
    }

    let actual_sha256 = hex::encode(hasher.finalize());
    if actual_sha256 != entry.sha256 {
        return Err(WeightManifestError::Sha256Mismatch {
            path: cur,
            expected: entry.sha256.clone(),
            actual: actual_sha256,
        });
    }

    Ok(())
}

/// Lockfile tracking installed x0x companion plugins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginsLock {
    /// Lockfile format version.
    pub version: u32,
    /// Installed plugins keyed by canonical ID.
    #[serde(default)]
    pub plugins: BTreeMap<String, PluginInstallRecord>,
    /// Persistent anti-rollback minimum version floor per canonical plugin ID
    /// (retained even after `x0x plugin remove`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub min_versions: BTreeMap<String, String>,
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

/// Encode a string as a valid TOML 1.0 basic string literal.
fn toml_basic_string(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c == '\u{007F}' => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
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
        format!(
            "trigger_mode = {}",
            toml_basic_string(cfg.trigger_mode.as_str())
        ),
        format!("wake_word = {}", toml_basic_string(&cfg.wake_word)),
        format!("backend = {}", toml_basic_string(&cfg.backend)),
        format!("model = {}", toml_basic_string(&cfg.model)),
        format!("speaker = {}", toml_basic_string(&cfg.speaker)),
        format!(
            "diary_store_name = {}",
            toml_basic_string(&cfg.diary_store_name)
        ),
        format!(
            "socket_path = {}",
            toml_basic_string(&socket.display().to_string())
        ),
        format!(
            "pid_path = {}",
            toml_basic_string(&pid.display().to_string())
        ),
    ];
    if let Some(rev) = &cfg.model_revision {
        lines.push(format!("model_revision = {}", toml_basic_string(rev)));
    }
    if let Some(adapter) = &cfg.adapter_path {
        lines.push(format!(
            "adapter_path = {}",
            toml_basic_string(&adapter.display().to_string())
        ));
    }
    if let Some(quant) = &cfg.quantized_model_path {
        lines.push(format!(
            "quantized_model_path = {}",
            toml_basic_string(&quant.display().to_string())
        ));
    }
    if let Some(dev) = &cfg.input_device {
        lines.push(format!("input_device = {}", toml_basic_string(dev)));
    }
    if let Some(dev) = &cfg.output_device {
        lines.push(format!("output_device = {}", toml_basic_string(dev)));
    }
    if let Some(gid) = &cfg.circle_group_id {
        lines.push(format!("circle_group_id = {}", toml_basic_string(gid)));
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
            min_versions: BTreeMap::new(),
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
        let dir = std::env::temp_dir().join(format!("x0x_api_plugins_test_{}", std::process::id()));
        let lock_path = plugins_lock_path(&dir);
        let mut lock = PluginsLock {
            version: 1,
            plugins: BTreeMap::new(),
            min_versions: BTreeMap::new(),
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
                plugin_version: Some("0.2.0".to_string()),
                adapter_path: None,
                verified_signature: true,
                manifest_sha256: Some("a".repeat(64)),
                artifact_sha256: Some("b".repeat(64)),
            },
        );
        write_plugins_lock(&lock_path, &lock).expect("write lock");
        let loaded = read_plugins_lock(&lock_path).expect("read lock");
        assert_eq!(loaded, lock);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plugins_lock_backward_compat_deserializes_legacy_records() {
        let legacy_json = r#"{
            "version": 1,
            "plugins": {
                "fae": {
                    "id": "fae",
                    "source": "https://github.com/saorsa-labs/x0x-Fae.git",
                    "install_dir": "/tmp/fae",
                    "config_path": "/tmp/fae.toml",
                    "socket_path": "/tmp/fae.sock",
                    "model": "Qwen/Qwen3-Omni-30B-A3B-Instruct"
                }
            }
        }"#;
        let parsed: PluginsLock = serde_json::from_str(legacy_json).expect("parse legacy lock");
        let rec = parsed.plugins.get("fae").expect("fae record");
        assert!(!rec.verified_signature);
        assert!(rec.plugin_version.is_none());
        assert!(rec.manifest_sha256.is_none());
        assert!(rec.artifact_sha256.is_none());
    }

    #[test]
    fn weight_manifest_rejects_unsafe_paths_duplicates_empty_files_and_bad_hashes() {
        let valid_hash = sha256_hex_bytes(b"weights");
        let archive_hash = sha256_hex_bytes(b"archive");
        let base_manifest = |files: Vec<WeightFileEntry>| PluginWeightManifest {
            schema_version: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
            plugin_id: "fae".to_string(),
            plugin_version: "0.1.0".to_string(),
            model_id: DEFAULT_FAE_MODEL.to_string(),
            model_revision: None,
            artifact_sha256: Some(archive_hash.clone()),
            files,
        };

        // Empty files list must be rejected.
        assert!(matches!(
            base_manifest(vec![]).validate(),
            Err(WeightManifestError::EmptyFiles)
        ));

        for bad_path in [
            "",
            "/etc/passwd",
            "../evil.bin",
            "weights/../../evil.bin",
            "./weights.bin",
            "weights/./a.bin",
            "weights//a.bin",
            "weights/",
            "weights\\a.bin",
            "C:weights.bin",
            "bad\0path.bin",
            "bad\npath.bin",
        ] {
            let m = base_manifest(vec![WeightFileEntry {
                path: bad_path.to_string(),
                sha256: valid_hash.clone(),
                size_bytes: 7,
            }]);
            assert!(
                matches!(m.validate(), Err(WeightManifestError::InvalidPath { .. })),
                "expected InvalidPath for {bad_path:?}, got {:?}",
                m.validate()
            );
        }

        let dup = base_manifest(vec![
            WeightFileEntry {
                path: "weights/model.safetensors".to_string(),
                sha256: valid_hash.clone(),
                size_bytes: 7,
            },
            WeightFileEntry {
                path: "weights/model.safetensors".to_string(),
                sha256: valid_hash.clone(),
                size_bytes: 7,
            },
        ]);
        assert!(matches!(
            dup.validate(),
            Err(WeightManifestError::DuplicatePath(_))
        ));

        for bad_sha in [
            "",
            "abc",
            &valid_hash.to_ascii_uppercase(),
            &format!("{}g", &valid_hash[..63]),
        ] {
            let m = base_manifest(vec![WeightFileEntry {
                path: "weights/model.safetensors".to_string(),
                sha256: bad_sha.to_string(),
                size_bytes: 7,
            }]);
            assert!(
                matches!(m.validate(), Err(WeightManifestError::InvalidSha256(_))),
                "expected InvalidSha256 for {bad_sha:?}"
            );
        }

        let bad_artifact_sha = PluginWeightManifest {
            artifact_sha256: Some("not-a-sha256".to_string()),
            ..base_manifest(vec![WeightFileEntry {
                path: "weights/model.safetensors".to_string(),
                sha256: valid_hash.clone(),
                size_bytes: 7,
            }])
        };
        assert!(matches!(
            bad_artifact_sha.validate(),
            Err(WeightManifestError::InvalidSha256(_))
        ));

        let bad_schema = PluginWeightManifest {
            schema_version: 2,
            ..base_manifest(vec![WeightFileEntry {
                path: "weights/model.safetensors".to_string(),
                sha256: valid_hash,
                size_bytes: 7,
            }])
        };
        assert!(matches!(
            bad_schema.validate(),
            Err(WeightManifestError::UnsupportedSchema {
                expected: 1,
                actual: 2
            })
        ));
    }

    #[test]
    fn semver_parsing_and_anti_rollback_ordering() {
        assert_eq!(
            compare_semver("0.2.0", "0.1.9").unwrap(),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_semver("0.2.0", "0.2.0").unwrap(),
            std::cmp::Ordering::Equal
        );
        assert_eq!(
            compare_semver("0.1.9", "0.2.0").unwrap(),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_semver("1.0.0-rc.1", "1.0.0").unwrap(),
            std::cmp::Ordering::Less
        );
        // SemVer 2.0.0 §11 pre-release ordering rules:
        assert_eq!(
            compare_semver("0.3.0-rc.2", "0.3.0-rc.10").unwrap(),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_semver("0.3.0-rc.10", "0.3.0-rc.2").unwrap(),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_semver("1.0.0-alpha", "1.0.0-alpha.1").unwrap(),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_semver("1.0.0-1", "1.0.0-alpha").unwrap(),
            std::cmp::Ordering::Less
        );
        assert!(parse_semver("not-semver").is_err());
        assert!(parse_semver("01.0.0").is_err());
        assert!(parse_semver("1.0.0-").is_err());
        assert!(parse_semver("1.0.0-rc..1").is_err());
        assert!(parse_semver("1.0.0-rc.01").is_err());
        // Alphanumeric pre-release identifier with leading digit is valid per SemVer §9.
        assert!(parse_semver("1.0.0-01a").is_ok());
    }

    #[test]
    fn verify_weight_manifest_files_checks_hash_size_missing_and_symlink_escape() {
        let root = std::env::temp_dir().join(format!(
            "x0x_api_weights_verify_test_{}",
            std::process::id()
        ));
        let outside =
            std::env::temp_dir().join(format!("x0x_api_weights_outside_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);

        fs::create_dir_all(root.join("weights")).expect("create weights dir");
        fs::create_dir_all(&outside).expect("create outside dir");

        let data = b"model-weight-bytes-v1";
        let weight_path = root.join("weights/adapter.safetensors");
        fs::write(&weight_path, data).expect("write weight file");
        let outside_file = outside.join("secret.bin");
        fs::write(&outside_file, data).expect("write outside file");

        let manifest = PluginWeightManifest {
            schema_version: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
            plugin_id: "fae".to_string(),
            plugin_version: "0.1.0".to_string(),
            model_id: DEFAULT_FAE_MODEL.to_string(),
            model_revision: None,
            artifact_sha256: Some(sha256_hex_bytes(b"archive")),
            files: vec![WeightFileEntry {
                path: "weights/adapter.safetensors".to_string(),
                sha256: sha256_hex_bytes(data),
                size_bytes: data.len() as u64,
            }],
        };
        verify_weight_manifest_files(&root, &manifest).expect("valid weights verify");

        // Tamper 1 bit
        let mut tampered = data.to_vec();
        tampered[0] ^= 0x01;
        fs::write(&weight_path, &tampered).expect("write tampered");
        assert!(matches!(
            verify_weight_manifest_files(&root, &manifest),
            Err(WeightManifestError::Sha256Mismatch { .. })
        ));

        // Size mismatch
        fs::write(&weight_path, b"short").expect("write short");
        assert!(matches!(
            verify_weight_manifest_files(&root, &manifest),
            Err(WeightManifestError::SizeMismatch { .. })
        ));

        // Missing file
        fs::remove_file(&weight_path).expect("remove weight");
        assert!(matches!(
            verify_weight_manifest_files(&root, &manifest),
            Err(WeightManifestError::MissingFile { .. })
        ));

        // Symlink escape outside weights root
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_file, &weight_path).expect("create symlink");
            assert!(matches!(
                verify_weight_manifest_files(&root, &manifest),
                Err(WeightManifestError::UnsafeSymlinkOrEscape { .. })
            ));
            let _ = fs::remove_file(&weight_path);

            // Symlinked directory escape
            let link_dir = root.join("linked_dir");
            std::os::unix::fs::symlink(&outside, &link_dir).expect("create dir symlink");
            let dir_escape_manifest = PluginWeightManifest {
                files: vec![WeightFileEntry {
                    path: "linked_dir/secret.bin".to_string(),
                    sha256: sha256_hex_bytes(data),
                    size_bytes: data.len() as u64,
                }],
                ..manifest.clone()
            };
            assert!(matches!(
                verify_weight_manifest_files(&root, &dir_escape_manifest),
                Err(WeightManifestError::UnsafeSymlinkOrEscape { .. })
            ));
        }

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
