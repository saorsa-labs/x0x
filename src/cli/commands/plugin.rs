//! Companion plugin installation and lifecycle CLI commands (`x0x plugin ...`).

use std::collections::hash_map::RandomState;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::hash::BuildHasher;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use futures::StreamExt;
use serde::Serialize;
use tar::{Archive, EntryType};
use x0x_api::plugins::{
    canonical_plugin_name, compare_semver, fae_config_path, fae_dir, fae_socket_path, plugins_dir,
    plugins_lock_path, read_plugins_lock, render_fae_toml, sha256_hex_bytes, sha256_hex_file,
    validate_weight_relative_path, verify_weight_manifest_files, write_plugins_lock,
    FaePluginConfig, PluginInstallRecord, PluginWeightManifest, FAE_PLUGIN_ID,
};
use x0x_release::signature::{
    verify_bytes_signature_with_key, verify_from_file_with_key, PUBLIC_KEY_SIZE,
    RELEASE_SIGNING_KEY,
};

use crate::cli::{print_value, OutputFormat};

/// Default GitHub releases base URL for signed `x0x-Fae` release artifacts.
pub const DEFAULT_FAE_RELEASE_BASE_URL: &str =
    "https://github.com/saorsa-labs/x0x-Fae/releases/latest/download";

/// Default signed release archive filename for `x0x-Fae`.
pub const DEFAULT_FAE_ARCHIVE_NAME: &str = "x0x-fae.tar.gz";

/// Default signed weight manifest filename for `x0x-Fae`.
pub const DEFAULT_FAE_WEIGHTS_MANIFEST_NAME: &str = "weights.manifest.json";

const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SIG_BYTES: u64 = 64 * 1024;
const MAX_EXTRACTED_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 50_000;
const COPY_CHUNK_SIZE: usize = 64 * 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_FETCH_REDIRECTS: usize = 5;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// Outcome emitted by `x0x plugin install`.
#[derive(Debug, Clone, Serialize)]
pub struct PluginInstallOutcome {
    /// Canonical plugin identifier.
    pub id: String,
    /// Source archive path or HTTPS URL used to install the plugin.
    pub source: String,
    /// Installed directory path on disk.
    pub install_dir: String,
    /// Isolated Python virtual environment path, if created.
    pub venv_dir: Option<String>,
    /// Written plugin TOML configuration path.
    pub config_path: String,
    /// Unix domain socket path for the plugin sidecar.
    pub socket_path: String,
    /// Model identifier configured for the plugin (pinned to signed manifest).
    pub model: String,
    /// Installed plugin release version (pinned to signed manifest).
    pub plugin_version: String,
    /// Whether ML-DSA-65 signatures on both the archive and weight manifest were verified.
    pub verified_signature: bool,
    /// Lowercase hex SHA-256 digest of the verified `weights.manifest.json`.
    pub manifest_sha256: Option<String>,
    /// Lowercase hex SHA-256 digest of the verified plugin release archive.
    pub artifact_sha256: Option<String>,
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

/// Options for `x0x plugin install`.
#[derive(Debug, Clone)]
pub struct PluginInstallOpts<'a> {
    /// Plugin identifier (`fae` or alias `personal-helper`).
    pub name: &'a str,
    /// Path or HTTPS URL to a signed `.tar.gz` plugin release archive.
    pub artifact: Option<&'a str>,
    /// Path or HTTPS URL to the detached ML-DSA-65 `.sig` for `--artifact` (defaults to `<artifact>.sig`).
    pub artifact_sig: Option<&'a str>,
    /// Path or HTTPS URL to the signed `weights.manifest.json`.
    pub weights_manifest: Option<&'a str>,
    /// Path or HTTPS URL to the detached ML-DSA-65 `.sig` for `--weights-manifest` (defaults to `<weights-manifest>.sig`).
    pub weights_manifest_sig: Option<&'a str>,
    /// Directory containing weight files to verify against `weights.manifest.json`
    /// (defaults to the extracted plugin directory).
    pub weights_dir: Option<&'a Path>,
    /// Skip Python virtual environment creation.
    pub skip_venv: bool,
    /// Base model identifier override.
    pub model: Option<&'a str>,
    /// Optional LoRA adapter path override.
    pub adapter: Option<&'a Path>,
}

struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

struct InstallRollback<'a> {
    staging: &'a mut TempDirGuard,
    install_dir: &'a Path,
    backup_dir: &'a Path,
    had_existing: bool,
    cfg_path: &'a Path,
    prior_cfg_bytes: Option<&'a [u8]>,
    cfg_modified: bool,
}

impl InstallRollback<'_> {
    fn execute(self, cause: anyhow::Error) -> anyhow::Error {
        let mut rollback_errors = Vec::new();
        let mut backup_preserved = false;

        let removed_new = match fs::remove_dir_all(self.install_dir) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                rollback_errors.push(format!(
                    "failed to remove {}: {e}",
                    self.install_dir.display()
                ));
                false
            }
        };

        if self.had_existing {
            if removed_new {
                if let Err(e) = fs::rename(self.backup_dir, self.install_dir) {
                    self.staging.disarm();
                    backup_preserved = true;
                    rollback_errors.push(format!(
                        "failed to restore backup {} -> {}: {e}",
                        self.backup_dir.display(),
                        self.install_dir.display()
                    ));
                }
            } else {
                self.staging.disarm();
                backup_preserved = true;
            }
        }

        if self.cfg_modified {
            match self.prior_cfg_bytes {
                Some(old_bytes) => {
                    if let Err(e) = write_atomic_file(self.cfg_path, old_bytes) {
                        rollback_errors.push(format!(
                            "failed to restore {}: {e}",
                            self.cfg_path.display()
                        ));
                    }
                }
                None => match fs::remove_file(self.cfg_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        rollback_errors
                            .push(format!("failed to remove {}: {e}", self.cfg_path.display()));
                    }
                },
            }
        }

        if rollback_errors.is_empty() {
            return cause;
        }
        if backup_preserved {
            anyhow::anyhow!(
                "{cause:#}; rollback failed ({}); previous install backup preserved at {}",
                rollback_errors.join("; "),
                self.backup_dir.display()
            )
        } else {
            anyhow::anyhow!(
                "{cause:#}; rollback failed ({})",
                rollback_errors.join("; ")
            )
        }
    }
}

fn create_staging_dir(plugins_root: &Path) -> Result<TempDirGuard> {
    for _ in 0..32 {
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = RandomState::new().hash_one((std::process::id(), seq));
        let candidate =
            plugins_root.join(format!(".fae.staging.{}.{nonce:016x}", std::process::id()));
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(&candidate)
        };
        #[cfg(not(unix))]
        let created = fs::create_dir(&candidate);

        match created {
            Ok(()) => return Ok(TempDirGuard::new(candidate)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("create staging directory {}", candidate.display()));
            }
        }
    }
    anyhow::bail!("failed to allocate unique plugin staging directory")
}

fn is_https_url(value: &str) -> bool {
    value.starts_with("https://")
}

fn validate_source_ref(value: &str, label: &str) -> Result<()> {
    if value.trim().is_empty() {
        anyhow::bail!("{label} cannot be empty");
    }
    if value.contains('\0') || value.bytes().any(|b| b.is_ascii_control()) {
        anyhow::bail!("{label} contains invalid control characters");
    }
    if value.contains("://") {
        if !is_https_url(value) {
            anyhow::bail!(
                "unsupported URL scheme for {label} `{value}`; only https:// URLs or local file paths are permitted"
            );
        }
        if value.bytes().any(|b| b.is_ascii_whitespace()) {
            anyhow::bail!("{label} URL contains whitespace");
        }
    }
    Ok(())
}

fn derive_sig_ref(source: &str) -> String {
    format!("{source}.sig")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedirectDecision {
    Follow,
    RejectNonHttps,
    TooManyRedirects,
}

fn evaluate_https_redirect(target_scheme: &str, previous_len: usize) -> RedirectDecision {
    if target_scheme != "https" {
        return RedirectDecision::RejectNonHttps;
    }
    if previous_len > MAX_FETCH_REDIRECTS {
        return RedirectDecision::TooManyRedirects;
    }
    RedirectDecision::Follow
}

fn https_only_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        match evaluate_https_redirect(attempt.url().scheme(), attempt.previous().len()) {
            RedirectDecision::Follow => attempt.follow(),
            RedirectDecision::RejectNonHttps => {
                let msg = format!(
                    "refusing redirect to non-HTTPS scheme {:?}",
                    attempt.url().scheme()
                );
                attempt.error(msg)
            }
            RedirectDecision::TooManyRedirects => {
                attempt.error(format!("exceeded {MAX_FETCH_REDIRECTS} redirects"))
            }
        }
    })
}

async fn stage_source_file(
    source: &str,
    dest_path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<()> {
    validate_source_ref(source, label)?;

    if is_https_url(source) {
        let client = reqwest::Client::builder()
            .https_only(true)
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .read_timeout(DEFAULT_READ_TIMEOUT)
            .redirect(https_only_redirect_policy())
            .build()
            .context("failed to build HTTPS client for plugin install")?;

        let response = client
            .get(source)
            .send()
            .await
            .with_context(|| format!("failed to fetch {label} from {source}"))?;
        let status = response.status();
        if !status.is_success() {
            anyhow::bail!("HTTP {status} fetching {label} from {source}");
        }
        if let Some(len) = response.content_length() {
            if len > max_bytes {
                anyhow::bail!("{label} exceeds maximum size limit ({len} > {max_bytes} bytes)");
            }
        }

        let mut file = create_private_file(dest_path)?;
        let mut stream = response.bytes_stream();
        let mut written = 0u64;
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.with_context(|| format!("stream error reading {label}"))?;
            written = written.saturating_add(chunk.len() as u64);
            if written > max_bytes {
                anyhow::bail!("{label} exceeds maximum size limit ({max_bytes} bytes)");
            }
            file.write_all(&chunk)
                .with_context(|| format!("write staged {label} to {}", dest_path.display()))?;
        }
        file.flush()?;
        file.sync_all()?;
        return Ok(());
    }

    let src_path = Path::new(source);
    let meta = fs::metadata(src_path)
        .with_context(|| format!("missing or unreadable {label}: {}", src_path.display()))?;
    if !meta.is_file() {
        anyhow::bail!("{label} is not a regular file: {}", src_path.display());
    }
    if meta.len() > max_bytes {
        anyhow::bail!(
            "{label} exceeds maximum size limit ({} > {max_bytes} bytes)",
            meta.len()
        );
    }

    let mut src_file =
        File::open(src_path).with_context(|| format!("open {label} at {}", src_path.display()))?;
    let mut dst_file = create_private_file(dest_path)?;
    let mut buf = vec![0u8; COPY_CHUNK_SIZE];
    let mut copied = 0u64;
    loop {
        let n = src_file
            .read(&mut buf)
            .with_context(|| format!("read {label} from {}", src_path.display()))?;
        if n == 0 {
            break;
        }
        copied = copied.saturating_add(n as u64);
        if copied > max_bytes {
            anyhow::bail!("{label} exceeds maximum size limit ({max_bytes} bytes)");
        }
        dst_file
            .write_all(&buf[..n])
            .with_context(|| format!("write staged {label} to {}", dest_path.display()))?;
    }
    dst_file.flush()?;
    dst_file.sync_all()?;
    Ok(())
}

fn create_private_file(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("create staged file {}", path.display()))
}

/// Verify an ML-DSA-65 detached signature over a plugin archive file and return its SHA-256 hex digest.
pub fn verify_signed_archive_with_key(
    archive_path: &Path,
    sig_path: &Path,
    public_key: &[u8; PUBLIC_KEY_SIZE],
) -> Result<String> {
    let sig_meta = fs::symlink_metadata(sig_path).with_context(|| {
        format!(
            "missing or unreadable archive signature file: {}",
            sig_path.display()
        )
    })?;
    if !sig_meta.file_type().is_file() {
        anyhow::bail!(
            "archive signature path is not a regular file: {}",
            sig_path.display()
        );
    }

    verify_from_file_with_key(archive_path, sig_path, public_key).with_context(|| {
        format!(
            "ML-DSA-65 signature verification failed for archive {}",
            archive_path.display()
        )
    })?;

    sha256_hex_file(archive_path).map_err(|e| anyhow::anyhow!(e))
}

/// Verify an ML-DSA-65 detached signature over `weights.manifest.json`, parse and validate it,
/// and return `(manifest, manifest_sha256_hex)`.
pub fn verify_signed_weight_manifest_with_key(
    manifest_path: &Path,
    sig_path: &Path,
    expected_plugin_id: &str,
    public_key: &[u8; PUBLIC_KEY_SIZE],
) -> Result<(PluginWeightManifest, String)> {
    let manifest_meta = fs::symlink_metadata(manifest_path).with_context(|| {
        format!(
            "missing or unreadable weight manifest file: {}",
            manifest_path.display()
        )
    })?;
    if !manifest_meta.file_type().is_file() {
        anyhow::bail!(
            "weight manifest path is not a regular file: {}",
            manifest_path.display()
        );
    }

    let sig_meta = fs::symlink_metadata(sig_path).with_context(|| {
        format!(
            "missing or unreadable weight manifest signature file: {}",
            sig_path.display()
        )
    })?;
    if !sig_meta.file_type().is_file() {
        anyhow::bail!(
            "weight manifest signature path is not a regular file: {}",
            sig_path.display()
        );
    }

    let manifest_bytes = fs::read(manifest_path)
        .with_context(|| format!("read weight manifest {}", manifest_path.display()))?;
    let sig_bytes = fs::read(sig_path)
        .with_context(|| format!("read weight manifest signature {}", sig_path.display()))?;

    verify_bytes_signature_with_key(&manifest_bytes, &sig_bytes, public_key).with_context(
        || {
            format!(
                "ML-DSA-65 signature verification failed for weight manifest {}",
                manifest_path.display()
            )
        },
    )?;

    let manifest: PluginWeightManifest = serde_json::from_slice(&manifest_bytes)
        .with_context(|| format!("parse weight manifest JSON {}", manifest_path.display()))?;
    manifest
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid weight manifest: {e}"))?;

    if manifest.plugin_id != expected_plugin_id {
        anyhow::bail!(
            "weight manifest plugin_id mismatch: expected `{expected_plugin_id}`, got `{}`",
            manifest.plugin_id
        );
    }

    Ok((manifest, sha256_hex_bytes(&manifest_bytes)))
}

fn normalize_tar_entry_path(raw: &str, is_dir: bool) -> Result<Option<String>> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.starts_with('/')
        || raw.bytes().any(|b| b.is_ascii_control())
        || Path::new(raw).is_absolute()
    {
        anyhow::bail!("unsafe archive entry path rejected: {raw:?}");
    }

    if is_dir && (raw == "." || raw == "./") {
        return Ok(None);
    }

    let trimmed = raw.strip_prefix("./").unwrap_or(raw);
    let trimmed = if is_dir {
        trimmed.strip_suffix('/').unwrap_or(trimmed)
    } else {
        trimmed
    };
    if trimmed.is_empty() || trimmed.ends_with('/') {
        anyhow::bail!("unsafe archive entry path rejected: {raw:?}");
    }

    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            anyhow::bail!("archive path traversal segment rejected: {raw:?}");
        }
    }

    for comp in Path::new(trimmed).components() {
        if !matches!(comp, Component::Normal(_)) {
            anyhow::bail!("archive entry has non-normal path component: {raw:?}");
        }
    }

    Ok(Some(trimmed.to_string()))
}

fn ensure_no_symlink_ancestors(root: &Path, canonical_root: &Path, target: &Path) -> Result<()> {
    if target == root {
        return Ok(());
    }
    let rel = target
        .strip_prefix(root)
        .with_context(|| format!("{} is outside {}", target.display(), root.display()))?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                anyhow::bail!("refusing symlink inside staging tree: {}", cur.display());
            }
        }
    }
    if let Some(parent) = target.parent() {
        if parent.exists() {
            let canonical_parent = fs::canonicalize(parent)
                .with_context(|| format!("canonicalize {}", parent.display()))?;
            if !canonical_parent.starts_with(canonical_root) {
                anyhow::bail!(
                    "archive destination escapes staging root: {}",
                    parent.display()
                );
            }
        }
    }
    Ok(())
}

/// Safely extract a verified `.tar.gz` plugin archive into `dest_dir`.
fn extract_tar_gz_safely(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("create extraction directory {}", dest_dir.display()))?;
    let canonical_dest = fs::canonicalize(dest_dir)
        .with_context(|| format!("canonicalize {}", dest_dir.display()))?;

    let file = File::open(archive_path)
        .with_context(|| format!("open archive {}", archive_path.display()))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);

    let mut seen_files = BTreeSet::new();
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    let mut buf = vec![0u8; COPY_CHUNK_SIZE];

    for entry_res in archive
        .entries()
        .context("failed to read plugin tar.gz archive")?
    {
        entry_count += 1;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            anyhow::bail!("archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES})");
        }

        let mut entry = entry_res.context("corrupt tar entry in plugin archive")?;
        let entry_type = entry.header().entry_type();
        let raw_bytes = entry.path_bytes();
        let raw_path = std::str::from_utf8(raw_bytes.as_ref())
            .context("archive entry path is not valid UTF-8")?
            .to_string();

        match entry_type {
            EntryType::Regular | EntryType::Directory => {}
            other => {
                anyhow::bail!(
                    "unsupported archive entry type {other:?} at {raw_path:?}; symlinks, hardlinks, and special files are forbidden"
                );
            }
        }

        let is_dir = entry_type == EntryType::Directory;
        let Some(rel_path) = normalize_tar_entry_path(&raw_path, is_dir)? else {
            continue;
        };

        let target = dest_dir.join(&rel_path);
        ensure_no_symlink_ancestors(dest_dir, &canonical_dest, &target)?;

        if is_dir {
            fs::create_dir_all(&target)
                .with_context(|| format!("create directory {}", target.display()))?;
            continue;
        }

        if !seen_files.insert(rel_path.clone()) {
            anyhow::bail!("duplicate file entry in plugin archive: {rel_path:?}");
        }

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create parent directory {}", parent.display()))?;
            ensure_no_symlink_ancestors(dest_dir, &canonical_dest, &target)?;
        }

        let declared_size = entry.size();
        if total_bytes.saturating_add(declared_size) > MAX_EXTRACTED_TOTAL_BYTES {
            anyhow::bail!(
                "archive extracted payload exceeds maximum limit ({MAX_EXTRACTED_TOTAL_BYTES} bytes)"
            );
        }

        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .with_context(|| format!("create extracted file {}", target.display()))?;

        let mut entry_written = 0u64;
        loop {
            let n = entry
                .read(&mut buf)
                .with_context(|| format!("read archive entry {rel_path:?}"))?;
            if n == 0 {
                break;
            }
            entry_written = entry_written.saturating_add(n as u64);
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > MAX_EXTRACTED_TOTAL_BYTES {
                anyhow::bail!(
                    "archive extracted payload exceeds maximum limit ({MAX_EXTRACTED_TOTAL_BYTES} bytes)"
                );
            }
            out.write_all(&buf[..n])
                .with_context(|| format!("write extracted file {}", target.display()))?;
        }
        if entry_written != declared_size {
            anyhow::bail!(
                "archive entry {rel_path:?} size mismatch: header declared {declared_size} bytes, extracted {entry_written} bytes"
            );
        }
        out.flush()?;
        out.sync_all()?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let raw_mode = entry.header().mode().unwrap_or(0o644);
            let safe_mode = if (raw_mode & 0o100) != 0 {
                0o755
            } else {
                0o644
            };
            fs::set_permissions(&target, fs::Permissions::from_mode(safe_mode))
                .with_context(|| format!("set permissions on {}", target.display()))?;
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

fn write_atomic_file(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("path {} has no parent", path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{}.{}.{seq}.tmp",
        path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".to_string()),
        std::process::id()
    ));
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()));
    }
    Ok(())
}

enum AdapterPathError {
    Invalid(String),
    NotCovered(String),
}

fn verify_relative_adapter_path(
    raw: &str,
    manifest: &PluginWeightManifest,
    install_dir: &Path,
) -> std::result::Result<PathBuf, AdapterPathError> {
    let trimmed = raw.strip_prefix("./").unwrap_or(raw).trim_end_matches('/');
    validate_weight_relative_path(trimmed).map_err(|e| AdapterPathError::Invalid(e.to_string()))?;

    let prefix = format!("{trimmed}/");
    let covered = manifest
        .files
        .iter()
        .any(|entry| entry.path == trimmed || entry.path.starts_with(&prefix));
    if !covered {
        return Err(AdapterPathError::NotCovered(trimmed.to_string()));
    }

    Ok(install_dir.join(trimmed))
}

/// Resolve a user-supplied `--adapter` path strictly as a relative POSIX path inside
/// the verified [`PluginWeightManifest`], returning the installed path under `install_dir`.
fn resolve_verified_adapter_path(
    adapter: &Path,
    manifest: &PluginWeightManifest,
    install_dir: &Path,
) -> Result<PathBuf> {
    let raw = adapter
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("--adapter path is not valid UTF-8"))?;
    verify_relative_adapter_path(raw, manifest, install_dir).map_err(|err| match err {
        AdapterPathError::Invalid(reason) => anyhow::anyhow!(
            "invalid --adapter path (must be relative to verified plugin directory): {reason}"
        ),
        AdapterPathError::NotCovered(trimmed) => anyhow::anyhow!(
            "--adapter `{trimmed}` is not covered by any entry in the signed weights.manifest.json"
        ),
    })
}

fn canonicalize_path_with_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    let mut suffix = Vec::new();
    loop {
        if let Ok(mut canonical) = fs::canonicalize(cur) {
            for seg in suffix.into_iter().rev() {
                canonical.push(seg);
            }
            return Some(canonical);
        }
        match fs::symlink_metadata(cur) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let name = cur.file_name()?;
                suffix.push(name);
                cur = cur.parent()?;
            }
            _ => return None,
        }
    }
}

fn relative_components_to_posix(rel: &Path, existing: &Path, cfg_path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    anyhow::anyhow!(
                        "existing adapter_path `{}` in {} is not valid UTF-8",
                        existing.display(),
                        cfg_path.display()
                    )
                })?;
                parts.push(s);
            }
            _ => {
                anyhow::bail!(
                    "existing adapter_path `{}` in {} is invalid (contains non-normal path components); pass --adapter <relative-path> or remove adapter_path from {}",
                    existing.display(),
                    cfg_path.display(),
                    cfg_path.display()
                );
            }
        }
    }
    Ok(parts.join("/"))
}

fn resolve_existing_adapter_path(
    existing: &Path,
    manifest: &PluginWeightManifest,
    install_dir: &Path,
    cfg_path: &Path,
) -> Result<PathBuf> {
    if existing
        .components()
        .any(|comp| matches!(comp, Component::ParentDir))
    {
        anyhow::bail!(
            "existing adapter_path `{}` in {} is invalid (path cannot contain '..' traversal segments); pass --adapter <relative-path> or remove adapter_path from {}",
            existing.display(),
            cfg_path.display(),
            cfg_path.display()
        );
    }

    let rel_posix = if existing.is_absolute() {
        let abs_install_dir = if install_dir.is_absolute() {
            install_dir.to_path_buf()
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.join(install_dir)
        } else {
            install_dir.to_path_buf()
        };
        let canonical_install_dir = canonicalize_path_with_existing_ancestor(&abs_install_dir)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "existing adapter_path `{}` in {} is invalid (cannot resolve install directory {}); pass --adapter <relative-path> or remove adapter_path from {}",
                    existing.display(),
                    cfg_path.display(),
                    install_dir.display(),
                    cfg_path.display()
                )
            })?;
        let canonical_existing = canonicalize_path_with_existing_ancestor(existing).ok_or_else(|| {
            anyhow::anyhow!(
                "existing adapter_path `{}` in {} is invalid (cannot resolve path under {}); pass --adapter <relative-path> or remove adapter_path from {}",
                existing.display(),
                cfg_path.display(),
                install_dir.display(),
                cfg_path.display()
            )
        })?;
        let rel = canonical_existing
            .strip_prefix(&canonical_install_dir)
            .map_err(|_| {
                anyhow::anyhow!(
                    "existing adapter_path `{}` in {} is outside {}; pass --adapter <relative-path> or remove adapter_path from {}",
                    existing.display(),
                    cfg_path.display(),
                    install_dir.display(),
                    cfg_path.display()
                )
            })?;
        relative_components_to_posix(rel, existing, cfg_path)?
    } else if let Ok(rel) = existing.strip_prefix(install_dir) {
        relative_components_to_posix(rel, existing, cfg_path)?
    } else {
        existing
            .to_str()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "existing adapter_path `{}` in {} is not valid UTF-8",
                    existing.display(),
                    cfg_path.display()
                )
            })?
            .to_string()
    };

    verify_relative_adapter_path(&rel_posix, manifest, install_dir).map_err(|err| match err {
        AdapterPathError::Invalid(reason) => anyhow::anyhow!(
            "existing adapter_path `{}` in {} is invalid ({reason}); pass --adapter <relative-path> or remove adapter_path from {}",
            existing.display(),
            cfg_path.display(),
            cfg_path.display()
        ),
        AdapterPathError::NotCovered(_) => anyhow::anyhow!(
            "existing adapter_path `{}` in {} is not covered by the signed weights.manifest.json; pass --adapter <relative-path> or remove adapter_path from {}",
            existing.display(),
            cfg_path.display(),
            cfg_path.display()
        ),
    })
}

/// Stream-copy verified weight files from `weights_root` into `extract_dir` so the
/// installed bundle contains the exact verified files (never referencing mutable external paths).
fn stage_verified_weights_into_install_tree(
    weights_root: &Path,
    extract_dir: &Path,
    manifest: &PluginWeightManifest,
) -> Result<()> {
    let canonical_extract = fs::canonicalize(extract_dir)
        .with_context(|| format!("canonicalize {}", extract_dir.display()))?;
    let mut buf = vec![0u8; COPY_CHUNK_SIZE];

    for entry in &manifest.files {
        let src = weights_root.join(&entry.path);
        let dst = extract_dir.join(&entry.path);
        ensure_no_symlink_ancestors(extract_dir, &canonical_extract, &dst)?;

        if dst.exists() {
            // If the file came from the signed archive, ensure it isn't a symlink and leave it
            // for `verify_weight_manifest_files(extract_dir, manifest)` to validate.
            let dst_meta = fs::symlink_metadata(&dst)
                .with_context(|| format!("stat staged weight {}", dst.display()))?;
            if !dst_meta.file_type().is_file() {
                anyhow::bail!(
                    "staged weight path is not a regular file: {}",
                    dst.display()
                );
            }
            continue;
        }

        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create weight parent {}", parent.display()))?;
            ensure_no_symlink_ancestors(extract_dir, &canonical_extract, &dst)?;
        }

        let mut src_file = File::open(&src)
            .with_context(|| format!("open verified weight file {}", src.display()))?;
        let mut dst_file = create_private_file(&dst)?;
        loop {
            let n = src_file
                .read(&mut buf)
                .with_context(|| format!("read verified weight file {}", src.display()))?;
            if n == 0 {
                break;
            }
            dst_file
                .write_all(&buf[..n])
                .with_context(|| format!("write staged weight file {}", dst.display()))?;
        }
        dst_file.flush()?;
        dst_file.sync_all()?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o644))
                .with_context(|| format!("set permissions on {}", dst.display()))?;
        }
    }

    Ok(())
}

/// `x0x plugin install <name>` — download/stage signed release archive and weight manifest,
/// verify ML-DSA-65 signatures against [`RELEASE_SIGNING_KEY`], verify SHA-256 weight files,
/// atomically install, create isolated uv venv, and write config + `plugins.lock`.
pub async fn install(
    x0x_home: &Path,
    opts: &PluginInstallOpts<'_>,
    format: OutputFormat,
) -> Result<()> {
    install_with_key(x0x_home, opts, format, RELEASE_SIGNING_KEY).await
}

/// Signed plugin install using an explicit ML-DSA-65 public key.
///
/// Exposed for integration/unit testing with ephemeral ML-DSA-65 keypairs; production callers
/// MUST use [`install`], which pins [`RELEASE_SIGNING_KEY`].
pub async fn install_with_key(
    x0x_home: &Path,
    opts: &PluginInstallOpts<'_>,
    format: OutputFormat,
    public_key: &[u8; PUBLIC_KEY_SIZE],
) -> Result<()> {
    let id = canonical_plugin_name(opts.name).map_err(|e| anyhow::anyhow!(e))?;
    if id != FAE_PLUGIN_ID {
        anyhow::bail!("unsupported plugin `{id}`");
    }

    if crate::cli::commands::voice::is_sidecar_running(x0x_home).await {
        anyhow::bail!(
            "Fae voice sidecar is currently running; stop it before reinstalling: x0x voice stop"
        );
    }

    let install_dir = fae_dir(x0x_home);
    let plugins_root = plugins_dir(x0x_home);
    fs::create_dir_all(&plugins_root)
        .with_context(|| format!("create {}", plugins_root.display()))?;

    let lock_path = plugins_lock_path(x0x_home);
    let existing_lock = read_plugins_lock(&lock_path).map_err(|e| anyhow::anyhow!(e))?;
    let existing_version = existing_lock
        .min_versions
        .get(id)
        .map(String::as_str)
        .or_else(|| {
            existing_lock
                .plugins
                .get(id)
                .and_then(|r| r.plugin_version.as_deref())
        });

    let mut staging = create_staging_dir(&plugins_root)?;
    let downloads_dir = staging.path().join("downloads");
    let extract_dir = staging.path().join("extracted");
    fs::create_dir_all(&downloads_dir)
        .with_context(|| format!("create {}", downloads_dir.display()))?;

    let default_archive_url = format!("{DEFAULT_FAE_RELEASE_BASE_URL}/{DEFAULT_FAE_ARCHIVE_NAME}");
    let archive_source = opts.artifact.unwrap_or(&default_archive_url);
    let default_archive_sig = derive_sig_ref(archive_source);
    let archive_sig_source = opts.artifact_sig.unwrap_or(&default_archive_sig);

    let staged_archive = downloads_dir.join("plugin.tar.gz");
    let staged_archive_sig = downloads_dir.join("plugin.tar.gz.sig");

    stage_source_file(
        archive_source,
        &staged_archive,
        MAX_ARCHIVE_BYTES,
        "plugin archive",
    )
    .await?;
    stage_source_file(
        archive_sig_source,
        &staged_archive_sig,
        MAX_SIG_BYTES,
        "plugin archive signature",
    )
    .await?;

    // Verify archive ML-DSA-65 signature BEFORE unpacking a single byte.
    let artifact_sha256 =
        verify_signed_archive_with_key(&staged_archive, &staged_archive_sig, public_key)?;

    // Determine external weight manifest source (if explicit, default release, or sibling of local archive).
    let default_manifest_url =
        format!("{DEFAULT_FAE_RELEASE_BASE_URL}/{DEFAULT_FAE_WEIGHTS_MANIFEST_NAME}");
    let sibling_manifest_path = if opts.weights_manifest.is_none() {
        opts.artifact
            .filter(|a| !is_https_url(a))
            .and_then(|a| Path::new(a).parent())
            .map(|p| p.join(DEFAULT_FAE_WEIGHTS_MANIFEST_NAME))
            .filter(|p| p.exists())
            .map(|p| p.display().to_string())
    } else {
        None
    };

    let external_manifest_source: Option<String> = if let Some(m) = opts.weights_manifest {
        Some(m.to_string())
    } else if opts.artifact.is_none() {
        Some(default_manifest_url)
    } else {
        sibling_manifest_path
    };

    let pre_verified_manifest = if let Some(manifest_src) = &external_manifest_source {
        let default_manifest_sig = derive_sig_ref(manifest_src);
        let manifest_sig_src = opts.weights_manifest_sig.unwrap_or(&default_manifest_sig);

        let staged_manifest = downloads_dir.join("weights.manifest.json");
        let staged_manifest_sig = downloads_dir.join("weights.manifest.json.sig");
        stage_source_file(
            manifest_src,
            &staged_manifest,
            MAX_MANIFEST_BYTES,
            "weights manifest",
        )
        .await?;
        stage_source_file(
            manifest_sig_src,
            &staged_manifest_sig,
            MAX_SIG_BYTES,
            "weights manifest signature",
        )
        .await?;

        Some(verify_signed_weight_manifest_with_key(
            &staged_manifest,
            &staged_manifest_sig,
            id,
            public_key,
        )?)
    } else {
        None
    };

    // Extract verified archive into staging directory.
    extract_tar_gz_safely(&staged_archive, &extract_dir)?;

    // If weight manifest was not provided externally, require and verify the signed manifest
    // inside the verified archive.
    let manifest_was_external = pre_verified_manifest.is_some();
    let (manifest, manifest_sha256) = match pre_verified_manifest {
        Some(verified) => verified,
        None => {
            if opts.weights_manifest_sig.is_some() {
                anyhow::bail!("--weights-manifest-sig requires --weights-manifest");
            }
            let bundled_manifest = extract_dir.join(DEFAULT_FAE_WEIGHTS_MANIFEST_NAME);
            let bundled_sig = extract_dir.join(format!("{DEFAULT_FAE_WEIGHTS_MANIFEST_NAME}.sig"));
            verify_signed_weight_manifest_with_key(&bundled_manifest, &bundled_sig, id, public_key)?
        }
    };

    // Bind any external signed weight manifest cryptographically to the signed archive.
    match manifest.artifact_sha256.as_deref() {
        Some(bound) if bound == artifact_sha256 => {}
        Some(bound) => {
            anyhow::bail!(
                "weight manifest artifact_sha256 mismatch: archive is {artifact_sha256}, manifest binds {bound}"
            );
        }
        None if manifest_was_external => {
            anyhow::bail!(
                "external weight manifest is missing required `artifact_sha256` binding to archive {artifact_sha256}"
            );
        }
        None => {}
    }

    // Enforce anti-rollback version floor against the currently installed version.
    if let Some(floor_ver) = existing_version {
        let ord = compare_semver(&manifest.plugin_version, floor_ver)
            .map_err(|e| anyhow::anyhow!("version comparison failed: {e}"))?;
        if ord == std::cmp::Ordering::Less {
            anyhow::bail!(
                "refusing plugin downgrade from installed version {floor_ver} to {}",
                manifest.plugin_version
            );
        }
    }

    // Pin model to signed manifest `model_id`; reject conflicting `--model` overrides.
    if let Some(requested_model) = opts.model {
        if requested_model != manifest.model_id {
            anyhow::bail!(
                "--model `{requested_model}` does not match signed manifest model_id `{}`",
                manifest.model_id
            );
        }
    }

    let cfg_path = fae_config_path(x0x_home);
    let prior_cfg_bytes = match fs::read(&cfg_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(e).with_context(|| format!("read existing config {}", cfg_path.display()));
        }
    };
    let mut cfg = match &prior_cfg_bytes {
        Some(bytes) => {
            let raw = std::str::from_utf8(bytes).with_context(|| {
                format!("existing config {} is not valid UTF-8", cfg_path.display())
            })?;
            toml::from_str::<FaePluginConfig>(raw)
                .with_context(|| format!("parse existing config {}", cfg_path.display()))?
        }
        None => FaePluginConfig::default(),
    };

    let verified_adapter_path = match opts.adapter {
        Some(adapter) => Some(resolve_verified_adapter_path(
            adapter,
            &manifest,
            &install_dir,
        )?),
        None => match cfg.adapter_path.as_deref() {
            Some(existing_adapter) => Some(resolve_existing_adapter_path(
                existing_adapter,
                &manifest,
                &install_dir,
                &cfg_path,
            )?),
            None => None,
        },
    };

    cfg.enabled = true;
    cfg.model = manifest.model_id.clone();
    cfg.model_revision = manifest.model_revision.clone();
    cfg.adapter_path = verified_adapter_path;
    cfg.validate().map_err(|e| anyhow::anyhow!(e))?;
    let rendered_cfg = render_fae_toml(&cfg, x0x_home);

    // Verify SHA-256 and byte sizes of all declared weight files, staging external weights into
    // `extract_dir` and verifying the final tree so only verified weights inside `install_dir` are used.
    if let Some(ext_weights_dir) = opts.weights_dir {
        verify_weight_manifest_files(ext_weights_dir, &manifest)
            .map_err(|e| anyhow::anyhow!("weight verification failed: {e}"))?;
        stage_verified_weights_into_install_tree(ext_weights_dir, &extract_dir, &manifest)?;
    }
    verify_weight_manifest_files(&extract_dir, &manifest)
        .map_err(|e| anyhow::anyhow!("weight verification failed: {e}"))?;

    let mut lock = read_plugins_lock(&lock_path).map_err(|e| anyhow::anyhow!(e))?;
    let floor_ver = lock.min_versions.get(id).map(String::as_str).or_else(|| {
        lock.plugins
            .get(id)
            .and_then(|r| r.plugin_version.as_deref())
    });
    if let Some(prev) = floor_ver {
        if compare_semver(&manifest.plugin_version, prev)
            .map_err(|e| anyhow::anyhow!("version comparison failed: {e}"))?
            == std::cmp::Ordering::Less
        {
            anyhow::bail!(
                "refusing plugin downgrade from installed version {prev} to {}",
                manifest.plugin_version
            );
        }
    }
    lock.min_versions
        .insert(id.to_string(), manifest.plugin_version.clone());

    // Atomically swap verified staging tree into install_dir, preserving any prior install on failure.
    let backup_dir = staging.path().join("backup");
    let had_existing = install_dir.exists();
    if had_existing {
        fs::rename(&install_dir, &backup_dir).with_context(|| {
            format!(
                "move existing {} to backup {}",
                install_dir.display(),
                backup_dir.display()
            )
        })?;
    }
    let mut rollback = InstallRollback {
        staging: &mut staging,
        install_dir: &install_dir,
        backup_dir: &backup_dir,
        had_existing,
        cfg_path: &cfg_path,
        prior_cfg_bytes: prior_cfg_bytes.as_deref(),
        cfg_modified: false,
    };
    if let Err(e) = fs::rename(&extract_dir, &install_dir) {
        let err = anyhow::Error::new(e).context(format!(
            "move verified plugin {} into {}",
            extract_dir.display(),
            install_dir.display()
        ));
        return Err(rollback.execute(err));
    }

    let venv_result: Result<Option<PathBuf>> = if opts.skip_venv {
        Ok(None)
    } else {
        (|| -> Result<Option<PathBuf>> {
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
            Ok(Some(venv))
        })()
    };

    let venv_dir = match venv_result {
        Ok(v) => v,
        Err(e) => return Err(rollback.execute(e)),
    };

    if let Err(e) = write_atomic_file(&cfg_path, rendered_cfg.as_bytes()) {
        return Err(rollback.execute(e));
    }
    rollback.cfg_modified = true;

    let sock_path = fae_socket_path(x0x_home);
    let source_label = archive_source.to_string();
    let record = PluginInstallRecord {
        id: id.to_string(),
        source: source_label.clone(),
        install_dir: install_dir.clone(),
        venv_dir: venv_dir.clone(),
        config_path: cfg_path.clone(),
        socket_path: sock_path.clone(),
        model: cfg.model.clone(),
        plugin_version: Some(manifest.plugin_version.clone()),
        adapter_path: cfg.adapter_path.clone(),
        verified_signature: true,
        manifest_sha256: Some(manifest_sha256.clone()),
        artifact_sha256: Some(artifact_sha256.clone()),
    };
    lock.plugins.insert(id.to_string(), record);
    if let Err(e) = write_plugins_lock(&lock_path, &lock) {
        return Err(rollback.execute(anyhow::anyhow!(e)));
    }

    let outcome = PluginInstallOutcome {
        id: id.to_string(),
        source: source_label,
        install_dir: install_dir.display().to_string(),
        venv_dir: venv_dir.map(|v| v.display().to_string()),
        config_path: cfg_path.display().to_string(),
        socket_path: sock_path.display().to_string(),
        model: cfg.model,
        plugin_version: manifest.plugin_version,
        verified_signature: true,
        manifest_sha256: Some(manifest_sha256),
        artifact_sha256: Some(artifact_sha256),
    };
    if matches!(format, OutputFormat::Json) {
        let val = serde_json::to_value(&outcome)?;
        print_value(format, &val);
    } else {
        println!(
            "Installed verified plugin `{}` from {} -> {}",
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
            println!(
                "{} ({}, verified={}) -> {}",
                p.id,
                p.model,
                p.verified_signature,
                p.install_dir.display()
            );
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
    let verified = record.as_ref().is_some_and(|r| r.verified_signature);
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
            "plugin {}: installed={}, verified_signature={}, config={}, socket_active={}",
            out.id, out.installed, verified, out.config_exists, out.socket_present
        );
    }
    Ok(())
}

/// `x0x plugin remove <name>` — remove an installed plugin checkout and lockfile entry.
pub async fn remove(x0x_home: &Path, name: &str, format: OutputFormat) -> Result<()> {
    let id = canonical_plugin_name(name).map_err(|e| anyhow::anyhow!(e))?;
    if crate::cli::commands::voice::is_sidecar_running(x0x_home).await {
        anyhow::bail!(
            "Fae voice sidecar is currently running; stop it before removing: x0x voice stop"
        );
    }
    let expected_install_dir = fae_dir(x0x_home);
    let lock_path = plugins_lock_path(x0x_home);
    let mut lock = read_plugins_lock(&lock_path).map_err(|e| anyhow::anyhow!(e))?;
    let removed_rec = lock.plugins.remove(id);
    if let Some(rec) = &removed_rec {
        if rec.install_dir != expected_install_dir {
            anyhow::bail!(
                "refusing to remove unexpected plugin install_dir {} (expected {})",
                rec.install_dir.display(),
                expected_install_dir.display()
            );
        }
        if expected_install_dir.exists() {
            fs::remove_dir_all(&expected_install_dir)
                .with_context(|| format!("remove {}", expected_install_dir.display()))?;
        }
        let cfg_path = fae_config_path(x0x_home);
        if cfg_path.exists() {
            let _ = fs::remove_file(&cfg_path);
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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use saorsa_pqc::api::sig::ml_dsa_65;
    use tar::{Builder, Header};
    use x0x_api::plugins::{WeightFileEntry, DEFAULT_FAE_MODEL, PLUGIN_WEIGHT_MANIFEST_SCHEMA};
    use x0x_release::signature::{sign_with_context, SIGNATURE_SIZE};

    fn generate_test_keypair() -> ([u8; PUBLIC_KEY_SIZE], Vec<u8>) {
        let dsa = ml_dsa_65();
        let (pk, sk) = dsa.generate_keypair().expect("generate ML-DSA-65 keypair");
        let pk_arr: [u8; PUBLIC_KEY_SIZE] = pk
            .to_bytes()
            .try_into()
            .expect("ML-DSA-65 public key length");
        (pk_arr, sk.to_bytes())
    }

    fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = Builder::new(enc);
        for (path, data) in entries {
            let mut header = Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, *data)
                .expect("append tar entry");
        }
        let enc = builder.into_inner().expect("finish tar");
        enc.finish().expect("finish gzip")
    }

    fn build_symlink_tar_gz(link_path: &str, target: &str) -> Vec<u8> {
        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = Builder::new(enc);
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_link_name(target).expect("set link name");
        header.set_cksum();
        builder
            .append_data(&mut header, link_path, std::io::empty())
            .expect("append symlink entry");
        let enc = builder.into_inner().expect("finish tar");
        enc.finish().expect("finish gzip")
    }

    #[tokio::test]
    async fn signed_install_unit_accepts_valid_bundle_and_rejects_tamper_cases() {
        let (pk, sk) = generate_test_keypair();
        let (wrong_pk, _wrong_sk) = generate_test_keypair();

        let scratch = tempfile::tempdir().expect("scratch");
        let bundle_dir = scratch.path().join("bundle");
        fs::create_dir_all(&bundle_dir).expect("bundle dir");

        let weight_bytes = b"safetensors-fae-weights-v1";
        let archive_bytes = build_tar_gz(&[
            ("README.md", b"# x0x-Fae\n"),
            ("weights/adapter.safetensors", weight_bytes),
        ]);
        let archive_sig = sign_with_context(&sk, &archive_bytes).expect("sign archive");

        let manifest = PluginWeightManifest {
            schema_version: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
            plugin_id: "fae".to_string(),
            plugin_version: "0.1.0".to_string(),
            model_id: DEFAULT_FAE_MODEL.to_string(),
            model_revision: None,
            artifact_sha256: Some(sha256_hex_bytes(&archive_bytes)),
            files: vec![WeightFileEntry {
                path: "weights/adapter.safetensors".to_string(),
                sha256: sha256_hex_bytes(weight_bytes),
                size_bytes: weight_bytes.len() as u64,
            }],
        };
        let manifest_json = serde_json::to_vec_pretty(&manifest).expect("manifest json");
        let manifest_sig = sign_with_context(&sk, &manifest_json).expect("sign manifest");

        let archive_path = bundle_dir.join("x0x-fae.tar.gz");
        let archive_sig_path = bundle_dir.join("x0x-fae.tar.gz.sig");
        let manifest_path = bundle_dir.join("weights.manifest.json");
        let manifest_sig_path = bundle_dir.join("weights.manifest.json.sig");

        fs::write(&archive_path, &archive_bytes).expect("write archive");
        fs::write(&archive_sig_path, &archive_sig).expect("write archive sig");
        fs::write(&manifest_path, &manifest_json).expect("write manifest");
        fs::write(&manifest_sig_path, &manifest_sig).expect("write manifest sig");

        let x0x_home = scratch.path().join("x0x_home");
        let opts = PluginInstallOpts {
            name: "fae",
            artifact: Some(archive_path.to_str().unwrap()),
            artifact_sig: None,
            weights_manifest: None,
            weights_manifest_sig: None,
            weights_dir: None,
            skip_venv: true,
            model: None,
            adapter: None,
        };

        // 1. Valid signed install succeeds and writes verification hashes into plugins.lock.
        install_with_key(&x0x_home, &opts, OutputFormat::Text, &pk)
            .await
            .expect("valid signed install must succeed");

        let lock = read_plugins_lock(&plugins_lock_path(&x0x_home)).expect("read lock");
        let rec = lock.plugins.get("fae").expect("fae record");
        assert!(rec.verified_signature);
        assert_eq!(
            rec.manifest_sha256.as_deref(),
            Some(sha256_hex_bytes(&manifest_json).as_str())
        );
        assert_eq!(
            rec.artifact_sha256.as_deref(),
            Some(sha256_hex_bytes(&archive_bytes).as_str())
        );

        // 2. Wrong key is rejected and preserves existing installation.
        let home2 = scratch.path().join("home_wrong_key");
        let err = install_with_key(&home2, &opts, OutputFormat::Text, &wrong_pk)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("verification failed"));
        assert!(!fae_dir(&home2).exists());
        assert!(!plugins_lock_path(&home2).exists());

        // 3. Malformed/truncated signature is rejected.
        let bad_sig_path = bundle_dir.join("truncated.sig");
        fs::write(&bad_sig_path, &archive_sig[..SIGNATURE_SIZE / 2]).expect("write short sig");
        let bad_sig_opts = PluginInstallOpts {
            artifact_sig: Some(bad_sig_path.to_str().unwrap()),
            ..opts.clone()
        };
        assert!(
            install_with_key(&home2, &bad_sig_opts, OutputFormat::Text, &pk)
                .await
                .is_err()
        );
        assert!(!fae_dir(&home2).exists());
    }

    #[test]
    fn extract_tar_gz_safely_rejects_symlinks() {
        let scratch = tempfile::tempdir().expect("scratch");
        let archive_path = scratch.path().join("evil.tar.gz");
        let extract_dir = scratch.path().join("out");
        let bytes = build_symlink_tar_gz("weights/evil", "/etc/passwd");
        fs::write(&archive_path, bytes).expect("write tar");

        let err = extract_tar_gz_safely(&archive_path, &extract_dir).unwrap_err();
        assert!(
            err.to_string().contains("symlinks"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn validate_source_ref_rejects_http_urls() {
        let err =
            validate_source_ref("http://example.com/fae.tar.gz", "plugin archive").unwrap_err();
        assert!(err.to_string().contains("https://"));
    }

    #[test]
    fn https_redirect_policy_enforces_scheme_and_hop_cap() {
        for hops in 1..=MAX_FETCH_REDIRECTS {
            assert_eq!(
                evaluate_https_redirect("https", hops),
                RedirectDecision::Follow
            );
        }
        assert_eq!(
            evaluate_https_redirect("https", MAX_FETCH_REDIRECTS + 1),
            RedirectDecision::TooManyRedirects
        );
        for scheme in ["http", "file", "ftp", "data", ""] {
            assert_eq!(
                evaluate_https_redirect(scheme, 1),
                RedirectDecision::RejectNonHttps
            );
        }
    }

    #[tokio::test]
    async fn https_only_redirect_policy_refuses_http_redirect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                let response = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{addr}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, response.as_bytes()).await;
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
            }
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(https_only_redirect_policy())
            .build()
            .expect("build redirect test client");
        let err = client
            .get(format!("http://{addr}/redirect"))
            .send()
            .await
            .expect_err("http redirect must be refused");

        let mut chain = err.to_string();
        let mut source = std::error::Error::source(&err);
        while let Some(cause) = source {
            chain.push_str(": ");
            chain.push_str(&cause.to_string());
            source = cause.source();
        }
        assert!(
            chain.contains("refusing redirect to non-HTTPS scheme"),
            "unexpected error chain: {chain}"
        );

        server.abort();
    }

    #[test]
    fn normalize_tar_entry_path_rejects_traversal_and_absolute_paths() {
        for bad in [
            "../escape",
            "a/../../escape",
            "/etc/passwd",
            "a\\b",
            "C:foo",
        ] {
            assert!(
                normalize_tar_entry_path(bad, false).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn rollback_disarms_staging_and_preserves_backup_when_restore_fails() {
        let scratch = tempfile::tempdir().expect("scratch");
        let staging_dir = scratch.path().join("staging");
        fs::create_dir_all(&staging_dir).expect("staging dir");
        let backup_dir = staging_dir.join("backup");
        fs::create_dir_all(&backup_dir).expect("backup dir");
        fs::write(backup_dir.join("prior.txt"), b"prior-install").expect("write prior marker");

        let install_dir = scratch.path().join("missing_parent").join("fae");
        let cfg_path = scratch.path().join("fae.toml");

        let err = {
            let mut staging = TempDirGuard::new(staging_dir);
            let rollback = InstallRollback {
                staging: &mut staging,
                install_dir: &install_dir,
                backup_dir: &backup_dir,
                had_existing: true,
                cfg_path: &cfg_path,
                prior_cfg_bytes: None,
                cfg_modified: false,
            };
            rollback.execute(anyhow::anyhow!("post-swap write failed"))
        };

        let msg = err.to_string();
        assert!(msg.contains("post-swap write failed"), "unexpected: {msg}");
        assert!(
            msg.contains("failed to restore backup"),
            "unexpected: {msg}"
        );
        assert!(
            msg.contains(&backup_dir.display().to_string()),
            "unexpected: {msg}"
        );
        assert_eq!(
            fs::read(backup_dir.join("prior.txt")).expect("backup must survive guard drop"),
            b"prior-install"
        );
    }

    #[test]
    fn resolve_existing_adapter_path_distinguishes_invalid_outside_and_uncovered() {
        let scratch = tempfile::tempdir().expect("scratch");
        let install_dir = scratch.path().join("plugins/fae");
        fs::create_dir_all(install_dir.join("weights")).expect("create weights dir");
        let cfg_path = scratch.path().join("plugins/fae.toml");
        let manifest = PluginWeightManifest {
            schema_version: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
            plugin_id: "fae".to_string(),
            plugin_version: "0.1.0".to_string(),
            model_id: DEFAULT_FAE_MODEL.to_string(),
            model_revision: None,
            artifact_sha256: None,
            files: vec![WeightFileEntry {
                path: "weights/adapter.safetensors".to_string(),
                sha256: "0".repeat(64),
                size_bytes: 16,
            }],
        };

        let ok = resolve_existing_adapter_path(
            Path::new("weights/adapter.safetensors"),
            &manifest,
            &install_dir,
            &cfg_path,
        )
        .expect("relative manifest entry resolves");
        assert_eq!(ok, install_dir.join("weights/adapter.safetensors"));

        for bad in [
            Path::new("../escape.safetensors").to_path_buf(),
            Path::new("").to_path_buf(),
            install_dir.join("weights/../weights/adapter.safetensors"),
            install_dir.join("weights/../../outside.safetensors"),
        ] {
            let msg = resolve_existing_adapter_path(&bad, &manifest, &install_dir, &cfg_path)
                .unwrap_err()
                .to_string();
            assert!(msg.contains("is invalid"), "unexpected error: {msg}");
            assert!(
                !msg.contains("not covered by the signed weights.manifest.json"),
                "unexpected error: {msg}"
            );
        }

        let uncovered = resolve_existing_adapter_path(
            Path::new("weights/other.safetensors"),
            &manifest,
            &install_dir,
            &cfg_path,
        )
        .unwrap_err()
        .to_string();
        assert!(
            uncovered.contains("not covered by the signed weights.manifest.json"),
            "unexpected error: {uncovered}"
        );
        assert!(
            !uncovered.contains("is invalid"),
            "unexpected error: {uncovered}"
        );

        let outside = resolve_existing_adapter_path(
            Path::new("/tmp/outside-adapter.safetensors"),
            &manifest,
            &install_dir,
            &cfg_path,
        )
        .unwrap_err()
        .to_string();
        assert!(
            outside.contains("is outside"),
            "unexpected error: {outside}"
        );
        assert!(
            !outside.contains("not covered by the signed weights.manifest.json"),
            "unexpected error: {outside}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_existing_adapter_path_handles_symlinked_home_and_rejects_escapes() {
        let scratch = tempfile::tempdir().expect("scratch");
        let real_home = scratch.path().join("real_home");
        let link_home = scratch.path().join("link_home");
        let real_install = real_home.join("plugins/fae");
        let link_install = link_home.join("plugins/fae");
        fs::create_dir_all(real_install.join("weights")).expect("create real weights dir");
        fs::write(real_install.join("weights/adapter.safetensors"), b"adapter")
            .expect("write adapter");
        std::os::unix::fs::symlink(&real_home, &link_home).expect("symlink home");

        let outside_file = scratch.path().join("outside.safetensors");
        fs::write(&outside_file, b"outside").expect("write outside");
        std::os::unix::fs::symlink(
            &outside_file,
            real_install.join("weights/escape.safetensors"),
        )
        .expect("symlink escape");
        std::os::unix::fs::symlink(
            scratch.path().join("missing-outside.safetensors"),
            real_install.join("weights/dangling.safetensors"),
        )
        .expect("dangling symlink");

        let cfg_path = real_home.join("plugins/fae.toml");
        let manifest = PluginWeightManifest {
            schema_version: PLUGIN_WEIGHT_MANIFEST_SCHEMA,
            plugin_id: "fae".to_string(),
            plugin_version: "0.1.0".to_string(),
            model_id: DEFAULT_FAE_MODEL.to_string(),
            model_revision: None,
            artifact_sha256: None,
            files: vec![
                WeightFileEntry {
                    path: "weights/adapter.safetensors".to_string(),
                    sha256: "0".repeat(64),
                    size_bytes: 7,
                },
                WeightFileEntry {
                    path: "weights/future.safetensors".to_string(),
                    sha256: "1".repeat(64),
                    size_bytes: 7,
                },
                WeightFileEntry {
                    path: "weights/escape.safetensors".to_string(),
                    sha256: "2".repeat(64),
                    size_bytes: 7,
                },
                WeightFileEntry {
                    path: "weights/dangling.safetensors".to_string(),
                    sha256: "3".repeat(64),
                    size_bytes: 7,
                },
            ],
        };

        let resolved_from_link = resolve_existing_adapter_path(
            &link_install.join("weights/adapter.safetensors"),
            &manifest,
            &real_install,
            &cfg_path,
        )
        .expect("symlinked existing adapter path resolves");
        assert_eq!(
            resolved_from_link,
            real_install.join("weights/adapter.safetensors")
        );

        let resolved_with_link_install = resolve_existing_adapter_path(
            &real_install.join("weights/adapter.safetensors"),
            &manifest,
            &link_install,
            &cfg_path,
        )
        .expect("canonical existing adapter path resolves under symlinked install_dir");
        assert_eq!(
            resolved_with_link_install,
            link_install.join("weights/adapter.safetensors")
        );

        let resolved_future = resolve_existing_adapter_path(
            &link_install.join("weights/future.safetensors"),
            &manifest,
            &real_install,
            &cfg_path,
        )
        .expect("non-existent leaf under symlinked parent resolves");
        assert_eq!(
            resolved_future,
            real_install.join("weights/future.safetensors")
        );

        let escape_msg = resolve_existing_adapter_path(
            &real_install.join("weights/escape.safetensors"),
            &manifest,
            &real_install,
            &cfg_path,
        )
        .unwrap_err()
        .to_string();
        assert!(
            escape_msg.contains("is outside"),
            "unexpected error: {escape_msg}"
        );

        let dangling_msg = resolve_existing_adapter_path(
            &real_install.join("weights/dangling.safetensors"),
            &manifest,
            &real_install,
            &cfg_path,
        )
        .unwrap_err()
        .to_string();
        assert!(
            dangling_msg.contains("is invalid"),
            "unexpected error: {dangling_msg}"
        );
        assert!(
            !dangling_msg.contains("not covered"),
            "unexpected error: {dangling_msg}"
        );
    }
}
