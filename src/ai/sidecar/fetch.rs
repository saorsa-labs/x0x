//! Streaming, hash-verified fetch and hardened per-release extraction for `llama-server`
//! and its manifest-pinned sibling shared libraries.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::ai::sidecar::manifest::{
    is_shared_library_filename, validate_sha256, ArchiveFormat, SidecarFile, SidecarFileKind,
};
use crate::ai::sidecar::{SidecarArtifact, SidecarError, SidecarManifest};

const TEMP_FILE_ATTEMPTS: usize = 32;
const MAX_EXTRACTED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const EXTRACT_CHUNK_SIZE: usize = 64 * 1024;
const MAX_FETCH_REDIRECTS: usize = 5;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_SYMLINK_CHAIN_DEPTH: usize = 8;
const MAX_SYMLINK_TARGET_BYTES: usize = 255;

/// One installed sidecar file and its expected lowercase hex SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSidecarFile {
    /// Path to the installed file on disk.
    pub path: PathBuf,
    /// Expected 64-character lowercase hex SHA-256 digest from the signed manifest.
    pub sha256: String,
    /// Role of this installed file (`executable` or `shared_library`).
    pub kind: SidecarFileKind,
}

/// Receipt returned by [`fetch_sidecar`] after verifying the archive and every installed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledSidecar {
    /// Per-release installation directory (`<dest_dir>/llama-<tag>`).
    pub dir: PathBuf,
    /// Final path of the installed executable (`<dest_dir>/llama-<tag>/<exe_name>`).
    pub path: PathBuf,
    /// Pinned `llama.cpp` release tag from the verified manifest.
    pub llama_cpp_tag: String,
    /// Every installed file (the executable plus all pinned shared libraries) with its verified SHA-256.
    pub files: Vec<VerifiedSidecarFile>,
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
    // `attempt.previous()` includes the initial URL, so `previous_len > MAX_FETCH_REDIRECTS`
    // matches `reqwest::redirect::Policy::limited(MAX_FETCH_REDIRECTS)`.
    if previous_len > MAX_FETCH_REDIRECTS {
        return RedirectDecision::TooManyRedirects;
    }
    RedirectDecision::Follow
}

pub(crate) fn https_only_redirect_policy() -> reqwest::redirect::Policy {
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

/// Compute the lowercase hex SHA-256 digest of a regular file on disk.
pub fn sha256_file_hex(path: &Path) -> Result<String, SidecarError> {
    let mut file = File::open(path).map_err(|source| SidecarError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| SidecarError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(SidecarError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidInput, "path is not a regular file"),
        });
    }
    Ok(hex::encode(sha256_reader(&mut file, path)?))
}

pub(crate) fn open_regular_file_nofollow(path: &Path) -> Result<File, SidecarError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(|source| SidecarError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| SidecarError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(SidecarError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidInput, "path is not a regular file"),
        });
    }
    Ok(file)
}

pub(crate) fn verify_file_sha256_open(
    path: &Path,
    expected_hex: &str,
) -> Result<File, SidecarError> {
    validate_sha256(expected_hex)?;
    let expected_digest = hex::decode(expected_hex)
        .map_err(|_| SidecarError::InvalidSha256(expected_hex.to_string()))?;
    let mut file = open_regular_file_nofollow(path)?;
    let actual_digest = sha256_reader(&mut file, path)?;
    if !bool::from(actual_digest.as_slice().ct_eq(expected_digest.as_slice())) {
        return Err(SidecarError::BinarySha256Mismatch {
            path: path.to_path_buf(),
            expected: expected_hex.to_string(),
            actual: hex::encode(actual_digest),
        });
    }
    Ok(file)
}

pub(crate) fn verify_release_dir_entries(
    dir: &Path,
    expected_files: &[VerifiedSidecarFile],
) -> Result<(), SidecarError> {
    let meta = std::fs::symlink_metadata(dir).map_err(|source| SidecarError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(SidecarError::Io {
            path: dir.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "sidecar install path is not a directory",
            ),
        });
    }

    let mut expected_names = BTreeSet::new();
    for entry in expected_files {
        let Some(parent) = entry.path.parent() else {
            return Err(SidecarError::UnexpectedFileInInstallDir {
                path: entry.path.clone(),
            });
        };
        if parent != dir {
            return Err(SidecarError::UnexpectedFileInInstallDir {
                path: entry.path.clone(),
            });
        }
        let Some(name) = entry.path.file_name().and_then(|n| n.to_str()) else {
            return Err(SidecarError::UnexpectedFileInInstallDir {
                path: entry.path.clone(),
            });
        };
        expected_names.insert(name.to_string());
    }

    let read_dir = std::fs::read_dir(dir).map_err(|source| SidecarError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for dir_entry in read_dir {
        let dir_entry = dir_entry.map_err(|source| SidecarError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let name = dir_entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err(SidecarError::UnexpectedFileInInstallDir {
                path: dir_entry.path(),
            });
        };
        if !expected_names.contains(name_str) {
            return Err(SidecarError::UnexpectedFileInInstallDir {
                path: dir_entry.path(),
            });
        }
    }

    Ok(())
}

pub(crate) fn verify_release_dir_contents(
    dir: &Path,
    expected_files: &[VerifiedSidecarFile],
) -> Result<(), SidecarError> {
    verify_release_dir_entries(dir, expected_files)?;
    for entry in expected_files {
        let _ = verify_file_sha256_open(&entry.path, &entry.sha256)?;
    }
    Ok(())
}

pub(crate) fn sha256_reader<R: Read>(
    reader: &mut R,
    path: &Path,
) -> Result<[u8; 32], SidecarError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; EXTRACT_CHUNK_SIZE];
    loop {
        let n = reader.read(&mut buf).map_err(|source| SidecarError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Streaming byte source returned by a [`SidecarFetcher`].
pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, SidecarError>> + Send>>;

/// Injectable HTTP transport used by [`fetch_sidecar`].
#[async_trait]
pub trait SidecarFetcher: Send + Sync {
    /// Open a streaming download for the pinned artifact URL.
    async fn fetch(&self, url: &str) -> Result<ByteStream, SidecarError>;
}

/// Production [`SidecarFetcher`] backed by `reqwest::Client`.
#[derive(Debug, Clone)]
pub struct ReqwestSidecarFetcher {
    client: reqwest::Client,
}

impl ReqwestSidecarFetcher {
    /// Build an HTTPS-only fetcher with bounded HTTPS-only redirects and conservative timeouts.
    pub fn new() -> Result<Self, SidecarError> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .read_timeout(DEFAULT_READ_TIMEOUT)
            .redirect(https_only_redirect_policy())
            .build()
            .map_err(|e| SidecarError::Fetch(format!("failed to build HTTP client: {e}")))?;
        Ok(Self { client })
    }

    /// Wrap an existing `reqwest::Client`.
    #[must_use]
    pub fn with_client(client: reqwest::Client) -> Self {
        Self { client }
    }
}

fn format_reqwest_error(err: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        out.push_str(": ");
        out.push_str(&cause.to_string());
        source = cause.source();
    }
    out
}

#[async_trait]
impl SidecarFetcher for ReqwestSidecarFetcher {
    async fn fetch(&self, url: &str) -> Result<ByteStream, SidecarError> {
        let response = self.client.get(url).send().await.map_err(|e| {
            SidecarError::Fetch(format!("HTTP request failed: {}", format_reqwest_error(&e)))
        })?;
        let status = response.status();
        if !status.is_success() {
            return Err(SidecarError::Fetch(format!(
                "unexpected HTTP status {status}"
            )));
        }
        let stream = response
            .bytes_stream()
            .map(|item| item.map_err(|e| SidecarError::Fetch(format!("stream read error: {e}"))));
        Ok(Box::pin(stream))
    }
}

/// Fetch, verify, extract, and atomically install the manifest-pinned `llama-server` release.
///
/// If `<dest_dir>/llama-<tag>/` already exists and every listed file verifies against the
/// signed manifest (with no unexpected extra files), that directory is reused without
/// re-downloading. Otherwise, streams the archive to a `.part` file in `dest_dir`, verifies
/// exact byte length and archive SHA-256 **before** touching any archive parser, extracts
/// **only** the files listed in `artifact.files` from the same open file handle (no re-open
/// by path between check and extraction) after rejecting path traversal across the entire
/// archive, hashes every extracted file from the same write handle against its manifest
/// SHA-256, stages all files with mode `0o700` inside `dest_dir/.llama-<tag>.staging-<rand>`,
/// and atomically renames the staging directory to `dest_dir/llama-<tag>/`. Nothing is
/// executed during fetch, another release tag's directory is never modified, and any failure
/// cleans up only the `.part` file and staging directory.
pub async fn fetch_sidecar<F: SidecarFetcher + ?Sized>(
    manifest: &SidecarManifest,
    target: &str,
    fetcher: &F,
    dest_dir: &Path,
) -> Result<InstalledSidecar, SidecarError> {
    manifest.validate()?;
    let artifact = manifest
        .artifact_for_target(target)
        .ok_or_else(|| SidecarError::TargetNotFound {
            target: target.to_string(),
        })?
        .clone();
    let format = artifact.archive_format()?;

    let target_dir = dest_dir.join(format!("llama-{}", manifest.llama_cpp_tag));
    let expected_files = build_expected_installed_files(&target_dir, &artifact)?;
    let exe_path = expected_files
        .iter()
        .find(|f| f.kind == SidecarFileKind::Executable)
        .map(|f| f.path.clone())
        .ok_or(SidecarError::InvalidExecutableCount { count: 0 })?;

    let target_dir_check = target_dir.clone();
    let expected_check = expected_files.clone();
    let reused = tokio::task::spawn_blocking(move || {
        check_existing_release_dir(&target_dir_check, &expected_check)
    })
    .await
    .map_err(|e| SidecarError::Internal(format!("release verification task failed: {e}")))??;

    if reused {
        return Ok(InstalledSidecar {
            dir: target_dir,
            path: exe_path,
            llama_cpp_tag: manifest.llama_cpp_tag.clone(),
            files: expected_files,
        });
    }

    std::fs::create_dir_all(dest_dir).map_err(|source| SidecarError::Io {
        path: dest_dir.to_path_buf(),
        source,
    })?;

    let (part_path, mut part_file) =
        create_unique_temp_file(dest_dir, &manifest.llama_cpp_tag, "part", 0o600)?;
    let _part_guard = TempFileGuard::new(part_path.clone());

    let mut stream = fetcher.fetch(&artifact.url).await?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        let next_total = written.saturating_add(chunk.len() as u64);
        if next_total > artifact.size_bytes {
            return Err(SidecarError::SizeMismatch {
                expected: artifact.size_bytes,
                actual: next_total,
            });
        }
        part_file
            .write_all(&chunk)
            .map_err(|source| SidecarError::Io {
                path: part_path.clone(),
                source,
            })?;
        hasher.update(&chunk);
        written = next_total;
    }

    if written != artifact.size_bytes {
        return Err(SidecarError::SizeMismatch {
            expected: artifact.size_bytes,
            actual: written,
        });
    }

    part_file.flush().map_err(|source| SidecarError::Io {
        path: part_path.clone(),
        source,
    })?;
    part_file.sync_all().map_err(|source| SidecarError::Io {
        path: part_path.clone(),
        source,
    })?;

    let actual_digest = hasher.finalize();
    let expected_digest = hex::decode(&artifact.sha256)
        .map_err(|_| SidecarError::InvalidSha256(artifact.sha256.clone()))?;
    if !bool::from(actual_digest.as_slice().ct_eq(expected_digest.as_slice())) {
        return Err(SidecarError::Sha256Mismatch {
            expected: artifact.sha256,
            actual: hex::encode(actual_digest),
        });
    }

    part_file
        .seek(SeekFrom::Start(0))
        .map_err(|source| SidecarError::Io {
            path: part_path.clone(),
            source,
        })?;

    let dest_dir_owned = dest_dir.to_path_buf();
    let tag_owned = manifest.llama_cpp_tag.clone();
    let part_path_owned = part_path.clone();
    let target_dir_owned = target_dir.clone();
    let expected_files_owned = expected_files.clone();

    tokio::task::spawn_blocking(move || {
        extract_and_install_from_file(
            part_file,
            &part_path_owned,
            &dest_dir_owned,
            &tag_owned,
            &artifact,
            format,
            &target_dir_owned,
            &expected_files_owned,
        )
    })
    .await
    .map_err(|e| SidecarError::Internal(format!("extraction task failed: {e}")))??;

    Ok(InstalledSidecar {
        dir: target_dir,
        path: exe_path,
        llama_cpp_tag: manifest.llama_cpp_tag.clone(),
        files: expected_files,
    })
}

fn build_expected_installed_files(
    target_dir: &Path,
    artifact: &SidecarArtifact,
) -> Result<Vec<VerifiedSidecarFile>, SidecarError> {
    let mut out = Vec::with_capacity(artifact.files.len());
    for file in &artifact.files {
        let name = file
            .installed_name()
            .ok_or_else(|| SidecarError::InvalidFilePath(file.path_in_archive.clone()))?;
        out.push(VerifiedSidecarFile {
            path: target_dir.join(name),
            sha256: file.sha256.clone(),
            kind: file.kind,
        });
    }
    Ok(out)
}

fn check_existing_release_dir(
    target_dir: &Path,
    expected_files: &[VerifiedSidecarFile],
) -> Result<bool, SidecarError> {
    match std::fs::symlink_metadata(target_dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(SidecarError::Io {
            path: target_dir.to_path_buf(),
            source,
        }),
        Ok(_) => {
            verify_release_dir_contents(target_dir, expected_files)?;
            Ok(true)
        }
    }
}

fn join_archive_sibling(parent_dir: &str, name: &str) -> String {
    if parent_dir.is_empty() {
        name.to_string()
    } else {
        format!("{parent_dir}/{name}")
    }
}

fn validate_sibling_symlink_target(
    entry_path: &str,
    entry_name: &str,
    raw_target: &str,
) -> Result<String, SidecarError> {
    if raw_target.is_empty() || raw_target == entry_name || !is_shared_library_filename(raw_target)
    {
        return Err(SidecarError::ArchivePathTraversal {
            path: format!("{entry_path} -> {raw_target}"),
        });
    }
    Ok(raw_target.to_string())
}

fn resolve_listed_symlinks<'a>(
    listed_by_path: &BTreeMap<&'a str, &'a SidecarFile>,
    pending_symlinks: &BTreeMap<String, String>,
    all_sibling_symlinks: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Vec<&'a SidecarFile>>, SidecarError> {
    let mut targets_needed: BTreeMap<String, Vec<&'a SidecarFile>> = BTreeMap::new();
    for (listed_path, first_target) in pending_symlinks {
        let Some(&listed_file) = listed_by_path.get(listed_path.as_str()) else {
            continue;
        };
        let mut current = first_target.as_str();
        let mut resolved: Option<&str> = None;
        let mut visited = BTreeSet::new();
        visited.insert(listed_path.as_str());
        for _ in 0..MAX_SYMLINK_CHAIN_DEPTH {
            if !visited.insert(current) {
                break;
            }
            if let Some(next) = all_sibling_symlinks.get(current) {
                current = next.as_str();
            } else {
                resolved = Some(current);
                break;
            }
        }
        let Some(target_path) = resolved else {
            return Err(SidecarError::InvalidArchiveEntry {
                path: listed_path.clone(),
                reason: "shared library symlink chain is cyclic or exceeds maximum depth"
                    .to_string(),
            });
        };
        targets_needed
            .entry(target_path.to_string())
            .or_default()
            .push(listed_file);
    }
    Ok(targets_needed)
}

#[allow(clippy::too_many_arguments)]
fn extract_and_install_from_file(
    mut archive_file: File,
    archive_path: &Path,
    dest_dir: &Path,
    tag: &str,
    artifact: &SidecarArtifact,
    format: ArchiveFormat,
    target_dir: &Path,
    expected_files: &[VerifiedSidecarFile],
) -> Result<(), SidecarError> {
    archive_file
        .seek(SeekFrom::Start(0))
        .map_err(|source| SidecarError::Io {
            path: archive_path.to_path_buf(),
            source,
        })?;

    let staging_dir = create_unique_staging_dir(dest_dir, tag)?;
    let mut staging_guard = TempDirGuard::new(staging_dir.clone());

    match format {
        ArchiveFormat::TarGz => {
            extract_listed_from_tar_gz(&mut archive_file, archive_path, &staging_dir, artifact)?
        }
        ArchiveFormat::Zip => {
            extract_listed_from_zip(&mut archive_file, archive_path, &staging_dir, artifact)?
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staging_dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |source| SidecarError::Io {
                path: staging_dir.clone(),
                source,
            },
        )?;
        if let Ok(dir) = File::open(&staging_dir) {
            let _ = dir.sync_all();
        }
    }

    match std::fs::rename(&staging_dir, target_dir) {
        Ok(()) => {
            staging_guard.disarm();
        }
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::AlreadyExists | io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            if verify_release_dir_contents(target_dir, expected_files).is_ok() {
                return Ok(());
            }
            return Err(SidecarError::Io {
                path: target_dir.to_path_buf(),
                source: err,
            });
        }
        Err(source) => {
            return Err(SidecarError::Io {
                path: target_dir.to_path_buf(),
                source,
            });
        }
    }

    #[cfg(unix)]
    if let Ok(dir) = File::open(dest_dir) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn create_staged_file(
    staging_dir: &Path,
    installed_name: &str,
) -> Result<(PathBuf, File), SidecarError> {
    let staged_path = staging_dir.join(installed_name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o700);
    }
    let file = options
        .open(&staged_path)
        .map_err(|source| SidecarError::Io {
            path: staged_path.clone(),
            source,
        })?;
    Ok((staged_path, file))
}

fn finalize_and_verify_staged_file(
    staged_path: &Path,
    mut file: File,
    actual_digest: [u8; 32],
    listed: &SidecarFile,
) -> Result<(), SidecarError> {
    let expected_digest = hex::decode(&listed.sha256)
        .map_err(|_| SidecarError::InvalidSha256(listed.sha256.clone()))?;
    if !bool::from(actual_digest.as_slice().ct_eq(expected_digest.as_slice())) {
        return Err(SidecarError::BinarySha256Mismatch {
            path: PathBuf::from(&listed.path_in_archive),
            expected: listed.sha256.clone(),
            actual: hex::encode(actual_digest),
        });
    }
    file.flush().map_err(|source| SidecarError::Io {
        path: staged_path.to_path_buf(),
        source,
    })?;
    file.sync_all().map_err(|source| SidecarError::Io {
        path: staged_path.to_path_buf(),
        source,
    })?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Always pin mode to 0700 regardless of archive Unix mode or umask so
        // setuid/setgid/sticky/world bits cannot land on installed files.
        std::fs::set_permissions(staged_path, std::fs::Permissions::from_mode(0o700)).map_err(
            |source| SidecarError::Io {
                path: staged_path.to_path_buf(),
                source,
            },
        )?;
    }
    Ok(())
}

fn extract_listed_from_tar_gz(
    archive_file: &mut File,
    archive_path: &Path,
    staging_dir: &Path,
    artifact: &SidecarArtifact,
) -> Result<(), SidecarError> {
    let listed_by_path: BTreeMap<&str, &SidecarFile> = artifact
        .files
        .iter()
        .map(|f| (f.path_in_archive.as_str(), f))
        .collect();
    let lib_parent_dirs: BTreeSet<&str> = artifact
        .files
        .iter()
        .filter(|f| f.kind == SidecarFileKind::SharedLibrary)
        .map(SidecarFile::archive_parent_dir)
        .collect();

    let mut seen_listed = BTreeSet::new();
    let mut verified_listed = BTreeSet::new();
    let mut pending_symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut all_sibling_symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut total_extracted: u64 = 0;

    {
        let decoder = flate2::read::GzDecoder::new(&mut *archive_file);
        let mut archive = tar::Archive::new(decoder);
        let entries = archive
            .entries()
            .map_err(|e| SidecarError::Archive(format!("failed to read tar entries: {e}")))?;

        for entry_res in entries {
            let mut entry =
                entry_res.map_err(|e| SidecarError::Archive(format!("corrupt tar entry: {e}")))?;
            let entry_type = entry.header().entry_type();
            let raw_bytes = entry.path_bytes();
            let raw_str = std::str::from_utf8(raw_bytes.as_ref()).map_err(|_| {
                SidecarError::ArchivePathTraversal {
                    path: String::from_utf8_lossy(raw_bytes.as_ref()).into_owned(),
                }
            })?;

            let is_dir = entry_type == tar::EntryType::Directory;
            let Some(normalized) = normalize_archive_entry_path(raw_str, is_dir)? else {
                continue;
            };

            if let Some(&listed) = listed_by_path.get(normalized.as_str()) {
                if !seen_listed.insert(normalized.clone()) {
                    return Err(SidecarError::DuplicateArchiveEntry { path: normalized });
                }
                let installed_name = listed
                    .installed_name()
                    .ok_or_else(|| SidecarError::InvalidFilePath(listed.path_in_archive.clone()))?;

                match (listed.kind, entry_type) {
                    (_, tar::EntryType::Regular) => {
                        let (staged_path, mut out_file) =
                            create_staged_file(staging_dir, installed_name)?;
                        let (digest, _) = copy_bounded_multi(
                            &mut entry,
                            std::slice::from_mut(&mut out_file),
                            &normalized,
                            &mut total_extracted,
                        )?;
                        finalize_and_verify_staged_file(&staged_path, out_file, digest, listed)?;
                        verified_listed.insert(normalized);
                    }
                    (SidecarFileKind::SharedLibrary, tar::EntryType::Symlink) => {
                        let link_target = entry
                            .link_name()
                            .map_err(|e| {
                                SidecarError::Archive(format!(
                                    "failed reading tar symlink target for {normalized:?}: {e}"
                                ))
                            })?
                            .ok_or_else(|| SidecarError::InvalidArchiveEntry {
                                path: normalized.clone(),
                                reason: "symlink entry missing target".to_string(),
                            })?;
                        let target_str = link_target.to_str().ok_or_else(|| {
                            SidecarError::ArchivePathTraversal {
                                path: normalized.clone(),
                            }
                        })?;
                        let validated_target = validate_sibling_symlink_target(
                            &normalized,
                            installed_name,
                            target_str,
                        )?;
                        let target_path =
                            join_archive_sibling(listed.archive_parent_dir(), &validated_target);
                        pending_symlinks.insert(normalized.clone(), target_path.clone());
                        all_sibling_symlinks.insert(normalized, target_path);
                    }
                    (SidecarFileKind::Executable, other) => {
                        return Err(SidecarError::InvalidArchiveEntry {
                            path: normalized,
                            reason: format!("expected regular file, found {other:?}"),
                        });
                    }
                    (SidecarFileKind::SharedLibrary, other) => {
                        return Err(SidecarError::InvalidArchiveEntry {
                            path: normalized,
                            reason: format!(
                                "expected regular file or symlink for shared library, found {other:?}"
                            ),
                        });
                    }
                }
                continue;
            }

            if entry_type == tar::EntryType::Symlink {
                let (parent_dir, entry_name) = normalized
                    .rsplit_once('/')
                    .map_or(("", normalized.as_str()), |pair| pair);
                if lib_parent_dirs.contains(parent_dir) && is_shared_library_filename(entry_name) {
                    if let Ok(Some(link_target)) = entry.link_name() {
                        if let Some(target_str) = link_target.to_str() {
                            if let Ok(validated_target) =
                                validate_sibling_symlink_target(&normalized, entry_name, target_str)
                            {
                                let target_path =
                                    join_archive_sibling(parent_dir, &validated_target);
                                all_sibling_symlinks.insert(normalized, target_path);
                            }
                        }
                    }
                }
            }
        }
    }

    if !pending_symlinks.is_empty() {
        let targets_needed =
            resolve_listed_symlinks(&listed_by_path, &pending_symlinks, &all_sibling_symlinks)?;
        archive_file
            .seek(SeekFrom::Start(0))
            .map_err(|source| SidecarError::Io {
                path: archive_path.to_path_buf(),
                source,
            })?;

        let decoder = flate2::read::GzDecoder::new(&mut *archive_file);
        let mut archive = tar::Archive::new(decoder);
        let entries = archive
            .entries()
            .map_err(|e| SidecarError::Archive(format!("failed to read tar entries: {e}")))?;

        let mut seen_targets = BTreeSet::new();
        for entry_res in entries {
            let mut entry =
                entry_res.map_err(|e| SidecarError::Archive(format!("corrupt tar entry: {e}")))?;
            let entry_type = entry.header().entry_type();
            let raw_bytes = entry.path_bytes();
            let raw_str = std::str::from_utf8(raw_bytes.as_ref()).map_err(|_| {
                SidecarError::ArchivePathTraversal {
                    path: String::from_utf8_lossy(raw_bytes.as_ref()).into_owned(),
                }
            })?;

            let is_dir = entry_type == tar::EntryType::Directory;
            let Some(normalized) = normalize_archive_entry_path(raw_str, is_dir)? else {
                continue;
            };
            let Some(waiters) = targets_needed.get(&normalized) else {
                continue;
            };
            if entry_type != tar::EntryType::Regular {
                return Err(SidecarError::InvalidArchiveEntry {
                    path: normalized,
                    reason: format!(
                        "shared library symlink target must be a regular file, found {entry_type:?}"
                    ),
                });
            }
            if !seen_targets.insert(normalized.clone()) {
                return Err(SidecarError::DuplicateArchiveEntry { path: normalized });
            }

            let mut staged_paths = Vec::with_capacity(waiters.len());
            let mut out_files = Vec::with_capacity(waiters.len());
            for listed in waiters {
                let installed_name = listed
                    .installed_name()
                    .ok_or_else(|| SidecarError::InvalidFilePath(listed.path_in_archive.clone()))?;
                let (staged_path, out_file) = create_staged_file(staging_dir, installed_name)?;
                staged_paths.push(staged_path);
                out_files.push(out_file);
            }
            let (digest, _) = copy_bounded_multi(
                &mut entry,
                &mut out_files,
                &normalized,
                &mut total_extracted,
            )?;
            for ((staged_path, out_file), listed) in
                staged_paths.into_iter().zip(out_files).zip(waiters.iter())
            {
                finalize_and_verify_staged_file(&staged_path, out_file, digest, listed)?;
                verified_listed.insert(listed.path_in_archive.clone());
            }
        }
    }

    ensure_all_listed_verified(artifact, &verified_listed, &pending_symlinks)
}

fn extract_listed_from_zip(
    archive_file: &mut File,
    archive_path: &Path,
    staging_dir: &Path,
    artifact: &SidecarArtifact,
) -> Result<(), SidecarError> {
    let listed_by_path: BTreeMap<&str, &SidecarFile> = artifact
        .files
        .iter()
        .map(|f| (f.path_in_archive.as_str(), f))
        .collect();
    let lib_parent_dirs: BTreeSet<&str> = artifact
        .files
        .iter()
        .filter(|f| f.kind == SidecarFileKind::SharedLibrary)
        .map(SidecarFile::archive_parent_dir)
        .collect();

    let mut archive = zip::ZipArchive::new(&mut *archive_file)
        .map_err(|e| SidecarError::Archive(format!("failed to open zip archive: {e}")))?;

    let mut seen_listed = BTreeSet::new();
    let mut verified_listed = BTreeSet::new();
    let mut pending_symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut all_sibling_symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut regular_entry_indices: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut total_extracted: u64 = 0;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| SidecarError::Archive(format!("corrupt zip entry: {e}")))?;

        let is_dir = entry.is_dir();
        let is_file = entry.is_file();
        let is_symlink = entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|mode| (mode & 0o170_000) == 0o120_000);

        let normalized = {
            let raw_name = entry
                .name()
                .map_err(|e| SidecarError::Archive(format!("invalid zip entry name: {e}")))?;
            normalize_archive_entry_path(raw_name.as_ref(), is_dir)?
        };
        let Some(normalized) = normalized else {
            continue;
        };

        if !is_symlink && is_file {
            regular_entry_indices
                .entry(normalized.clone())
                .or_default()
                .push(i);
        }

        if let Some(&listed) = listed_by_path.get(normalized.as_str()) {
            if !seen_listed.insert(normalized.clone()) {
                return Err(SidecarError::DuplicateArchiveEntry { path: normalized });
            }
            let installed_name = listed
                .installed_name()
                .ok_or_else(|| SidecarError::InvalidFilePath(listed.path_in_archive.clone()))?;

            if is_symlink {
                if listed.kind != SidecarFileKind::SharedLibrary {
                    return Err(SidecarError::InvalidArchiveEntry {
                        path: normalized,
                        reason: "expected regular file, found non-regular or symlink entry"
                            .to_string(),
                    });
                }
                let target_str = read_zip_symlink_target(&mut entry, &normalized)?;
                let validated_target =
                    validate_sibling_symlink_target(&normalized, installed_name, &target_str)?;
                let target_path =
                    join_archive_sibling(listed.archive_parent_dir(), &validated_target);
                pending_symlinks.insert(normalized.clone(), target_path.clone());
                all_sibling_symlinks.insert(normalized, target_path);
            } else if is_file {
                let (staged_path, mut out_file) = create_staged_file(staging_dir, installed_name)?;
                let (digest, _) = copy_bounded_multi(
                    &mut entry,
                    std::slice::from_mut(&mut out_file),
                    &normalized,
                    &mut total_extracted,
                )?;
                finalize_and_verify_staged_file(&staged_path, out_file, digest, listed)?;
                verified_listed.insert(normalized);
            } else {
                return Err(SidecarError::InvalidArchiveEntry {
                    path: normalized,
                    reason: "expected regular file, found non-regular entry".to_string(),
                });
            }
            continue;
        }

        if is_symlink {
            let (parent_dir, entry_name) = normalized
                .rsplit_once('/')
                .map_or(("", normalized.as_str()), |pair| pair);
            if lib_parent_dirs.contains(parent_dir) && is_shared_library_filename(entry_name) {
                if let Ok(target_str) = read_zip_symlink_target(&mut entry, &normalized) {
                    if let Ok(validated_target) =
                        validate_sibling_symlink_target(&normalized, entry_name, &target_str)
                    {
                        let target_path = join_archive_sibling(parent_dir, &validated_target);
                        all_sibling_symlinks.insert(normalized, target_path);
                    }
                }
            }
        }
    }

    if !pending_symlinks.is_empty() {
        let targets_needed =
            resolve_listed_symlinks(&listed_by_path, &pending_symlinks, &all_sibling_symlinks)?;
        for (target_path, waiters) in &targets_needed {
            let Some(indices) = regular_entry_indices.get(target_path) else {
                continue;
            };
            if indices.len() > 1 {
                return Err(SidecarError::DuplicateArchiveEntry {
                    path: target_path.clone(),
                });
            }
            let idx = indices[0];
            let mut entry = archive
                .by_index(idx)
                .map_err(|e| SidecarError::Archive(format!("corrupt zip entry: {e}")))?;

            let mut staged_paths = Vec::with_capacity(waiters.len());
            let mut out_files = Vec::with_capacity(waiters.len());
            for listed in waiters {
                let installed_name = listed
                    .installed_name()
                    .ok_or_else(|| SidecarError::InvalidFilePath(listed.path_in_archive.clone()))?;
                let (staged_path, out_file) = create_staged_file(staging_dir, installed_name)?;
                staged_paths.push(staged_path);
                out_files.push(out_file);
            }
            let (digest, _) = copy_bounded_multi(
                &mut entry,
                &mut out_files,
                target_path,
                &mut total_extracted,
            )?;
            for ((staged_path, out_file), listed) in
                staged_paths.into_iter().zip(out_files).zip(waiters.iter())
            {
                finalize_and_verify_staged_file(&staged_path, out_file, digest, listed)?;
                verified_listed.insert(listed.path_in_archive.clone());
            }
        }
    }

    let _ = archive_path;
    ensure_all_listed_verified(artifact, &verified_listed, &pending_symlinks)
}

fn read_zip_symlink_target<R: Read>(
    entry: &mut R,
    normalized: &str,
) -> Result<String, SidecarError> {
    let mut target_buf = Vec::new();
    entry
        .take((MAX_SYMLINK_TARGET_BYTES + 1) as u64)
        .read_to_end(&mut target_buf)
        .map_err(|e| {
            SidecarError::Archive(format!(
                "failed reading zip symlink target for {normalized:?}: {e}"
            ))
        })?;
    let target_str =
        std::str::from_utf8(&target_buf).map_err(|_| SidecarError::ArchivePathTraversal {
            path: normalized.to_string(),
        })?;
    Ok(target_str.to_string())
}

fn ensure_all_listed_verified(
    artifact: &SidecarArtifact,
    verified_listed: &BTreeSet<String>,
    pending_symlinks: &BTreeMap<String, String>,
) -> Result<(), SidecarError> {
    for listed in &artifact.files {
        if !verified_listed.contains(&listed.path_in_archive) {
            if pending_symlinks.contains_key(&listed.path_in_archive) {
                return Err(SidecarError::InvalidArchiveEntry {
                    path: listed.path_in_archive.clone(),
                    reason:
                        "shared library symlink does not resolve to a regular file in the archive"
                            .to_string(),
                });
            }
            return Err(SidecarError::MissingFileInArchive {
                path: listed.path_in_archive.clone(),
            });
        }
    }
    Ok(())
}

fn copy_bounded_multi<R: Read>(
    reader: &mut R,
    outputs: &mut [File],
    entry_path: &str,
    total_extracted: &mut u64,
) -> Result<([u8; 32], u64), SidecarError> {
    let remaining = MAX_EXTRACTED_BYTES.saturating_sub(*total_extracted);
    let mut limited = reader.take(remaining.saturating_add(1));
    let mut buf = vec![0u8; EXTRACT_CHUNK_SIZE];
    let mut entry_bytes: u64 = 0;
    let mut hasher = Sha256::new();

    loop {
        let n = limited.read(&mut buf).map_err(|e| {
            SidecarError::Archive(format!("failed reading archive entry {entry_path:?}: {e}"))
        })?;
        if n == 0 {
            break;
        }
        entry_bytes = entry_bytes.saturating_add(n as u64);
        *total_extracted = total_extracted.saturating_add(n as u64);
        if *total_extracted > MAX_EXTRACTED_BYTES {
            return Err(SidecarError::InvalidArchiveEntry {
                path: entry_path.to_string(),
                reason: format!("extracted files exceed {MAX_EXTRACTED_BYTES} byte limit"),
            });
        }
        hasher.update(&buf[..n]);
        for output in outputs.iter_mut() {
            output.write_all(&buf[..n]).map_err(|e| {
                SidecarError::Archive(format!("failed writing extracted file {entry_path:?}: {e}"))
            })?;
        }
    }

    if entry_bytes == 0 {
        return Err(SidecarError::InvalidArchiveEntry {
            path: entry_path.to_string(),
            reason: "extracted file is empty".to_string(),
        });
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok((out, entry_bytes))
}

/// Validate an archive entry path against traversal, absolute paths, and unsafe characters.
///
/// Returns `Ok(None)` for benign root-directory markers (`.` or `./` when `is_dir` is true)
/// and `Ok(Some(normalized))` for safe relative paths with any leading `./` stripped.
fn normalize_archive_entry_path(raw: &str, is_dir: bool) -> Result<Option<String>, SidecarError> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.starts_with('/')
        || raw.bytes().any(|b| b.is_ascii_control())
        || Path::new(raw).is_absolute()
    {
        return Err(SidecarError::ArchivePathTraversal {
            path: raw.to_string(),
        });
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
        return Err(SidecarError::ArchivePathTraversal {
            path: raw.to_string(),
        });
    }

    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SidecarError::ArchivePathTraversal {
                path: raw.to_string(),
            });
        }
    }

    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(SidecarError::ArchivePathTraversal {
                    path: raw.to_string(),
                });
            }
        }
    }

    Ok(Some(trimmed.to_string()))
}

fn create_unique_staging_dir(dest_dir: &Path, tag: &str) -> Result<PathBuf, SidecarError> {
    for _ in 0..TEMP_FILE_ATTEMPTS {
        let candidate = dest_dir.join(format!(
            ".llama-{tag}.staging-{:016x}",
            rand::random::<u64>()
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(SidecarError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    Err(SidecarError::Io {
        path: dest_dir.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not reserve temporary sidecar staging directory",
        ),
    })
}

fn create_unique_temp_file(
    dest_dir: &Path,
    tag: &str,
    suffix: &str,
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
) -> Result<(PathBuf, File), SidecarError> {
    for _ in 0..TEMP_FILE_ATTEMPTS {
        let candidate = dest_dir.join(format!(
            ".llama-server-{tag}.{}.{:016x}.{suffix}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        match options.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(SidecarError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    Err(SidecarError::Io {
        path: dest_dir.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not reserve temporary sidecar file",
        ),
    })
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai::sidecar::SIDECAR_MANIFEST_SCHEMA;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::Router;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tempfile::TempDir;

    struct LoopbackRedirectFetcher {
        base_http_url: String,
        client: reqwest::Client,
        calls: Arc<AtomicUsize>,
    }

    impl LoopbackRedirectFetcher {
        fn new(addr: std::net::SocketAddr) -> Self {
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            Self {
                base_http_url: format!("http://{addr}"),
                client,
                calls: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl SidecarFetcher for LoopbackRedirectFetcher {
        async fn fetch(&self, url: &str) -> Result<ByteStream, SidecarError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let path = url
                .strip_prefix("https://releases.example.test")
                .ok_or_else(|| SidecarError::Fetch(format!("unexpected test URL: {url}")))?;
            let mapped = format!("{}{path}", self.base_http_url);
            let inner = ReqwestSidecarFetcher::with_client(self.client.clone());
            inner.fetch(&mapped).await
        }
    }

    async fn spawn_fixture_server(
        routes: HashMap<String, Vec<u8>>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let state = Arc::new(routes);
        let app = Router::new()
            .route(
                "/*path",
                get(
                    |State(map): State<Arc<HashMap<String, Vec<u8>>>>,
                     axum::extract::Path(path): axum::extract::Path<String>| async move {
                        let key = format!("/{path}");
                        match map.get(&key) {
                            Some(bytes) => (StatusCode::OK, bytes.clone()),
                            None => (StatusCode::NOT_FOUND, Vec::new()),
                        }
                    },
                ),
            )
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    fn build_tar_gz(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
        let buf = Vec::new();
        let encoder = flate2::write::GzEncoder::new(buf, flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        for (name, entry_type, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*entry_type);
            header.set_size(data.len() as u64);
            header.set_mode(0o4777);
            let raw_name = name.as_bytes();
            let path_slot = header.as_gnu_mut().unwrap();
            let copy_len = raw_name.len().min(path_slot.name.len() - 1);
            path_slot.name[..copy_len].copy_from_slice(&raw_name[..copy_len]);
            path_slot.name[copy_len] = 0;
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap()
    }

    fn build_zip(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        for (name, data, unix_mode) in entries {
            let mut opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            if let Some(mode) = unix_mode {
                opts = opts
                    .system(zip::System::Unix)
                    .external_attributes(mode << 16);
            }
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn manifest_for_files(
        tag: &str,
        url_path: &str,
        archive_bytes: &[u8],
        files: Vec<SidecarFile>,
    ) -> SidecarManifest {
        SidecarManifest {
            schema: SIDECAR_MANIFEST_SCHEMA,
            llama_cpp_tag: tag.to_string(),
            issued_at: 1_796_774_400,
            artifacts: vec![SidecarArtifact {
                target: "aarch64-apple-darwin".to_string(),
                url: format!("https://releases.example.test{url_path}"),
                sha256: hex::encode(Sha256::digest(archive_bytes)),
                size_bytes: archive_bytes.len() as u64,
                files,
            }],
        }
    }

    fn manifest_for_archive(
        url_path: &str,
        archive_bytes: &[u8],
        binary_path: &str,
        binary_bytes: &[u8],
    ) -> SidecarManifest {
        manifest_for_files(
            "b5000",
            url_path,
            archive_bytes,
            vec![SidecarFile {
                path_in_archive: binary_path.to_string(),
                sha256: hex::encode(Sha256::digest(binary_bytes)),
                kind: SidecarFileKind::Executable,
            }],
        )
    }

    fn assert_dir_empty(dir: &Path) {
        let entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(
            entries.is_empty(),
            "expected empty dest dir on failure, found {entries:?}"
        );
    }

    #[tokio::test]
    async fn fetch_sidecar_happy_path_tar_gz_and_zip() {
        let binary_bytes = b"#!/bin/sh\necho fake-llama\n";
        let tar_gz = build_tar_gz(&[
            ("build/README.txt", tar::EntryType::Regular, b"ignore me"),
            (
                "build/bin/libunlisted.dylib",
                tar::EntryType::Regular,
                b"must-not-extract",
            ),
            (
                "build/bin/llama-server",
                tar::EntryType::Regular,
                binary_bytes,
            ),
        ]);
        let zip_bytes = build_zip(&[
            ("build/README.txt", b"ignore me", Some(0o100_644)),
            (
                "build/bin/libunlisted.dylib",
                b"must-not-extract",
                Some(0o100_755),
            ),
            ("build/bin/llama-server", binary_bytes, Some(0o104_777)),
        ]);

        let mut routes = HashMap::new();
        routes.insert("/dl/llama-b5000.tar.gz".to_string(), tar_gz.clone());
        routes.insert("/dl/llama-b5000.zip".to_string(), zip_bytes.clone());
        let (addr, server) = spawn_fixture_server(routes).await;
        let fetcher = LoopbackRedirectFetcher::new(addr);

        let expected_binary_sha = hex::encode(Sha256::digest(binary_bytes));

        let dest_tar = TempDir::new().unwrap();
        let m_tar = manifest_for_archive(
            "/dl/llama-b5000.tar.gz",
            &tar_gz,
            "build/bin/llama-server",
            binary_bytes,
        );
        let installed_tar =
            fetch_sidecar(&m_tar, "aarch64-apple-darwin", &fetcher, dest_tar.path())
                .await
                .unwrap();
        let expected_dir = dest_tar.path().join("llama-b5000");
        assert_eq!(installed_tar.dir, expected_dir);
        assert_eq!(installed_tar.path, expected_dir.join("llama-server"));
        assert_eq!(installed_tar.llama_cpp_tag, "b5000");
        assert_eq!(
            installed_tar.files,
            vec![VerifiedSidecarFile {
                path: expected_dir.join("llama-server"),
                sha256: expected_binary_sha.clone(),
                kind: SidecarFileKind::Executable,
            }]
        );
        assert_eq!(std::fs::read(&installed_tar.path).unwrap(), binary_bytes);
        assert_eq!(
            sha256_file_hex(&installed_tar.path).unwrap(),
            expected_binary_sha
        );
        assert!(!expected_dir.join("libunlisted.dylib").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&installed_tar.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o700, "setuid/group/world bits must be stripped");
            let dir_mode = std::fs::metadata(&expected_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(dir_mode, 0o700);
        }
        assert_eq!(std::fs::read_dir(dest_tar.path()).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(&expected_dir).unwrap().count(), 1);

        let calls_before_reuse = fetcher.call_count();
        let reused = fetch_sidecar(&m_tar, "aarch64-apple-darwin", &fetcher, dest_tar.path())
            .await
            .unwrap();
        assert_eq!(reused, installed_tar);
        assert_eq!(
            fetcher.call_count(),
            calls_before_reuse,
            "verified existing release directory must be reused without re-downloading"
        );

        let dest_zip = TempDir::new().unwrap();
        let m_zip = manifest_for_archive(
            "/dl/llama-b5000.zip",
            &zip_bytes,
            "build/bin/llama-server",
            binary_bytes,
        );
        let installed_zip =
            fetch_sidecar(&m_zip, "aarch64-apple-darwin", &fetcher, dest_zip.path())
                .await
                .unwrap();
        let expected_zip_dir = dest_zip.path().join("llama-b5000");
        assert_eq!(installed_zip.dir, expected_zip_dir);
        assert_eq!(installed_zip.path, expected_zip_dir.join("llama-server"));
        assert_eq!(installed_zip.llama_cpp_tag, "b5000");
        assert_eq!(std::fs::read(&installed_zip.path).unwrap(), binary_bytes);
        assert!(!expected_zip_dir.join("libunlisted.dylib").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&installed_zip.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o700);
        }
        assert_eq!(std::fs::read_dir(dest_zip.path()).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(&expected_zip_dir).unwrap().count(), 1);

        server.abort();
    }

    #[tokio::test]
    async fn fetch_sidecar_fails_closed_on_tampered_hash_and_wrong_size() {
        let bin = b"binary-bytes";
        let tar_gz = build_tar_gz(&[("llama-server", tar::EntryType::Regular, bin)]);
        let zip_bytes = build_zip(&[("llama-server", bin, Some(0o100_755))]);
        let mut tampered = tar_gz.clone();
        tampered[0] ^= 0xff;
        let truncated = tar_gz[..tar_gz.len() - 1].to_vec();
        let mut oversized = tar_gz.clone();
        oversized.push(0x00);

        let mut routes = HashMap::new();
        routes.insert("/dl/tampered.tar.gz".to_string(), tampered);
        routes.insert("/dl/truncated.tar.gz".to_string(), truncated);
        routes.insert("/dl/oversized.tar.gz".to_string(), oversized);
        routes.insert("/dl/good.tar.gz".to_string(), tar_gz.clone());
        routes.insert("/dl/good.zip".to_string(), zip_bytes.clone());
        let (addr, server) = spawn_fixture_server(routes).await;
        let fetcher = LoopbackRedirectFetcher::new(addr);

        let dest = TempDir::new().unwrap();
        let m_tampered = manifest_for_archive("/dl/tampered.tar.gz", &tar_gz, "llama-server", bin);
        assert!(matches!(
            fetch_sidecar(&m_tampered, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::Sha256Mismatch { .. })
        ));
        assert_dir_empty(dest.path());

        let m_trunc = manifest_for_archive("/dl/truncated.tar.gz", &tar_gz, "llama-server", bin);
        assert!(matches!(
            fetch_sidecar(&m_trunc, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::SizeMismatch { .. })
        ));
        assert_dir_empty(dest.path());

        let m_over = manifest_for_archive("/dl/oversized.tar.gz", &tar_gz, "llama-server", bin);
        assert!(matches!(
            fetch_sidecar(&m_over, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::SizeMismatch { .. })
        ));
        assert_dir_empty(dest.path());

        let m_wrong_bin_tar =
            manifest_for_archive("/dl/good.tar.gz", &tar_gz, "llama-server", b"wrong-binary");
        assert!(matches!(
            fetch_sidecar(
                &m_wrong_bin_tar,
                "aarch64-apple-darwin",
                &fetcher,
                dest.path()
            )
            .await,
            Err(SidecarError::BinarySha256Mismatch { .. })
        ));
        assert_dir_empty(dest.path());

        let m_wrong_bin_zip =
            manifest_for_archive("/dl/good.zip", &zip_bytes, "llama-server", b"wrong-binary");
        assert!(matches!(
            fetch_sidecar(
                &m_wrong_bin_zip,
                "aarch64-apple-darwin",
                &fetcher,
                dest.path()
            )
            .await,
            Err(SidecarError::BinarySha256Mismatch { .. })
        ));
        assert_dir_empty(dest.path());

        server.abort();
    }

    #[tokio::test]
    async fn fetch_sidecar_fails_closed_on_traversal_symlink_duplicate_and_missing_file() {
        let tar_traversal = build_tar_gz(&[
            ("../escape", tar::EntryType::Regular, b"bad"),
            ("llama-server", tar::EntryType::Regular, b"ok"),
        ]);
        let tar_abs = build_tar_gz(&[
            ("/etc/evil", tar::EntryType::Regular, b"bad"),
            ("llama-server", tar::EntryType::Regular, b"ok"),
        ]);
        let tar_symlink = build_tar_gz(&[("llama-server", tar::EntryType::Symlink, b"")]);
        let tar_duplicate = build_tar_gz(&[
            ("llama-server", tar::EntryType::Regular, b"first"),
            ("llama-server", tar::EntryType::Regular, b"second"),
        ]);
        let tar_missing = build_tar_gz(&[("other-bin", tar::EntryType::Regular, b"not-it")]);
        let zip_traversal = build_zip(&[
            ("a/../../escape", b"bad", Some(0o100_755)),
            ("llama-server", b"ok", Some(0o100_755)),
        ]);
        let zip_symlink = build_zip(&[("llama-server", b"/bin/sh", Some(0o120_777))]);
        let zip_missing = build_zip(&[("other-bin", b"not-it", Some(0o100_755))]);

        let mut routes = HashMap::new();
        routes.insert("/dl/tar-trav.tar.gz".to_string(), tar_traversal.clone());
        routes.insert("/dl/tar-abs.tar.gz".to_string(), tar_abs.clone());
        routes.insert("/dl/tar-sym.tar.gz".to_string(), tar_symlink.clone());
        routes.insert("/dl/tar-dup.tar.gz".to_string(), tar_duplicate.clone());
        routes.insert("/dl/tar-miss.tar.gz".to_string(), tar_missing.clone());
        routes.insert("/dl/zip-trav.zip".to_string(), zip_traversal.clone());
        routes.insert("/dl/zip-sym.zip".to_string(), zip_symlink.clone());
        routes.insert("/dl/zip-miss.zip".to_string(), zip_missing.clone());
        let (addr, server) = spawn_fixture_server(routes).await;
        let fetcher = LoopbackRedirectFetcher::new(addr);
        let dest = TempDir::new().unwrap();

        let m = manifest_for_archive("/dl/tar-trav.tar.gz", &tar_traversal, "llama-server", b"ok");
        assert!(matches!(
            fetch_sidecar(&m, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::ArchivePathTraversal { .. })
        ));
        assert_dir_empty(dest.path());

        let m = manifest_for_archive("/dl/tar-abs.tar.gz", &tar_abs, "llama-server", b"ok");
        assert!(matches!(
            fetch_sidecar(&m, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::ArchivePathTraversal { .. })
        ));
        assert_dir_empty(dest.path());

        let m = manifest_for_archive("/dl/tar-sym.tar.gz", &tar_symlink, "llama-server", b"ok");
        assert!(matches!(
            fetch_sidecar(&m, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::InvalidArchiveEntry { .. })
        ));
        assert_dir_empty(dest.path());

        let m = manifest_for_archive(
            "/dl/tar-dup.tar.gz",
            &tar_duplicate,
            "llama-server",
            b"first",
        );
        assert!(matches!(
            fetch_sidecar(&m, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::DuplicateArchiveEntry { .. })
        ));
        assert_dir_empty(dest.path());

        let m = manifest_for_archive("/dl/tar-miss.tar.gz", &tar_missing, "llama-server", b"ok");
        assert!(matches!(
            fetch_sidecar(&m, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::MissingFileInArchive { .. })
        ));
        assert_dir_empty(dest.path());

        let m = manifest_for_archive("/dl/zip-trav.zip", &zip_traversal, "llama-server", b"ok");
        assert!(matches!(
            fetch_sidecar(&m, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::ArchivePathTraversal { .. })
        ));
        assert_dir_empty(dest.path());

        let m = manifest_for_archive("/dl/zip-sym.zip", &zip_symlink, "llama-server", b"ok");
        assert!(matches!(
            fetch_sidecar(&m, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::InvalidArchiveEntry { .. })
        ));
        assert_dir_empty(dest.path());

        let m = manifest_for_archive("/dl/zip-miss.zip", &zip_missing, "llama-server", b"ok");
        assert!(matches!(
            fetch_sidecar(&m, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::MissingFileInArchive { .. })
        ));
        assert_dir_empty(dest.path());

        assert!(matches!(
            fetch_sidecar(&m, "x86_64-unknown-linux-gnu", &fetcher, dest.path()).await,
            Err(SidecarError::TargetNotFound { .. })
        ));
        assert_dir_empty(dest.path());

        server.abort();
    }

    #[cfg(unix)]
    #[test]
    fn extract_uses_open_handle_not_path_after_hash() {
        let original_bin = b"#!/bin/sh\necho original-verified-binary\n";
        let tampered_bin = b"#!/bin/sh\necho tampered-after-hash\n";
        let cases = [
            (
                ArchiveFormat::TarGz,
                "/dl/a.tar.gz",
                build_tar_gz(&[("llama-server", tar::EntryType::Regular, original_bin)]),
                build_tar_gz(&[("llama-server", tar::EntryType::Regular, tampered_bin)]),
            ),
            (
                ArchiveFormat::Zip,
                "/dl/a.zip",
                build_zip(&[("llama-server", original_bin, Some(0o100_755))]),
                build_zip(&[("llama-server", tampered_bin, Some(0o100_755))]),
            ),
        ];

        for (format, url_path, original_archive, tampered_archive) in cases {
            let dest = TempDir::new().unwrap();
            let manifest =
                manifest_for_archive(url_path, &original_archive, "llama-server", original_bin);
            let artifact = &manifest.artifacts[0];
            let target_dir = dest.path().join("llama-b5000");
            let expected_files = build_expected_installed_files(&target_dir, artifact).unwrap();

            let (part_path, mut part_file) =
                create_unique_temp_file(dest.path(), "b5000", "part", 0o600).unwrap();
            part_file.write_all(&original_archive).unwrap();
            part_file.flush().unwrap();
            part_file.seek(SeekFrom::Start(0)).unwrap();

            std::fs::remove_file(&part_path).unwrap();
            std::fs::write(&part_path, &tampered_archive).unwrap();

            extract_and_install_from_file(
                part_file,
                &part_path,
                dest.path(),
                "b5000",
                artifact,
                format,
                &target_dir,
                &expected_files,
            )
            .unwrap();

            assert_eq!(
                std::fs::read(target_dir.join("llama-server")).unwrap(),
                original_bin
            );
        }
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
    async fn production_fetcher_enforces_https_only_and_rejects_http_redirects() {
        let app = Router::new()
            .route(
                "/redirect",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/target")],
                    )
                }),
            )
            .route(
                "/target",
                get(|| async { (StatusCode::OK, b"secret".as_slice()) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let prod_fetcher = ReqwestSidecarFetcher::new().unwrap();
        let direct_http = format!("http://{addr}/target");
        assert!(
            matches!(
                prod_fetcher.fetch(&direct_http).await,
                Err(SidecarError::Fetch(_))
            ),
            "production fetcher must reject plain http:// URLs"
        );

        let redirect_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(https_only_redirect_policy())
            .build()
            .unwrap();
        let redirect_fetcher = ReqwestSidecarFetcher::with_client(redirect_client);
        let redirect_url = format!("http://{addr}/redirect");
        let err = redirect_fetcher.fetch(&redirect_url).await.err().unwrap();
        assert!(
            matches!(err, SidecarError::Fetch(ref msg) if msg.contains("non-HTTPS") || msg.contains("redirect")),
            "expected redirect policy to reject http:// hop, got {err:?}"
        );

        server.abort();
    }

    fn build_tar_gz_with_symlinks(
        entries: &[(&str, tar::EntryType, &[u8], Option<&str>)],
    ) -> Vec<u8> {
        let buf = Vec::new();
        let encoder = flate2::write::GzEncoder::new(buf, flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        for (name, entry_type, data, link_target) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*entry_type);
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            if let Some(target) = link_target {
                builder.append_link(&mut header, *name, *target).unwrap();
            } else {
                builder.append_data(&mut header, *name, *data).unwrap();
            }
        }
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap()
    }

    #[tokio::test]
    async fn fetch_sidecar_extracts_only_listed_files_isolates_tags_and_rejects_bad_libs() {
        let bin_a = b"fake-llama-server-tag-a";
        let lib_a = b"fake-libllama-tag-a";
        let bin_b = b"fake-llama-server-tag-b";
        let lib_b = b"fake-libllama-tag-b";

        let tar_a = build_tar_gz_with_symlinks(&[
            (
                "llama-b5000/llama-server",
                tar::EntryType::Regular,
                bin_a,
                None,
            ),
            (
                "llama-b5000/ggml-rpc-server",
                tar::EntryType::Regular,
                b"must-not-extract",
                None,
            ),
            (
                "llama-b5000/libunlisted.0.dylib",
                tar::EntryType::Regular,
                b"unlisted-lib",
                None,
            ),
            (
                "llama-b5000/libllama.0.0.5000.dylib",
                tar::EntryType::Regular,
                lib_a,
                None,
            ),
            (
                "llama-b5000/libllama.0.dylib",
                tar::EntryType::Symlink,
                b"",
                Some("libllama.0.0.5000.dylib"),
            ),
            (
                "llama-b5000/libllama.dylib",
                tar::EntryType::Symlink,
                b"",
                Some("libllama.0.dylib"),
            ),
        ]);
        let tar_b = build_tar_gz_with_symlinks(&[
            (
                "llama-b5001/llama-server",
                tar::EntryType::Regular,
                bin_b,
                None,
            ),
            (
                "llama-b5001/libllama.0.dylib",
                tar::EntryType::Regular,
                lib_b,
                None,
            ),
        ]);
        let escaping_symlink_tar = build_tar_gz_with_symlinks(&[
            (
                "llama-b5002/llama-server",
                tar::EntryType::Regular,
                bin_b,
                None,
            ),
            (
                "llama-b5002/libevil.dylib",
                tar::EntryType::Symlink,
                b"",
                Some("../../etc/passwd"),
            ),
        ]);
        let dangling_symlink_tar = build_tar_gz_with_symlinks(&[
            (
                "llama-b5003/llama-server",
                tar::EntryType::Regular,
                bin_b,
                None,
            ),
            (
                "llama-b5003/libmissing.dylib",
                tar::EntryType::Symlink,
                b"",
                Some("libnonexistent.1.dylib"),
            ),
        ]);

        let mut routes = HashMap::new();
        routes.insert("/dl/tag-a.tar.gz".to_string(), tar_a.clone());
        routes.insert("/dl/tag-b.tar.gz".to_string(), tar_b.clone());
        routes.insert(
            "/dl/escape-libs.tar.gz".to_string(),
            escaping_symlink_tar.clone(),
        );
        routes.insert(
            "/dl/dangling-libs.tar.gz".to_string(),
            dangling_symlink_tar.clone(),
        );
        let (addr, server) = spawn_fixture_server(routes).await;
        let fetcher = LoopbackRedirectFetcher::new(addr);

        let dest = TempDir::new().unwrap();
        let m_a = manifest_for_files(
            "b5000",
            "/dl/tag-a.tar.gz",
            &tar_a,
            vec![
                SidecarFile {
                    path_in_archive: "llama-b5000/llama-server".to_string(),
                    sha256: hex::encode(Sha256::digest(bin_a)),
                    kind: SidecarFileKind::Executable,
                },
                SidecarFile {
                    path_in_archive: "llama-b5000/libllama.0.dylib".to_string(),
                    sha256: hex::encode(Sha256::digest(lib_a)),
                    kind: SidecarFileKind::SharedLibrary,
                },
                SidecarFile {
                    path_in_archive: "llama-b5000/libllama.dylib".to_string(),
                    sha256: hex::encode(Sha256::digest(lib_a)),
                    kind: SidecarFileKind::SharedLibrary,
                },
            ],
        );
        let installed_a = fetch_sidecar(&m_a, "aarch64-apple-darwin", &fetcher, dest.path())
            .await
            .unwrap();
        assert_eq!(installed_a.dir, dest.path().join("llama-b5000"));
        assert_eq!(std::fs::read(&installed_a.path).unwrap(), bin_a);
        assert_eq!(
            std::fs::read(installed_a.dir.join("libllama.0.dylib")).unwrap(),
            lib_a
        );
        assert_eq!(
            std::fs::read(installed_a.dir.join("libllama.dylib")).unwrap(),
            lib_a
        );
        assert!(
            std::fs::symlink_metadata(installed_a.dir.join("libllama.0.dylib"))
                .unwrap()
                .is_file(),
            "installed shared libraries must be regular files on disk"
        );
        assert!(!installed_a.dir.join("ggml-rpc-server").exists());
        assert!(!installed_a.dir.join("libunlisted.0.dylib").exists());
        assert!(!installed_a.dir.join("libllama.0.0.5000.dylib").exists());

        let m_b_bad_lib_hash = manifest_for_files(
            "b5001",
            "/dl/tag-b.tar.gz",
            &tar_b,
            vec![
                SidecarFile {
                    path_in_archive: "llama-b5001/llama-server".to_string(),
                    sha256: hex::encode(Sha256::digest(bin_b)),
                    kind: SidecarFileKind::Executable,
                },
                SidecarFile {
                    path_in_archive: "llama-b5001/libllama.0.dylib".to_string(),
                    sha256: hex::encode(Sha256::digest(b"wrong-lib-bytes")),
                    kind: SidecarFileKind::SharedLibrary,
                },
            ],
        );
        assert!(matches!(
            fetch_sidecar(
                &m_b_bad_lib_hash,
                "aarch64-apple-darwin",
                &fetcher,
                dest.path()
            )
            .await,
            Err(SidecarError::BinarySha256Mismatch { .. })
        ));
        assert!(!dest.path().join("llama-b5001").exists());
        assert_eq!(
            std::fs::read_dir(dest.path()).unwrap().count(),
            1,
            "failed tag-b install must clean only its staging dir and leave tag-a intact"
        );
        assert_eq!(
            std::fs::read(installed_a.dir.join("libllama.0.dylib")).unwrap(),
            lib_a
        );

        let m_b = manifest_for_files(
            "b5001",
            "/dl/tag-b.tar.gz",
            &tar_b,
            vec![
                SidecarFile {
                    path_in_archive: "llama-b5001/llama-server".to_string(),
                    sha256: hex::encode(Sha256::digest(bin_b)),
                    kind: SidecarFileKind::Executable,
                },
                SidecarFile {
                    path_in_archive: "llama-b5001/libllama.0.dylib".to_string(),
                    sha256: hex::encode(Sha256::digest(lib_b)),
                    kind: SidecarFileKind::SharedLibrary,
                },
            ],
        );
        let installed_b = fetch_sidecar(&m_b, "aarch64-apple-darwin", &fetcher, dest.path())
            .await
            .unwrap();
        assert_eq!(installed_b.dir, dest.path().join("llama-b5001"));
        assert_eq!(
            std::fs::read(installed_b.dir.join("libllama.0.dylib")).unwrap(),
            lib_b
        );
        assert_eq!(
            std::fs::read(installed_a.dir.join("libllama.0.dylib")).unwrap(),
            lib_a,
            "installing tag-b must never overwrite tag-a's libraries"
        );

        let dest_bad = TempDir::new().unwrap();
        let m_escape = manifest_for_files(
            "b5002",
            "/dl/escape-libs.tar.gz",
            &escaping_symlink_tar,
            vec![
                SidecarFile {
                    path_in_archive: "llama-b5002/llama-server".to_string(),
                    sha256: hex::encode(Sha256::digest(bin_b)),
                    kind: SidecarFileKind::Executable,
                },
                SidecarFile {
                    path_in_archive: "llama-b5002/libevil.dylib".to_string(),
                    sha256: hex::encode(Sha256::digest(lib_b)),
                    kind: SidecarFileKind::SharedLibrary,
                },
            ],
        );
        assert!(matches!(
            fetch_sidecar(&m_escape, "aarch64-apple-darwin", &fetcher, dest_bad.path()).await,
            Err(SidecarError::ArchivePathTraversal { .. })
        ));
        assert_dir_empty(dest_bad.path());

        let m_dangling = manifest_for_files(
            "b5003",
            "/dl/dangling-libs.tar.gz",
            &dangling_symlink_tar,
            vec![
                SidecarFile {
                    path_in_archive: "llama-b5003/llama-server".to_string(),
                    sha256: hex::encode(Sha256::digest(bin_b)),
                    kind: SidecarFileKind::Executable,
                },
                SidecarFile {
                    path_in_archive: "llama-b5003/libmissing.dylib".to_string(),
                    sha256: hex::encode(Sha256::digest(lib_b)),
                    kind: SidecarFileKind::SharedLibrary,
                },
            ],
        );
        assert!(matches!(
            fetch_sidecar(
                &m_dangling,
                "aarch64-apple-darwin",
                &fetcher,
                dest_bad.path()
            )
            .await,
            Err(SidecarError::InvalidArchiveEntry { .. })
        ));
        assert_dir_empty(dest_bad.path());

        std::fs::write(installed_a.dir.join("libllama.0.dylib"), b"tampered").unwrap();
        assert!(matches!(
            fetch_sidecar(&m_a, "aarch64-apple-darwin", &fetcher, dest.path()).await,
            Err(SidecarError::BinarySha256Mismatch { .. })
        ));

        let zip_with_libs = build_zip(&[
            ("llama-b5004/llama-server", bin_b, Some(0o100_755)),
            (
                "llama-b5004/libllama.0.0.5004.dylib",
                lib_b,
                Some(0o100_755),
            ),
            (
                "llama-b5004/libllama.0.dylib",
                b"libllama.0.0.5004.dylib",
                Some(0o120_777),
            ),
            ("llama-b5004/libunlisted.dylib", b"nope", Some(0o100_755)),
        ]);
        let mut zip_routes = HashMap::new();
        zip_routes.insert("/dl/tag-zip.zip".to_string(), zip_with_libs.clone());
        let (zip_addr, zip_server) = spawn_fixture_server(zip_routes).await;
        let zip_fetcher = LoopbackRedirectFetcher::new(zip_addr);
        let dest_zip = TempDir::new().unwrap();
        let m_zip = manifest_for_files(
            "b5004",
            "/dl/tag-zip.zip",
            &zip_with_libs,
            vec![
                SidecarFile {
                    path_in_archive: "llama-b5004/llama-server".to_string(),
                    sha256: hex::encode(Sha256::digest(bin_b)),
                    kind: SidecarFileKind::Executable,
                },
                SidecarFile {
                    path_in_archive: "llama-b5004/libllama.0.dylib".to_string(),
                    sha256: hex::encode(Sha256::digest(lib_b)),
                    kind: SidecarFileKind::SharedLibrary,
                },
            ],
        );
        let installed_zip = fetch_sidecar(
            &m_zip,
            "aarch64-apple-darwin",
            &zip_fetcher,
            dest_zip.path(),
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read(installed_zip.dir.join("libllama.0.dylib")).unwrap(),
            lib_b
        );
        assert!(!installed_zip.dir.join("libunlisted.dylib").exists());
        assert!(!installed_zip.dir.join("libllama.0.0.5004.dylib").exists());
        zip_server.abort();

        server.abort();
    }
}
