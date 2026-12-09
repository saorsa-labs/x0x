//! Streaming, hash-verified fetch and hardened single-binary extraction for `llama-server`.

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

use crate::ai::sidecar::manifest::ArchiveFormat;
use crate::ai::sidecar::{SidecarArtifact, SidecarError, SidecarManifest};

const TEMP_FILE_ATTEMPTS: usize = 32;
const MAX_EXTRACTED_BINARY_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const EXTRACT_CHUNK_SIZE: usize = 64 * 1024;
const MAX_FETCH_REDIRECTS: usize = 5;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Receipt returned by [`fetch_sidecar`] after verifying archive and extracted binary hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledSidecar {
    /// Final path of the installed executable (`<dest_dir>/llama-server-<tag>`).
    pub path: PathBuf,
    /// Pinned `llama.cpp` release tag from the verified manifest.
    pub llama_cpp_tag: String,
    /// Verified 64-character lowercase hex SHA-256 digest of the installed binary.
    pub binary_sha256: String,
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

/// Fetch, verify, extract, and atomically install the pinned `llama-server` binary.
///
/// Streams the archive to a `.part` file in `dest_dir`, verifies exact byte length
/// and archive SHA-256 **before** touching any archive parser, extracts only the single
/// named binary from the same open file handle (no re-open by path between check and
/// extraction) after rejecting path traversal across the entire archive, verifies the
/// extracted binary's SHA-256 against `artifact.binary_sha256`, sets mode `0o700` on
/// Unix, and atomically renames to `<dest_dir>/llama-server-<tag>`. Nothing is executed
/// during fetch, and any failure removes all temporary files and leaves nothing installed.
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

    let final_path = dest_dir.join(format!("llama-server-{}", manifest.llama_cpp_tag));
    let dest_dir_owned = dest_dir.to_path_buf();
    let tag_owned = manifest.llama_cpp_tag.clone();
    let part_path_owned = part_path.clone();
    let final_path_owned = final_path.clone();
    let binary_sha256 = artifact.binary_sha256.clone();

    tokio::task::spawn_blocking(move || {
        extract_and_install_from_file(
            part_file,
            &part_path_owned,
            &dest_dir_owned,
            &tag_owned,
            &artifact,
            format,
            &final_path_owned,
        )
    })
    .await
    .map_err(|e| SidecarError::Internal(format!("extraction task failed: {e}")))??;

    Ok(InstalledSidecar {
        path: final_path,
        llama_cpp_tag: manifest.llama_cpp_tag.clone(),
        binary_sha256,
    })
}

const MAX_SYMLINK_CHAIN_DEPTH: usize = 8;
const MAX_SYMLINK_TARGET_BYTES: usize = 255;

fn is_shared_library_filename(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_SYMLINK_TARGET_BYTES
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains(':')
        || name.contains("..")
        || name.starts_with('.')
        || name.bytes().any(|b| b.is_ascii_control())
    {
        return false;
    }
    if name.ends_with(".dylib") || name.ends_with(".dll") || name.ends_with(".so") {
        return true;
    }
    if let Some((_, suffix)) = name.split_once(".so.") {
        return !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && !suffix.starts_with('.')
            && !suffix.ends_with('.');
    }
    false
}

fn sibling_shared_library_name<'a>(
    normalized_entry_path: &'a str,
    binary_path_in_archive: &str,
) -> Option<&'a str> {
    if normalized_entry_path == binary_path_in_archive {
        return None;
    }
    let bin_parent = binary_path_in_archive
        .rsplit_once('/')
        .map_or("", |(dir, _)| dir);
    let (entry_parent, entry_name) = normalized_entry_path
        .rsplit_once('/')
        .map_or(("", normalized_entry_path), |pair| pair);
    if entry_parent == bin_parent && is_shared_library_filename(entry_name) {
        Some(entry_name)
    } else {
        None
    }
}

struct StagedSharedLibrary {
    filename: String,
    stage_path: PathBuf,
}

struct ExtractedArchive {
    binary_digest: [u8; 32],
    sibling_libraries: Vec<StagedSharedLibrary>,
    sibling_symlinks: Vec<(String, String)>,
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

fn validate_sibling_symlink_graph(
    libraries: &[StagedSharedLibrary],
    symlinks: &[(String, String)],
) -> Result<(), SidecarError> {
    let regular_names: BTreeSet<&str> = libraries.iter().map(|l| l.filename.as_str()).collect();
    let symlink_map: BTreeMap<&str, &str> = symlinks
        .iter()
        .map(|(name, target)| (name.as_str(), target.as_str()))
        .collect();

    for (name, _) in symlinks {
        let mut current = name.as_str();
        let mut resolved = false;
        for _ in 0..MAX_SYMLINK_CHAIN_DEPTH {
            let Some(&next) = symlink_map.get(current) else {
                break;
            };
            if regular_names.contains(next) {
                resolved = true;
                break;
            }
            if symlink_map.contains_key(next) {
                current = next;
                continue;
            }
            break;
        }
        if !resolved {
            return Err(SidecarError::InvalidArchiveEntry {
                path: name.clone(),
                reason:
                    "shared library symlink does not resolve to an extracted library in the archive"
                        .to_string(),
            });
        }
    }
    Ok(())
}

fn extract_and_install_from_file(
    mut archive_file: File,
    archive_path: &Path,
    dest_dir: &Path,
    tag: &str,
    artifact: &SidecarArtifact,
    format: ArchiveFormat,
    final_path: &Path,
) -> Result<(), SidecarError> {
    archive_file
        .seek(SeekFrom::Start(0))
        .map_err(|source| SidecarError::Io {
            path: archive_path.to_path_buf(),
            source,
        })?;

    let (stage_path, mut stage_file) = create_unique_temp_file(dest_dir, tag, "stage", 0o700)?;
    let mut stage_guard = TempFileGuard::new(stage_path.clone());
    let mut extra_guards = TempFileListGuard::default();

    let extracted = match format {
        ArchiveFormat::TarGz => extract_from_tar_gz(
            archive_file,
            dest_dir,
            tag,
            &artifact.binary_path_in_archive,
            &mut stage_file,
            &mut extra_guards,
        )?,
        ArchiveFormat::Zip => extract_from_zip(
            archive_file,
            dest_dir,
            tag,
            &artifact.binary_path_in_archive,
            &mut stage_file,
            &mut extra_guards,
        )?,
    };

    let expected_binary_digest = hex::decode(&artifact.binary_sha256)
        .map_err(|_| SidecarError::InvalidSha256(artifact.binary_sha256.clone()))?;
    if !bool::from(
        extracted
            .binary_digest
            .as_slice()
            .ct_eq(expected_binary_digest.as_slice()),
    ) {
        return Err(SidecarError::BinarySha256Mismatch {
            path: PathBuf::from(&artifact.binary_path_in_archive),
            expected: artifact.binary_sha256.clone(),
            actual: hex::encode(extracted.binary_digest),
        });
    }

    validate_sibling_symlink_graph(&extracted.sibling_libraries, &extracted.sibling_symlinks)?;

    stage_file.flush().map_err(|source| SidecarError::Io {
        path: stage_path.clone(),
        source,
    })?;
    stage_file.sync_all().map_err(|source| SidecarError::Io {
        path: stage_path.clone(),
        source,
    })?;
    drop(stage_file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Always pin mode to 0700 regardless of archive Unix mode or umask so
        // setuid/setgid/sticky/world bits cannot land on the installed binary or libs.
        std::fs::set_permissions(&stage_path, std::fs::Permissions::from_mode(0o700)).map_err(
            |source| SidecarError::Io {
                path: stage_path.clone(),
                source,
            },
        )?;
        for lib in &extracted.sibling_libraries {
            std::fs::set_permissions(&lib.stage_path, std::fs::Permissions::from_mode(0o700))
                .map_err(|source| SidecarError::Io {
                    path: lib.stage_path.clone(),
                    source,
                })?;
        }
    }

    let mut installed_siblings = TempFileListGuard::default();
    for lib in &extracted.sibling_libraries {
        let dest_lib = dest_dir.join(&lib.filename);
        std::fs::rename(&lib.stage_path, &dest_lib).map_err(|source| SidecarError::Io {
            path: dest_lib.clone(),
            source,
        })?;
        installed_siblings.push(dest_lib);
    }

    for (link_name, target_name) in &extracted.sibling_symlinks {
        let dest_link = dest_dir.join(link_name);
        install_sibling_symlink(dest_dir, tag, &dest_link, target_name)?;
        installed_siblings.push(dest_link);
    }

    std::fs::rename(&stage_path, final_path).map_err(|source| SidecarError::Io {
        path: final_path.to_path_buf(),
        source,
    })?;
    stage_guard.disarm();
    extra_guards.disarm();
    installed_siblings.disarm();

    #[cfg(unix)]
    if let Ok(dir) = File::open(dest_dir) {
        let _ = dir.sync_all();
    }

    Ok(())
}

#[cfg(unix)]
fn install_sibling_symlink(
    dest_dir: &Path,
    tag: &str,
    dest_link: &Path,
    target_name: &str,
) -> Result<(), SidecarError> {
    for _ in 0..TEMP_FILE_ATTEMPTS {
        let tmp_link = dest_dir.join(format!(
            ".llama-server-{tag}.{}.{:016x}.link",
            std::process::id(),
            rand::random::<u64>()
        ));
        match std::os::unix::fs::symlink(target_name, &tmp_link) {
            Ok(()) => {
                if let Err(source) = std::fs::rename(&tmp_link, dest_link) {
                    let _ = std::fs::remove_file(&tmp_link);
                    return Err(SidecarError::Io {
                        path: dest_link.to_path_buf(),
                        source,
                    });
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(SidecarError::Io {
                    path: tmp_link,
                    source,
                });
            }
        }
    }
    Err(SidecarError::Io {
        path: dest_link.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not reserve temporary symlink path",
        ),
    })
}

#[cfg(not(unix))]
fn install_sibling_symlink(
    dest_dir: &Path,
    _tag: &str,
    dest_link: &Path,
    target_name: &str,
) -> Result<(), SidecarError> {
    let target_path = dest_dir.join(target_name);
    std::fs::copy(&target_path, dest_link).map_err(|source| SidecarError::Io {
        path: dest_link.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn extract_from_tar_gz(
    file: File,
    dest_dir: &Path,
    tag: &str,
    binary_path_in_archive: &str,
    output: &mut File,
    extra_guards: &mut TempFileListGuard,
) -> Result<ExtractedArchive, SidecarError> {
    let decoder = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(decoder);

    let mut extracted_digest: Option<[u8; 32]> = None;
    let mut sibling_libraries = Vec::new();
    let mut sibling_symlinks = Vec::new();
    let mut seen_siblings = BTreeSet::new();
    let mut total_extracted: u64 = 0;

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
        let normalized = normalize_archive_entry_path(raw_str, is_dir)?;
        let Some(normalized) = normalized else {
            continue;
        };

        if normalized == binary_path_in_archive {
            if entry_type != tar::EntryType::Regular {
                return Err(SidecarError::InvalidArchiveEntry {
                    path: normalized,
                    reason: format!("expected regular file, found {entry_type:?}"),
                });
            }
            if extracted_digest.is_some() {
                return Err(SidecarError::DuplicateArchiveEntry { path: normalized });
            }

            let (digest, written) =
                copy_bounded(&mut entry, output, &normalized, &mut total_extracted)?;
            let _ = written;
            extracted_digest = Some(digest);
            continue;
        }

        let Some(lib_name) = sibling_shared_library_name(&normalized, binary_path_in_archive)
        else {
            continue;
        };

        if !seen_siblings.insert(lib_name.to_string()) {
            return Err(SidecarError::DuplicateArchiveEntry { path: normalized });
        }

        match entry_type {
            tar::EntryType::Regular => {
                let (lib_stage_path, mut lib_file) =
                    create_unique_temp_file(dest_dir, tag, "libstage", 0o700)?;
                extra_guards.push(lib_stage_path.clone());
                copy_bounded(&mut entry, &mut lib_file, &normalized, &mut total_extracted)?;
                lib_file.flush().map_err(|source| SidecarError::Io {
                    path: lib_stage_path.clone(),
                    source,
                })?;
                lib_file.sync_all().map_err(|source| SidecarError::Io {
                    path: lib_stage_path.clone(),
                    source,
                })?;
                sibling_libraries.push(StagedSharedLibrary {
                    filename: lib_name.to_string(),
                    stage_path: lib_stage_path,
                });
            }
            tar::EntryType::Symlink => {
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
                let target_str =
                    link_target
                        .to_str()
                        .ok_or_else(|| SidecarError::ArchivePathTraversal {
                            path: normalized.clone(),
                        })?;
                let validated_target =
                    validate_sibling_symlink_target(&normalized, lib_name, target_str)?;
                sibling_symlinks.push((lib_name.to_string(), validated_target));
            }
            other => {
                return Err(SidecarError::InvalidArchiveEntry {
                    path: normalized,
                    reason: format!(
                        "expected regular file or symlink for shared library, found {other:?}"
                    ),
                });
            }
        }
    }

    let binary_digest = extracted_digest.ok_or_else(|| SidecarError::MissingBinaryInArchive {
        path: binary_path_in_archive.to_string(),
    })?;
    Ok(ExtractedArchive {
        binary_digest,
        sibling_libraries,
        sibling_symlinks,
    })
}

fn extract_from_zip(
    file: File,
    dest_dir: &Path,
    tag: &str,
    binary_path_in_archive: &str,
    output: &mut File,
    extra_guards: &mut TempFileListGuard,
) -> Result<ExtractedArchive, SidecarError> {
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| SidecarError::Archive(format!("failed to open zip archive: {e}")))?;

    let mut extracted_digest: Option<[u8; 32]> = None;
    let mut sibling_libraries = Vec::new();
    let mut sibling_symlinks = Vec::new();
    let mut seen_siblings = BTreeSet::new();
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

        if normalized == binary_path_in_archive {
            if is_symlink || !is_file {
                return Err(SidecarError::InvalidArchiveEntry {
                    path: normalized,
                    reason: "expected regular file, found non-regular or symlink entry".to_string(),
                });
            }
            if extracted_digest.is_some() {
                return Err(SidecarError::DuplicateArchiveEntry { path: normalized });
            }

            let (digest, _) = copy_bounded(&mut entry, output, &normalized, &mut total_extracted)?;
            extracted_digest = Some(digest);
            continue;
        }

        let Some(lib_name) = sibling_shared_library_name(&normalized, binary_path_in_archive)
        else {
            continue;
        };

        if !seen_siblings.insert(lib_name.to_string()) {
            return Err(SidecarError::DuplicateArchiveEntry { path: normalized });
        }

        if is_symlink {
            let mut target_buf = Vec::new();
            entry
                .take((MAX_SYMLINK_TARGET_BYTES + 1) as u64)
                .read_to_end(&mut target_buf)
                .map_err(|e| {
                    SidecarError::Archive(format!(
                        "failed reading zip symlink target for {normalized:?}: {e}"
                    ))
                })?;
            let target_str = std::str::from_utf8(&target_buf).map_err(|_| {
                SidecarError::ArchivePathTraversal {
                    path: normalized.clone(),
                }
            })?;
            let validated_target =
                validate_sibling_symlink_target(&normalized, lib_name, target_str)?;
            sibling_symlinks.push((lib_name.to_string(), validated_target));
        } else if is_file {
            let (lib_stage_path, mut lib_file) =
                create_unique_temp_file(dest_dir, tag, "libstage", 0o700)?;
            extra_guards.push(lib_stage_path.clone());
            copy_bounded(&mut entry, &mut lib_file, &normalized, &mut total_extracted)?;
            lib_file.flush().map_err(|source| SidecarError::Io {
                path: lib_stage_path.clone(),
                source,
            })?;
            lib_file.sync_all().map_err(|source| SidecarError::Io {
                path: lib_stage_path.clone(),
                source,
            })?;
            sibling_libraries.push(StagedSharedLibrary {
                filename: lib_name.to_string(),
                stage_path: lib_stage_path,
            });
        } else {
            return Err(SidecarError::InvalidArchiveEntry {
                path: normalized,
                reason: "expected regular file or symlink for shared library".to_string(),
            });
        }
    }

    let binary_digest = extracted_digest.ok_or_else(|| SidecarError::MissingBinaryInArchive {
        path: binary_path_in_archive.to_string(),
    })?;
    Ok(ExtractedArchive {
        binary_digest,
        sibling_libraries,
        sibling_symlinks,
    })
}

fn copy_bounded<R: Read>(
    reader: &mut R,
    output: &mut File,
    entry_path: &str,
    total_extracted: &mut u64,
) -> Result<([u8; 32], u64), SidecarError> {
    let remaining = MAX_EXTRACTED_BINARY_BYTES.saturating_sub(*total_extracted);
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
        if *total_extracted > MAX_EXTRACTED_BINARY_BYTES {
            return Err(SidecarError::InvalidArchiveEntry {
                path: entry_path.to_string(),
                reason: format!("extracted binary exceeds {MAX_EXTRACTED_BINARY_BYTES} byte limit"),
            });
        }
        hasher.update(&buf[..n]);
        output.write_all(&buf[..n]).map_err(|e| {
            SidecarError::Archive(format!(
                "failed writing extracted binary {entry_path:?}: {e}"
            ))
        })?;
    }

    if entry_bytes == 0 {
        return Err(SidecarError::InvalidArchiveEntry {
            path: entry_path.to_string(),
            reason: "extracted binary is empty".to_string(),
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

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[derive(Default)]
struct TempFileListGuard {
    paths: Vec<PathBuf>,
}

impl TempFileListGuard {
    fn push(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    fn disarm(&mut self) {
        self.paths.clear();
    }
}

impl Drop for TempFileListGuard {
    fn drop(&mut self) {
        for path in self.paths.drain(..) {
            let _ = std::fs::remove_file(path);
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
    use std::sync::Arc;
    use tempfile::TempDir;

    struct LoopbackRedirectFetcher {
        base_http_url: String,
        client: reqwest::Client,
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
            }
        }
    }

    #[async_trait]
    impl SidecarFetcher for LoopbackRedirectFetcher {
        async fn fetch(&self, url: &str) -> Result<ByteStream, SidecarError> {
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

    fn manifest_for_archive(
        url_path: &str,
        archive_bytes: &[u8],
        binary_path: &str,
        binary_bytes: &[u8],
    ) -> SidecarManifest {
        SidecarManifest {
            schema: SIDECAR_MANIFEST_SCHEMA,
            llama_cpp_tag: "b5000".to_string(),
            issued_at: 1_796_774_400,
            artifacts: vec![SidecarArtifact {
                target: "aarch64-apple-darwin".to_string(),
                url: format!("https://releases.example.test{url_path}"),
                sha256: hex::encode(Sha256::digest(archive_bytes)),
                size_bytes: archive_bytes.len() as u64,
                binary_path_in_archive: binary_path.to_string(),
                binary_sha256: hex::encode(Sha256::digest(binary_bytes)),
            }],
        }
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
                "build/bin/llama-server",
                tar::EntryType::Regular,
                binary_bytes,
            ),
        ]);
        let zip_bytes = build_zip(&[
            ("build/README.txt", b"ignore me", Some(0o100_644)),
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
        assert_eq!(
            installed_tar.path,
            dest_tar.path().join("llama-server-b5000")
        );
        assert_eq!(installed_tar.llama_cpp_tag, "b5000");
        assert_eq!(installed_tar.binary_sha256, expected_binary_sha);
        assert_eq!(std::fs::read(&installed_tar.path).unwrap(), binary_bytes);
        assert_eq!(
            sha256_file_hex(&installed_tar.path).unwrap(),
            expected_binary_sha
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&installed_tar.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o700, "setuid/group/world bits must be stripped");
        }
        assert_eq!(std::fs::read_dir(dest_tar.path()).unwrap().count(), 1);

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
        assert_eq!(
            installed_zip.path,
            dest_zip.path().join("llama-server-b5000")
        );
        assert_eq!(installed_zip.llama_cpp_tag, "b5000");
        assert_eq!(installed_zip.binary_sha256, expected_binary_sha);
        assert_eq!(std::fs::read(&installed_zip.path).unwrap(), binary_bytes);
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
    async fn fetch_sidecar_fails_closed_on_traversal_symlink_duplicate_and_missing_binary() {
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
            Err(SidecarError::MissingBinaryInArchive { .. })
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
            Err(SidecarError::MissingBinaryInArchive { .. })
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

            let (part_path, mut part_file) =
                create_unique_temp_file(dest.path(), "b5000", "part", 0o600).unwrap();
            part_file.write_all(&original_archive).unwrap();
            part_file.flush().unwrap();
            part_file.seek(SeekFrom::Start(0)).unwrap();

            // Replace the directory entry at `part_path` with a new inode containing a
            // different archive while keeping `part_file` open on the verified inode.
            std::fs::remove_file(&part_path).unwrap();
            std::fs::write(&part_path, &tampered_archive).unwrap();

            let final_path = dest.path().join("llama-server-b5000");
            extract_and_install_from_file(
                part_file,
                &part_path,
                dest.path(),
                "b5000",
                artifact,
                format,
                &final_path,
            )
            .unwrap();

            assert_eq!(std::fs::read(&final_path).unwrap(), original_bin);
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
    async fn fetch_sidecar_extracts_sibling_shared_libs_and_rejects_bad_symlinks() {
        let bin = b"fake-llama-server";
        let lib = b"fake-libllama";
        let good_tar = build_tar_gz_with_symlinks(&[
            (
                "llama-b13132/llama-server",
                tar::EntryType::Regular,
                bin,
                None,
            ),
            (
                "llama-b13132/ggml-rpc-server",
                tar::EntryType::Regular,
                b"must-not-extract",
                None,
            ),
            (
                "llama-b13132/libllama.1.1.1.dylib",
                tar::EntryType::Regular,
                lib,
                None,
            ),
            (
                "llama-b13132/libllama.1.dylib",
                tar::EntryType::Symlink,
                b"",
                Some("libllama.1.1.1.dylib"),
            ),
            (
                "llama-b13132/libllama.dylib",
                tar::EntryType::Symlink,
                b"",
                Some("libllama.1.dylib"),
            ),
        ]);
        let escaping_symlink_tar = build_tar_gz_with_symlinks(&[
            (
                "llama-b13132/llama-server",
                tar::EntryType::Regular,
                bin,
                None,
            ),
            (
                "llama-b13132/libevil.dylib",
                tar::EntryType::Symlink,
                b"",
                Some("../../etc/passwd"),
            ),
        ]);
        let dangling_symlink_tar = build_tar_gz_with_symlinks(&[
            (
                "llama-b13132/llama-server",
                tar::EntryType::Regular,
                bin,
                None,
            ),
            (
                "llama-b13132/libmissing.dylib",
                tar::EntryType::Symlink,
                b"",
                Some("libnonexistent.1.dylib"),
            ),
        ]);

        let mut routes = HashMap::new();
        routes.insert("/dl/good-libs.tar.gz".to_string(), good_tar.clone());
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
        let m_good = manifest_for_archive(
            "/dl/good-libs.tar.gz",
            &good_tar,
            "llama-b13132/llama-server",
            bin,
        );
        let installed = fetch_sidecar(&m_good, "aarch64-apple-darwin", &fetcher, dest.path())
            .await
            .unwrap();
        assert_eq!(std::fs::read(&installed.path).unwrap(), bin);
        assert_eq!(
            std::fs::read(dest.path().join("libllama.1.1.1.dylib")).unwrap(),
            lib
        );
        assert_eq!(
            std::fs::read(dest.path().join("libllama.dylib")).unwrap(),
            lib
        );
        assert!(
            !dest.path().join("ggml-rpc-server").exists(),
            "unrelated binaries must never be extracted"
        );

        let dest_bad = TempDir::new().unwrap();
        let m_escape = manifest_for_archive(
            "/dl/escape-libs.tar.gz",
            &escaping_symlink_tar,
            "llama-b13132/llama-server",
            bin,
        );
        assert!(matches!(
            fetch_sidecar(&m_escape, "aarch64-apple-darwin", &fetcher, dest_bad.path()).await,
            Err(SidecarError::ArchivePathTraversal { .. })
        ));
        assert_dir_empty(dest_bad.path());

        let m_dangling = manifest_for_archive(
            "/dl/dangling-libs.tar.gz",
            &dangling_symlink_tar,
            "llama-b13132/llama-server",
            bin,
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

        server.abort();
    }
}
