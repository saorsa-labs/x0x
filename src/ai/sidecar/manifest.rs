//! Signed `llama-server` sidecar manifest types, fail-closed validation, and ML-DSA-65 verification.

use std::collections::BTreeSet;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::ai::sidecar::SidecarError;
use crate::upgrade::signature::{verify_bytes_signature_with_key, RELEASE_SIGNING_KEY};

/// Supported schema version for [`SidecarManifest`].
pub const SIDECAR_MANIFEST_SCHEMA: u32 = 2;

/// Domain-separation prefix prepended to raw sidecar manifest JSON bytes before signing.
pub const SIDECAR_MANIFEST_SIGNING_DOMAIN: &[u8] = b"x0x-llama-sidecar-manifest-v1\0";

const MAX_TAG_LEN: usize = 64;
const MAX_TARGET_LEN: usize = 64;
const MAX_URL_LEN: usize = 1024;
const MAX_FILE_PATH_LEN: usize = 255;
const SHA256_HEX_LEN: usize = 64;

/// Supported archive container formats for sidecar artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    /// Gzip-compressed tar archive (`.tar.gz`).
    TarGz,
    /// ZIP archive (`.zip`).
    Zip,
}

impl ArchiveFormat {
    /// Infer archive format from the URL's lowercase file extension.
    #[must_use]
    pub fn from_url(url: &str) -> Option<Self> {
        if url.ends_with(".tar.gz") {
            Some(Self::TarGz)
        } else if url.ends_with(".zip") {
            Some(Self::Zip)
        } else {
            None
        }
    }
}

/// Role of a pinned file inside a [`SidecarArtifact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarFileKind {
    /// The single `llama-server` executable to launch.
    Executable,
    /// A sibling shared library loaded alongside the executable.
    SharedLibrary,
}

/// One pinned file inside a [`SidecarArtifact`] to extract and verify before every run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarFile {
    /// Safe relative path inside the release archive.
    pub path_in_archive: String,
    /// Exact 64-character lowercase hex SHA-256 digest of the extracted file bytes.
    pub sha256: String,
    /// Role of this file (`executable` or `shared_library`).
    pub kind: SidecarFileKind,
}

impl SidecarFile {
    /// Basename installed inside `<dest_dir>/llama-<tag>/`.
    #[must_use]
    pub fn installed_name(&self) -> Option<&str> {
        let name = self
            .path_in_archive
            .rsplit_once('/')
            .map_or(self.path_in_archive.as_str(), |(_, file)| file);
        (!name.is_empty()).then_some(name)
    }

    /// Parent directory inside the archive (`""` when the file is at the archive root).
    #[must_use]
    pub(crate) fn archive_parent_dir(&self) -> &str {
        self.path_in_archive
            .rsplit_once('/')
            .map_or("", |(dir, _)| dir)
    }

    /// Validate path safety, lowercase hex SHA-256, and role-specific filename constraints.
    pub fn validate(&self) -> Result<(), SidecarError> {
        validate_file_path_in_archive(&self.path_in_archive)?;
        validate_sha256(&self.sha256)?;
        let Some(name) = self.installed_name() else {
            return Err(SidecarError::InvalidFilePath(self.path_in_archive.clone()));
        };
        if name.starts_with('.') {
            return Err(SidecarError::InvalidFilePath(self.path_in_archive.clone()));
        }
        if self.kind == SidecarFileKind::SharedLibrary && !is_shared_library_filename(name) {
            return Err(SidecarError::InvalidSharedLibraryName(name.to_string()));
        }
        Ok(())
    }
}

/// One platform-specific pinned `llama-server` release archive inside a [`SidecarManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarArtifact {
    /// Rust-style target triple (for example `"aarch64-apple-darwin"`).
    pub target: String,
    /// Pinned `https://` release archive URL (`.tar.gz` or `.zip`).
    pub url: String,
    /// Exact 64-character lowercase hex SHA-256 digest of the downloaded archive.
    pub sha256: String,
    /// Exact archive byte length.
    pub size_bytes: u64,
    /// Signed list of files to extract and verify before every run (exactly one
    /// [`SidecarFileKind::Executable`] and zero or more [`SidecarFileKind::SharedLibrary`] entries).
    pub files: Vec<SidecarFile>,
}

impl SidecarArtifact {
    /// Validate every pinned field and file entry of this artifact record fail-closed.
    pub fn validate(&self) -> Result<(), SidecarError> {
        validate_target(&self.target)?;
        validate_https_url(&self.url)?;
        validate_sha256(&self.sha256)?;
        if self.size_bytes == 0 {
            return Err(SidecarError::ZeroSize {
                target: self.target.clone(),
            });
        }

        let mut seen_paths = BTreeSet::new();
        let mut seen_names = BTreeSet::new();
        let mut executable_count = 0usize;

        for file in &self.files {
            file.validate()?;
            if !seen_paths.insert(file.path_in_archive.as_str()) {
                return Err(SidecarError::DuplicateFilePath(
                    file.path_in_archive.clone(),
                ));
            }
            if let Some(name) = file.installed_name() {
                if !seen_names.insert(name) {
                    return Err(SidecarError::DuplicateInstalledFileName(name.to_string()));
                }
            }
            if file.kind == SidecarFileKind::Executable {
                executable_count += 1;
            }
        }

        if executable_count != 1 {
            return Err(SidecarError::InvalidExecutableCount {
                count: executable_count,
            });
        }
        Ok(())
    }

    /// Infer the archive format from `self.url`.
    pub fn archive_format(&self) -> Result<ArchiveFormat, SidecarError> {
        ArchiveFormat::from_url(&self.url).ok_or_else(|| SidecarError::UnsupportedArchiveFormat {
            url: self.url.clone(),
        })
    }

    /// Return the single pinned executable entry if present.
    #[must_use]
    pub fn executable_file(&self) -> Option<&SidecarFile> {
        self.files
            .iter()
            .find(|file| file.kind == SidecarFileKind::Executable)
    }
}

/// ML-DSA-65 signed manifest pinning a single `llama.cpp` release tag across platforms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarManifest {
    /// Schema version (must be `2`).
    pub schema: u32,
    /// Pinned upstream `llama.cpp` release tag (never `"latest"`).
    pub llama_cpp_tag: String,
    /// Unix timestamp (seconds) when the manifest was issued.
    pub issued_at: u64,
    /// Platform-specific pinned archives (unique by `target`).
    pub artifacts: Vec<SidecarArtifact>,
}

impl SidecarManifest {
    /// Fail-closed validation of schema, tag, artifact uniqueness, and every artifact.
    pub fn validate(&self) -> Result<(), SidecarError> {
        if self.schema != SIDECAR_MANIFEST_SCHEMA {
            return Err(SidecarError::UnsupportedSchema {
                expected: SIDECAR_MANIFEST_SCHEMA,
                actual: self.schema,
            });
        }
        validate_tag(&self.llama_cpp_tag)?;
        if self.artifacts.is_empty() {
            return Err(SidecarError::EmptyArtifacts);
        }
        let mut seen_targets = BTreeSet::new();
        for artifact in &self.artifacts {
            artifact.validate()?;
            if !seen_targets.insert(artifact.target.as_str()) {
                return Err(SidecarError::DuplicateTarget(artifact.target.clone()));
            }
        }
        Ok(())
    }

    /// Look up the artifact entry matching `target`.
    #[must_use]
    pub fn artifact_for_target(&self, target: &str) -> Option<&SidecarArtifact> {
        self.artifacts
            .iter()
            .find(|artifact| artifact.target == target)
    }
}

/// Build the domain-separated byte sequence signed for a sidecar manifest.
#[must_use]
pub fn sidecar_manifest_signing_payload(json: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(SIDECAR_MANIFEST_SIGNING_DOMAIN.len() + json.len());
    payload.extend_from_slice(SIDECAR_MANIFEST_SIGNING_DOMAIN);
    payload.extend_from_slice(json);
    payload
}

/// Verify an ML-DSA-65 signature over domain-separated sidecar manifest JSON, then parse and validate.
pub fn verify_signed_sidecar_manifest(
    json: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<SidecarManifest, SidecarError> {
    let payload = sidecar_manifest_signing_payload(json);
    verify_bytes_signature_with_key(&payload, signature, public_key)?;
    let manifest: SidecarManifest = serde_json::from_slice(json)?;
    manifest.validate()?;
    Ok(manifest)
}

/// Verify a signed sidecar manifest against the embedded [`RELEASE_SIGNING_KEY`].
pub fn verify_signed_sidecar_manifest_with_release_key(
    json: &[u8],
    signature: &[u8],
) -> Result<SidecarManifest, SidecarError> {
    verify_signed_sidecar_manifest(json, signature, RELEASE_SIGNING_KEY)
}

fn validate_tag(tag: &str) -> Result<(), SidecarError> {
    let bytes = tag.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_TAG_LEN
        || tag.eq_ignore_ascii_case("latest")
        || !bytes[0].is_ascii_alphanumeric()
        || tag.contains("..")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SidecarError::InvalidTag(tag.to_string()));
    }
    Ok(())
}

fn validate_target(target: &str) -> Result<(), SidecarError> {
    let bytes = target.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_TARGET_LEN
        || !bytes[0].is_ascii_lowercase()
        || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
        || !target.contains('-')
        || target.contains("--")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(SidecarError::InvalidTarget(target.to_string()));
    }
    Ok(())
}

fn validate_https_url(url: &str) -> Result<(), SidecarError> {
    if url.len() > MAX_URL_LEN
        || url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || url.contains('?')
        || url.contains('#')
        || url.contains('\\')
    {
        return Err(SidecarError::InvalidUrl(url.to_string()));
    }

    let Some(rest) = url.strip_prefix("https://") else {
        return Err(SidecarError::InvalidUrl(url.to_string()));
    };
    let Some((authority, path)) = rest.split_once('/') else {
        return Err(SidecarError::InvalidUrl(url.to_string()));
    };
    if authority.is_empty() || authority.contains('@') || path.is_empty() {
        return Err(SidecarError::InvalidUrl(url.to_string()));
    }

    let host = match authority.split_once(':') {
        Some((h, port)) => {
            if port.is_empty() || port.parse::<u16>().ok().filter(|&p| p != 0).is_none() {
                return Err(SidecarError::InvalidUrl(url.to_string()));
            }
            h
        }
        None => authority,
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(SidecarError::InvalidUrl(url.to_string()));
    }

    // Pinning is by manifest: refuse upstream "latest" redirect paths and traversal segments.
    for segment in path.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.eq_ignore_ascii_case("latest")
        {
            return Err(SidecarError::InvalidUrl(url.to_string()));
        }
    }

    if ArchiveFormat::from_url(url).is_none() {
        return Err(SidecarError::InvalidUrl(url.to_string()));
    }
    Ok(())
}

pub(crate) fn validate_sha256(sha256: &str) -> Result<(), SidecarError> {
    if sha256.len() == SHA256_HEX_LEN
        && sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(SidecarError::InvalidSha256(sha256.to_string()))
    }
}

pub(crate) fn validate_file_path_in_archive(path: &str) -> Result<(), SidecarError> {
    if path.is_empty()
        || path.len() > MAX_FILE_PATH_LEN
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.contains(':')
        || path.contains("..")
        || path.bytes().any(|b| b.is_ascii_control())
        || Path::new(path).is_absolute()
    {
        return Err(SidecarError::InvalidFilePath(path.to_string()));
    }

    let mut saw_normal = false;
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SidecarError::InvalidFilePath(path.to_string()));
        }
    }
    for comp in Path::new(path).components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(SidecarError::InvalidFilePath(path.to_string()));
            }
        }
    }
    if !saw_normal {
        return Err(SidecarError::InvalidFilePath(path.to_string()));
    }
    Ok(())
}

pub(crate) fn is_shared_library_filename(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_FILE_PATH_LEN
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains(':')
        || name.contains("..")
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return false;
    }
    let Some(after_lib) = name.strip_prefix("lib") else {
        return false;
    };
    if let Some(stem) = after_lib.strip_suffix(".dylib") {
        return !stem.is_empty() && !stem.starts_with('.') && !stem.ends_with('.');
    }
    if let Some(stem) = after_lib.strip_suffix(".so") {
        return !stem.is_empty() && !stem.starts_with('.') && !stem.ends_with('.');
    }
    if let Some((stem, suffix)) = after_lib.split_once(".so.") {
        return !stem.is_empty()
            && !stem.starts_with('.')
            && !stem.ends_with('.')
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && !suffix.starts_with('.')
            && !suffix.ends_with('.');
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade::signature::sign_with_context;
    use saorsa_pqc::api::sig::ml_dsa_65;

    fn generate_test_keypair() -> (Vec<u8>, Vec<u8>) {
        let dsa = ml_dsa_65();
        let (public_key, secret_key) = dsa.generate_keypair().unwrap();
        (public_key.to_bytes(), secret_key.to_bytes())
    }

    fn sign_manifest(secret_key: &[u8], json: &[u8]) -> Vec<u8> {
        let payload = sidecar_manifest_signing_payload(json);
        sign_with_context(secret_key, &payload).unwrap()
    }

    fn sample_artifact(target: &str, url: &str) -> SidecarArtifact {
        let lib_name = if target.contains("darwin") {
            "build/bin/libllama.0.dylib"
        } else {
            "build/bin/libllama.so.0"
        };
        SidecarArtifact {
            target: target.to_string(),
            url: url.to_string(),
            sha256: "a".repeat(64),
            size_bytes: 12_345_678,
            files: vec![
                SidecarFile {
                    path_in_archive: "build/bin/llama-server".to_string(),
                    sha256: "b".repeat(64),
                    kind: SidecarFileKind::Executable,
                },
                SidecarFile {
                    path_in_archive: lib_name.to_string(),
                    sha256: "c".repeat(64),
                    kind: SidecarFileKind::SharedLibrary,
                },
            ],
        }
    }

    fn sample_manifest() -> SidecarManifest {
        SidecarManifest {
            schema: SIDECAR_MANIFEST_SCHEMA,
            llama_cpp_tag: "b5000".to_string(),
            issued_at: 1_796_774_400,
            artifacts: vec![
                sample_artifact(
                    "aarch64-apple-darwin",
                    "https://github.com/ggml-org/llama.cpp/releases/download/b5000/llama-b5000-bin-macos-arm64.tar.gz",
                ),
                sample_artifact(
                    "x86_64-unknown-linux-gnu",
                    "https://github.com/ggml-org/llama.cpp/releases/download/b5000/llama-b5000-bin-ubuntu-x64.zip",
                ),
            ],
        }
    }

    #[test]
    fn valid_manifest_validates_and_looks_up_target() {
        let manifest = sample_manifest();
        manifest.validate().unwrap();
        let mac = manifest
            .artifact_for_target("aarch64-apple-darwin")
            .unwrap();
        assert_eq!(mac.archive_format().unwrap(), ArchiveFormat::TarGz);
        assert_eq!(
            mac.executable_file().unwrap().path_in_archive,
            "build/bin/llama-server"
        );
        let linux = manifest
            .artifact_for_target("x86_64-unknown-linux-gnu")
            .unwrap();
        assert_eq!(linux.archive_format().unwrap(), ArchiveFormat::Zip);
        assert!(manifest
            .artifact_for_target("aarch64-pc-windows-msvc")
            .is_none());

        let mut single_file = sample_manifest();
        single_file.artifacts[0].files.truncate(1);
        single_file.validate().unwrap();
    }

    #[test]
    fn manifest_rejects_bad_schema_tag_empty_and_duplicate_target() {
        let mut bad_schema = sample_manifest();
        bad_schema.schema = 1;
        assert!(matches!(
            bad_schema.validate(),
            Err(SidecarError::UnsupportedSchema {
                expected: SIDECAR_MANIFEST_SCHEMA,
                actual: 1
            })
        ));

        for bad_tag in [
            "",
            "latest",
            "LATEST",
            "../evil",
            "b5000/sub",
            ".hidden",
            "-flag",
            "has space",
            &"a".repeat(65),
        ] {
            let mut m = sample_manifest();
            m.llama_cpp_tag = bad_tag.to_string();
            assert!(
                matches!(m.validate(), Err(SidecarError::InvalidTag(_))),
                "expected tag {bad_tag:?} to fail"
            );
        }

        let mut empty = sample_manifest();
        empty.artifacts.clear();
        assert!(matches!(
            empty.validate(),
            Err(SidecarError::EmptyArtifacts)
        ));

        let mut dup = sample_manifest();
        dup.artifacts.push(dup.artifacts[0].clone());
        assert!(matches!(
            dup.validate(),
            Err(SidecarError::DuplicateTarget(t)) if t == "aarch64-apple-darwin"
        ));
    }

    #[test]
    fn manifest_rejects_bad_urls_hex_size_targets_paths_and_file_rules() {
        for bad_url in [
            "",
            "http://github.com/ggml-org/llama.cpp/releases/download/b5000/a.tar.gz",
            "file:///tmp/llama.tar.gz",
            "https://github.com/ggml-org/llama.cpp/releases/latest/download/a.tar.gz",
            "https://github.com/ggml-org/llama.cpp/releases/download/b5000/../a.tar.gz",
            "https://github.com/ggml-org/llama.cpp/releases/download/b5000/a.bin",
            "https://user@github.com/org/repo/a.tar.gz",
            "https://github.com/org/repo/a.tar.gz?token=1",
            "https://github.com/org/repo/a.tar.gz#frag",
            "https:///a.tar.gz",
            "https://github.com:0/a.tar.gz",
            "https://github.com/org//a.tar.gz",
            "https://github.com/org/a.tar.gz\n",
        ] {
            let mut m = sample_manifest();
            m.artifacts[0].url = bad_url.to_string();
            assert!(
                matches!(m.validate(), Err(SidecarError::InvalidUrl(_))),
                "expected url {bad_url:?} to fail"
            );
        }

        for bad_sha in [
            "",
            &"a".repeat(63),
            &"a".repeat(65),
            &"A".repeat(64),
            &format!("{}g", "a".repeat(63)),
        ] {
            let mut m = sample_manifest();
            m.artifacts[0].sha256 = bad_sha.to_string();
            assert!(
                matches!(m.validate(), Err(SidecarError::InvalidSha256(_))),
                "expected sha256 {bad_sha:?} to fail"
            );

            let mut m_file = sample_manifest();
            m_file.artifacts[0].files[0].sha256 = bad_sha.to_string();
            assert!(
                matches!(m_file.validate(), Err(SidecarError::InvalidSha256(_))),
                "expected file sha256 {bad_sha:?} to fail"
            );

            let mut m_lib = sample_manifest();
            m_lib.artifacts[0].files[1].sha256 = bad_sha.to_string();
            assert!(
                matches!(m_lib.validate(), Err(SidecarError::InvalidSha256(_))),
                "expected shared library sha256 {bad_sha:?} to fail"
            );
        }

        let mut zero_size = sample_manifest();
        zero_size.artifacts[0].size_bytes = 0;
        assert!(matches!(
            zero_size.validate(),
            Err(SidecarError::ZeroSize { .. })
        ));

        for bad_target in [
            "",
            "macos",
            "AArch64-apple-darwin",
            "-apple-darwin",
            "a--b",
            "a/b",
        ] {
            let mut m = sample_manifest();
            m.artifacts[0].target = bad_target.to_string();
            assert!(
                matches!(m.validate(), Err(SidecarError::InvalidTarget(_))),
                "expected target {bad_target:?} to fail"
            );
        }

        for bad_path in [
            "",
            "/usr/bin/llama-server",
            "../llama-server",
            "bin/../llama-server",
            "./llama-server",
            "bin/./llama-server",
            "bin//llama-server",
            "bin/llama-server/",
            "bin\\llama-server",
            "C:llama-server",
            "llama\0server",
            "llama\nserver",
            "foo..bar/llama-server",
            "bin/.hidden",
        ] {
            let mut m = sample_manifest();
            m.artifacts[0].files[0].path_in_archive = bad_path.to_string();
            assert!(
                matches!(m.validate(), Err(SidecarError::InvalidFilePath(_))),
                "expected path_in_archive {bad_path:?} to fail"
            );
        }

        for good_lib in [
            "libllama.dylib",
            "libllama.0.dylib",
            "libllama.0.0.13132.dylib",
            "libggml-metal.dylib",
            "libggml-cpu.so",
            "libllama.so.0",
            "libllama.so.0.0.13132",
            "libstdc++.so.6",
        ] {
            assert!(
                is_shared_library_filename(good_lib),
                "expected {good_lib:?} to be accepted"
            );
        }

        for bad_lib in [
            "llama-server",
            "ggml-rpc-server",
            "evil.dylib",
            "evil.so",
            "evil.so.0",
            "lib.dylib",
            "lib.so",
            "lib.so.0",
            "lib.0.dylib",
            "libfoo.so.",
            "libfoo.so.abc",
            "libfoo.dylib.bak",
            "libfoo.dll",
            "libfoo bar.dylib",
        ] {
            let mut m = sample_manifest();
            m.artifacts[0].files[1].path_in_archive = format!("build/bin/{bad_lib}");
            assert!(
                matches!(m.validate(), Err(SidecarError::InvalidSharedLibraryName(_))),
                "expected shared library {bad_lib:?} to be rejected"
            );
        }

        let mut no_files = sample_manifest();
        no_files.artifacts[0].files.clear();
        assert!(matches!(
            no_files.validate(),
            Err(SidecarError::InvalidExecutableCount { count: 0 })
        ));

        let mut only_lib = sample_manifest();
        only_lib.artifacts[0].files.remove(0);
        assert!(matches!(
            only_lib.validate(),
            Err(SidecarError::InvalidExecutableCount { count: 0 })
        ));

        let mut two_exes = sample_manifest();
        two_exes.artifacts[0].files.push(SidecarFile {
            path_in_archive: "build/bin/llama-cli".to_string(),
            sha256: "d".repeat(64),
            kind: SidecarFileKind::Executable,
        });
        assert!(matches!(
            two_exes.validate(),
            Err(SidecarError::InvalidExecutableCount { count: 2 })
        ));

        let mut dup_path = sample_manifest();
        let cloned_lib = dup_path.artifacts[0].files[1].clone();
        dup_path.artifacts[0].files.push(cloned_lib);
        assert!(matches!(
            dup_path.validate(),
            Err(SidecarError::DuplicateFilePath(_))
        ));

        let mut dup_name = sample_manifest();
        dup_name.artifacts[0].files.push(SidecarFile {
            path_in_archive: "other/libllama.0.dylib".to_string(),
            sha256: "d".repeat(64),
            kind: SidecarFileKind::SharedLibrary,
        });
        assert!(matches!(
            dup_name.validate(),
            Err(SidecarError::DuplicateInstalledFileName(name)) if name == "libllama.0.dylib"
        ));
    }

    #[test]
    fn serde_denies_unknown_fields() {
        let json = serde_json::json!({
            "schema": SIDECAR_MANIFEST_SCHEMA,
            "llama_cpp_tag": "b5000",
            "issued_at": 1796774400u64,
            "artifacts": [],
            "extra": true
        });
        assert!(serde_json::from_value::<SidecarManifest>(json).is_err());

        let artifact_json = serde_json::json!({
            "target": "aarch64-apple-darwin",
            "url": "https://github.com/ggml-org/llama.cpp/releases/download/b5000/a.tar.gz",
            "sha256": "a".repeat(64),
            "size_bytes": 100u64,
            "files": [{
                "path_in_archive": "llama-server",
                "sha256": "b".repeat(64),
                "kind": "executable"
            }],
            "extra": 1
        });
        assert!(serde_json::from_value::<SidecarArtifact>(artifact_json).is_err());

        let file_extra = serde_json::json!({
            "path_in_archive": "llama-server",
            "sha256": "b".repeat(64),
            "kind": "executable",
            "extra": true
        });
        assert!(serde_json::from_value::<SidecarFile>(file_extra).is_err());

        let missing_files = serde_json::json!({
            "target": "aarch64-apple-darwin",
            "url": "https://github.com/ggml-org/llama.cpp/releases/download/b5000/a.tar.gz",
            "sha256": "a".repeat(64),
            "size_bytes": 100u64
        });
        assert!(serde_json::from_value::<SidecarArtifact>(missing_files).is_err());
    }

    #[test]
    fn signature_verification_matrix() {
        let (pk, sk) = generate_test_keypair();
        let manifest = sample_manifest();
        let json = serde_json::to_vec(&manifest).unwrap();
        let sig = sign_manifest(&sk, &json);

        let verified = verify_signed_sidecar_manifest(&json, &sig, &pk).unwrap();
        assert_eq!(verified, manifest);

        let mut tampered_json = json.clone();
        tampered_json[0] ^= 0x01;
        assert!(matches!(
            verify_signed_sidecar_manifest(&tampered_json, &sig, &pk),
            Err(SidecarError::Signature(_))
        ));

        let mut tampered_exe_hash = manifest.clone();
        tampered_exe_hash.artifacts[0].files[0].sha256 = "d".repeat(64);
        let tampered_exe_json = serde_json::to_vec(&tampered_exe_hash).unwrap();
        assert!(matches!(
            verify_signed_sidecar_manifest(&tampered_exe_json, &sig, &pk),
            Err(SidecarError::Signature(_))
        ));

        let mut tampered_lib_hash = manifest.clone();
        tampered_lib_hash.artifacts[0].files[1].sha256 = "e".repeat(64);
        let tampered_lib_json = serde_json::to_vec(&tampered_lib_hash).unwrap();
        assert!(matches!(
            verify_signed_sidecar_manifest(&tampered_lib_json, &sig, &pk),
            Err(SidecarError::Signature(_))
        ));

        let mut tampered_sig = sig.clone();
        tampered_sig[0] ^= 0xff;
        assert!(matches!(
            verify_signed_sidecar_manifest(&json, &tampered_sig, &pk),
            Err(SidecarError::Signature(_))
        ));

        let (other_pk, _other_sk) = generate_test_keypair();
        assert!(matches!(
            verify_signed_sidecar_manifest(&json, &sig, &other_pk),
            Err(SidecarError::Signature(_))
        ));

        let raw_sig = sign_with_context(&sk, &json).unwrap();
        assert!(matches!(
            verify_signed_sidecar_manifest(&json, &raw_sig, &pk),
            Err(SidecarError::Signature(_))
        ));
        let mut wrong_domain_payload = b"x0x-model-catalogue-v1\0".to_vec();
        wrong_domain_payload.extend_from_slice(&json);
        let catalogue_domain_sig = sign_with_context(&sk, &wrong_domain_payload).unwrap();
        assert!(matches!(
            verify_signed_sidecar_manifest(&json, &catalogue_domain_sig, &pk),
            Err(SidecarError::Signature(_))
        ));

        let invalid_json = br#"{"schema":2,"llama_cpp_tag":"b5000","issued_at":1,"artifacts":[]}"#;
        let invalid_sig = sign_manifest(&sk, invalid_json);
        assert!(matches!(
            verify_signed_sidecar_manifest(invalid_json, &invalid_sig, &pk),
            Err(SidecarError::EmptyArtifacts)
        ));

        assert!(matches!(
            verify_signed_sidecar_manifest_with_release_key(&json, &sig),
            Err(SidecarError::Signature(_))
        ));
    }
}
