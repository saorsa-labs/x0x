//! Verified `llama-server` sidecar manifest, fetch/install, and supervision primitives (E2a, D13).
//!
//! This module implements the supply-chain trust boundary and child-process
//! supervisor primitive for the out-of-process `llama-server` sidecar. It is
//! library-only in E2a and is not yet wired into `x0xd` startup.

mod fetch;
mod manifest;
mod pidfile;
mod router;
mod supervisor;

use std::path::PathBuf;

pub(crate) use fetch::https_only_redirect_policy;
pub use fetch::{
    fetch_sidecar, sha256_file_hex, ByteStream, InstalledSidecar, ReqwestSidecarFetcher,
    SidecarFetcher, VerifiedSidecarFile,
};
pub use manifest::{
    sidecar_manifest_signing_payload, verify_signed_sidecar_manifest,
    verify_signed_sidecar_manifest_with_release_key, ArchiveFormat, SidecarArtifact, SidecarFile,
    SidecarFileKind, SidecarManifest, SIDECAR_MANIFEST_SCHEMA, SIDECAR_MANIFEST_SIGNING_DOMAIN,
};
pub use pidfile::{
    read_pidfile, reclaim_orphan, remove_pidfile, write_pidfile, OrphanReclaimOutcome,
    SidecarPidRecord,
};
pub use router::{
    discover_shared_router, parse_shared_router_url, probe_shared_router_url, SharedRouter,
    FAE_LLAMA_SHARED_SERVER_URL_ENV,
};
pub use supervisor::{
    build_sidecar_args, compute_backoff, IdleUnloadHook, SidecarBearerKey, SidecarConfig,
    SidecarMode, SidecarSupervisor, FORBIDDEN_SIDECAR_FLAGS, LLAMA_API_KEY_ENV,
    SIDECAR_ROUTER_ARGS,
};

use crate::upgrade::signature::SignatureError;

/// Errors returned by sidecar manifest validation, fetch/extract, and supervision.
#[derive(Debug, thiserror::Error)]
pub enum SidecarError {
    /// ML-DSA-65 signature verification failed.
    #[error("sidecar manifest signature verification failed: {0}")]
    Signature(#[from] SignatureError),

    /// JSON parsing or serialization failed.
    #[error("sidecar manifest JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Unsupported manifest schema version.
    #[error("unsupported sidecar manifest schema: expected {expected}, got {actual}")]
    UnsupportedSchema {
        /// Expected schema version.
        expected: u32,
        /// Schema version found in the document.
        actual: u32,
    },

    /// `llama_cpp_tag` failed validation.
    #[error("invalid llama_cpp_tag {0:?}")]
    InvalidTag(String),

    /// Manifest contains no artifacts.
    #[error("sidecar manifest must contain at least one artifact")]
    EmptyArtifacts,

    /// Two artifacts share the same target triple.
    #[error("duplicate target in sidecar manifest: {0}")]
    DuplicateTarget(String),

    /// Target triple failed validation.
    #[error("invalid target triple {0:?}")]
    InvalidTarget(String),

    /// Artifact URL is not a valid pinned HTTPS archive URL.
    #[error("invalid artifact URL {0:?}: must be a pinned https:// URL ending in .tar.gz or .zip")]
    InvalidUrl(String),

    /// SHA-256 digest is not 64 lowercase hexadecimal characters.
    #[error("invalid sha256 {0:?}: must be 64 lowercase hexadecimal characters")]
    InvalidSha256(String),

    /// Artifact size is zero.
    #[error("invalid size_bytes for target {target:?}: must be greater than zero")]
    ZeroSize {
        /// Target triple whose size was zero.
        target: String,
    },

    /// File path in the manifest failed relative-path validation.
    #[error("invalid path_in_archive {0:?}")]
    InvalidFilePath(String),

    /// Shared library entry in the manifest has a disallowed filename.
    #[error("invalid shared library filename {0:?}: must match lib*.dylib or lib*.so[.N]")]
    InvalidSharedLibraryName(String),

    /// Manifest artifact does not contain exactly one executable file entry.
    #[error("sidecar artifact must declare exactly one executable file, found {count}")]
    InvalidExecutableCount {
        /// Number of executable entries declared in the artifact.
        count: usize,
    },

    /// Two file entries in a manifest artifact share the same archive path.
    #[error("duplicate path_in_archive in sidecar artifact: {0:?}")]
    DuplicateFilePath(String),

    /// Two file entries in a manifest artifact map to the same installed filename.
    #[error("duplicate installed filename in sidecar artifact: {0:?}")]
    DuplicateInstalledFileName(String),

    /// Requested target triple is not present in the verified manifest.
    #[error("target {target:?} not found in sidecar manifest")]
    TargetNotFound {
        /// Target triple requested by the caller.
        target: String,
    },

    /// Artifact URL does not have a supported archive extension.
    #[error("unsupported archive format for URL {url:?}")]
    UnsupportedArchiveFormat {
        /// Artifact URL whose extension was unsupported.
        url: String,
    },

    /// HTTP or stream transport error while fetching the archive.
    #[error("sidecar fetch failed: {0}")]
    Fetch(String),

    /// Downloaded archive byte length does not match the manifest.
    #[error("sidecar archive size mismatch: expected {expected} bytes, got {actual} bytes")]
    SizeMismatch {
        /// Expected byte length from the manifest.
        expected: u64,
        /// Observed byte length.
        actual: u64,
    },

    /// Downloaded archive SHA-256 does not match the manifest.
    #[error("sidecar archive SHA-256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch {
        /// Expected lowercase hex SHA-256 from the manifest.
        expected: String,
        /// Computed lowercase hex SHA-256.
        actual: String,
    },

    /// Extracted or installed sidecar file SHA-256 does not match the signed manifest.
    #[error("sidecar file SHA-256 mismatch for {}: expected {expected}, got {actual}", path.display())]
    BinarySha256Mismatch {
        /// Path to the extracted archive entry or installed file.
        path: PathBuf,
        /// Expected lowercase hex SHA-256 from the manifest.
        expected: String,
        /// Computed lowercase hex SHA-256.
        actual: String,
    },

    /// Managed sidecar spawn requested without verified expected file hashes.
    #[error("managed sidecar requires verified file hashes in configuration")]
    MissingExpectedBinaryHash,

    /// Unexpected unlisted file found in a managed per-release installation directory.
    #[error("unexpected unlisted file in sidecar install directory: {}", path.display())]
    UnexpectedFileInInstallDir {
        /// Path to the unexpected file or directory entry.
        path: PathBuf,
    },

    /// Archive contains an entry with an unsafe or traversing path.
    #[error("unsafe path in sidecar archive: {path:?}")]
    ArchivePathTraversal {
        /// Offending archive entry path.
        path: String,
    },

    /// Archive entry matching the binary path is not a regular file or violates bounds.
    #[error("invalid archive entry for {path:?}: {reason}")]
    InvalidArchiveEntry {
        /// Archive entry path.
        path: String,
        /// Explanation of why the entry was refused.
        reason: String,
    },

    /// Archive contains multiple entries matching the pinned binary path.
    #[error("duplicate archive entry for {path:?}")]
    DuplicateArchiveEntry {
        /// Duplicated archive entry path.
        path: String,
    },

    /// Pinned file path was not found in the archive.
    #[error("pinned file {path:?} not found in sidecar archive")]
    MissingFileInArchive {
        /// Expected relative file path.
        path: String,
    },

    /// Archive parsing or decompression failed.
    #[error("archive extraction failed: {0}")]
    Archive(String),

    /// Filesystem I/O error.
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Sidecar argument validation rejected a forbidden flag.
    #[error("forbidden sidecar argument rejected: {0}")]
    ForbiddenArgument(String),

    /// Sidecar process failed to spawn.
    #[error("failed to spawn sidecar executable {}: {source}", path.display())]
    SpawnFailed {
        /// Executable path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Sidecar exited before becoming healthy.
    #[error("sidecar child exited before becoming healthy (status: {status})")]
    ChildExitedEarly {
        /// Display string of the exit status.
        status: String,
    },

    /// Sidecar did not report healthy within the startup timeout.
    #[error("sidecar health probe timed out after {timeout_ms} ms")]
    StartupHealthTimeout {
        /// Configured startup timeout in milliseconds.
        timeout_ms: u64,
    },

    /// Sidecar `/health` probe failed.
    #[error("sidecar health probe failed: {0}")]
    HealthProbeFailed(String),

    /// Supervisor is not running in a state that supports the requested operation.
    #[error("sidecar supervisor is not running")]
    NotRunning,

    /// Internal synchronization or task-join error.
    #[error("sidecar internal error: {0}")]
    Internal(String),
}
