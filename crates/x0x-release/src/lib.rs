#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

//! Release manifests, ML-DSA-65 release signature verification, the GitHub
//! release check and the inert packaged-binary probes for x0x.

/// Release manifest types and wire format.
pub mod manifest;

/// GitHub release check and manifest eligibility rules.
pub mod monitor;

/// ML-DSA-65 signing and verification for release archives and manifests.
pub mod signature;

/// Inert packaged-binary probes (`--verify-release-manifest`, `--upgrade-probe`).
pub mod verification_probe;

/// Errors from release manifest decoding, eligibility checks and the GitHub
/// release check.
#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),

    /// D182: distinguish future-clock skew from stale or malformed manifests.
    #[error("manifest timestamp {timestamp} exceeds local time {now} by more than {max_future_skew_secs} seconds")]
    ManifestTimestampInFuture {
        timestamp: u64,
        now: u64,
        max_future_skew_secs: u64,
    },

    #[error("manifest signature verification failed")]
    ManifestSignatureInvalid,

    #[error("failed to fetch manifest: {0}")]
    ManifestFetchFailed(String),
}

/// CLI-only reinstall for a binary this apply did not replace (#1104).
///
/// `scripts/install.sh` has no CLI-only mode: it stops the daemon and
/// installs `x0xd` as well. This command installs only the `x0x` binary.
pub const CLI_REINSTALL_HINT: &str = "\
This command installs only the x0x CLI. It does not replace x0xd:
  cargo install x0x --bin x0x --force";

/// Packaged CLI file name for this platform.
pub fn cli_file_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "x0x.exe"
    } else {
        "x0x"
    }
}

/// Packaged daemon file name for this platform.
pub fn daemon_file_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "x0xd.exe"
    } else {
        "x0xd"
    }
}
