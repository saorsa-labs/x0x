//! Local-model catalogue verification, `models.lock` IO, and artifact hashing.

pub mod catalogue;
pub mod lock;

use std::path::PathBuf;

pub use catalogue::{
    builtin_catalogue, catalogue_signing_payload, default_for_tier, verify_signed_catalogue,
    verify_signed_catalogue_with_release_key, CATALOGUE_SIGNING_DOMAIN,
};
pub use lock::{read_models_lock, verify_model_file, write_models_lock};
pub use x0x_api::ai_catalogue::{
    CatalogueEntry, CatalogueError, LockedModel, MemoryTier, ModelCatalogue, ModelsLock,
    MODELS_LOCK_SCHEMA, MODEL_CATALOGUE_SCHEMA,
};

use crate::upgrade::signature::SignatureError;

/// Errors returned by local-model catalogue verification, lock IO, and file checks.
#[derive(Debug, thiserror::Error)]
pub enum AiError {
    /// ML-DSA-65 signature verification failed.
    #[error("catalogue signature verification failed: {0}")]
    Signature(#[from] SignatureError),

    /// JSON parsing or serialization failed.
    #[error("model catalogue or lock JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Catalogue or `models.lock` validation failed.
    #[error("invalid model catalogue or lock: {0}")]
    Catalogue(#[from] CatalogueError),

    /// Filesystem I/O error.
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Target model path exists but is not a regular file.
    #[error("model path is not a regular file: {}", path.display())]
    NotAFile {
        /// Path checked.
        path: PathBuf,
    },

    /// On-disk model file size does not match the locked size.
    #[error(
        "model file size mismatch at {}: expected {expected} bytes, got {actual} bytes",
        path.display()
    )]
    SizeMismatch {
        /// Path checked.
        path: PathBuf,
        /// Expected byte length from `models.lock`.
        expected: u64,
        /// Actual byte length observed on disk.
        actual: u64,
    },

    /// On-disk model file SHA-256 does not match the locked digest.
    #[error(
        "model file SHA-256 mismatch at {}: expected {expected}, got {actual}",
        path.display()
    )]
    Sha256Mismatch {
        /// Path checked.
        path: PathBuf,
        /// Expected lowercase hex SHA-256 from `models.lock`.
        expected: String,
        /// Computed lowercase hex SHA-256.
        actual: String,
    },
}
