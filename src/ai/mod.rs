//! Local-model signed catalogue verification, `models.lock` store re-exports,
//! the `/v1` inference backend seam, and sidecar primitives.

pub mod backend;
mod catalogue;
pub mod sidecar;

pub use backend::{
    BackendError, ChatOutput, ChunkStream, GateLimits, GatePermit, GateRejection, InferenceBackend,
    InferenceGate,
};
pub use catalogue::{
    catalogue_signing_payload, verify_signed_catalogue, verify_signed_catalogue_with_release_key,
    CATALOGUE_SIGNING_DOMAIN,
};
pub use x0x_api::ai_catalogue::{
    CatalogueEntry, CatalogueError, LockedModel, MemoryTier, ModelCatalogue, ModelsLock,
    MODELS_LOCK_SCHEMA, MODEL_CATALOGUE_SCHEMA,
};
pub use x0x_api::ai_store::{
    builtin_catalogue, default_for_tier, ensure_private_dir, models_lock_path, part_path_for,
    read_models_lock, resolve_model_path, verify_model_file, write_models_lock, AiStoreError,
    DEFAULT_CATALOGUE_JSON, MODELS_LOCK_FILENAME,
};

use crate::upgrade::signature::SignatureError;

/// Errors returned by local-model signed catalogue verification and store operations.
#[derive(Debug, thiserror::Error)]
pub enum AiError {
    /// ML-DSA-65 signature verification failed.
    #[error("catalogue signature verification failed: {0}")]
    Signature(#[from] SignatureError),

    /// Built-in catalogue, `models.lock`, or model-file verification failed.
    #[error(transparent)]
    Store(#[from] AiStoreError),

    /// JSON parsing or serialization failed.
    #[error("model catalogue or lock JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Catalogue or `models.lock` validation failed.
    #[error("invalid model catalogue or lock: {0}")]
    Catalogue(#[from] CatalogueError),
}
