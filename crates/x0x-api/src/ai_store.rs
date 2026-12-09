//! Built-in local-model catalogue, atomic `models.lock` IO, and streaming file verification.

use std::collections::hash_map::RandomState;
use std::fs::{File, OpenOptions};
use std::hash::BuildHasher;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use crate::ai_catalogue::{
    validate_file, CatalogueEntry, CatalogueError, LockedModel, MemoryTier, ModelCatalogue,
    ModelsLock,
};

/// Raw JSON of the compiled-in default model catalogue.
pub const DEFAULT_CATALOGUE_JSON: &str = include_str!("default-catalogue.json");

/// Standard filename for the local model lockfile inside the models directory.
pub const MODELS_LOCK_FILENAME: &str = "models.lock";

const HASH_CHUNK_SIZE: usize = 64 * 1024;
const TEMP_FILE_ATTEMPTS: usize = 32;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors returned by local-model catalogue loading, `models.lock` IO, and file verification.
#[derive(Debug, thiserror::Error)]
pub enum AiStoreError {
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

/// Parse and validate the built-in default catalogue compiled into the binary.
pub fn builtin_catalogue() -> Result<ModelCatalogue, AiStoreError> {
    let catalogue: ModelCatalogue = serde_json::from_str(DEFAULT_CATALOGUE_JSON)?;
    catalogue.validate()?;
    Ok(catalogue)
}

/// Return the default catalogue entry for the requested memory tier, if present.
#[must_use]
pub fn default_for_tier(catalogue: &ModelCatalogue, tier: MemoryTier) -> Option<&CatalogueEntry> {
    catalogue.entries.iter().find(|entry| entry.tier == tier)
}

/// Return the path to `models.lock` inside `models_dir`.
#[must_use]
pub fn models_lock_path(models_dir: &Path) -> PathBuf {
    models_dir.join(MODELS_LOCK_FILENAME)
}

/// Validate a relative `.gguf` file path and resolve it inside `models_dir`.
pub fn resolve_model_path(models_dir: &Path, relative_file: &str) -> Result<PathBuf, AiStoreError> {
    validate_file(relative_file)?;
    Ok(models_dir.join(relative_file))
}

/// Return the `<file>.part` staging path corresponding to `model_path`.
#[must_use]
pub fn part_path_for(model_path: &Path) -> PathBuf {
    let mut os = model_path.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

/// Create `dir` and any missing parent directories with mode `0700` on Unix.
pub fn ensure_private_dir(dir: &Path) -> Result<(), AiStoreError> {
    #[cfg(unix)]
    let result = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)
    };
    #[cfg(not(unix))]
    let result = std::fs::create_dir_all(dir);

    result.map_err(|source| AiStoreError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

/// Read and validate `models.lock`. Returns an empty lock when the file is absent.
pub fn read_models_lock(path: &Path) -> Result<ModelsLock, AiStoreError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(ModelsLock::empty()),
        Err(source) => {
            return Err(AiStoreError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let lock: ModelsLock = serde_json::from_slice(&bytes)?;
    lock.validate()?;
    Ok(lock)
}

/// Validate and atomically write `models.lock` (0600 temp file, fsync, rename, dir fsync).
pub fn write_models_lock(path: &Path, lock: &ModelsLock) -> Result<(), AiStoreError> {
    lock.validate()?;
    let mut bytes = serde_json::to_vec_pretty(lock)?;
    bytes.push(b'\n');

    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let (temp_path, mut temp_file) = create_temp_lock_file(parent)?;
    let write_result = (|| -> io::Result<()> {
        temp_file.write_all(&bytes)?;
        temp_file.sync_all()?;
        drop(temp_file);
        std::fs::rename(&temp_path, path)?;
        sync_directory(parent)
    })();

    if let Err(source) = write_result {
        let _ = std::fs::remove_file(&temp_path);
        return Err(AiStoreError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Verify an on-disk model file against its locked size and streaming SHA-256 digest.
pub fn verify_model_file(path: &Path, expected: &LockedModel) -> Result<(), AiStoreError> {
    expected.validate()?;

    // Stat before open so directories fail with `NotAFile` on Windows as well as Unix.
    let metadata = std::fs::metadata(path).map_err(|source| AiStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(AiStoreError::NotAFile {
            path: path.to_path_buf(),
        });
    }

    let reported_size = metadata.len();
    if reported_size != expected.size_bytes {
        return Err(AiStoreError::SizeMismatch {
            path: path.to_path_buf(),
            expected: expected.size_bytes,
            actual: reported_size,
        });
    }

    let mut file = File::open(path).map_err(|source| AiStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let opened_meta = file.metadata().map_err(|source| AiStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !opened_meta.is_file() {
        return Err(AiStoreError::NotAFile {
            path: path.to_path_buf(),
        });
    }

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK_SIZE];
    let mut total_read = 0u64;
    loop {
        // Read at most `size_bytes + 1` bytes so a growing file aborts immediately.
        let max_remaining = expected
            .size_bytes
            .saturating_sub(total_read)
            .saturating_add(1);
        let to_read = (buf.len() as u64).min(max_remaining) as usize;
        let n = file
            .read(&mut buf[..to_read])
            .map_err(|source| AiStoreError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > expected.size_bytes {
            return Err(AiStoreError::SizeMismatch {
                path: path.to_path_buf(),
                expected: expected.size_bytes,
                actual: total_read,
            });
        }
        hasher.update(&buf[..n]);
    }

    if total_read != expected.size_bytes {
        return Err(AiStoreError::SizeMismatch {
            path: path.to_path_buf(),
            expected: expected.size_bytes,
            actual: total_read,
        });
    }

    let actual_sha256 = hex::encode(hasher.finalize());
    if actual_sha256 != expected.sha256 {
        return Err(AiStoreError::Sha256Mismatch {
            path: path.to_path_buf(),
            expected: expected.sha256.clone(),
            actual: actual_sha256,
        });
    }
    Ok(())
}

/// Fsync `dir` on Unix so a preceding rename survives power loss.
#[cfg(unix)]
pub fn sync_directory(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// No-op on non-Unix platforms where directory handles cannot be fsynced via `File::open`.
#[cfg(not(unix))]
pub fn sync_directory(_dir: &Path) -> io::Result<()> {
    Ok(())
}

fn next_temp_nonce() -> u64 {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    RandomState::new().hash_one((std::process::id(), seq))
}

fn create_temp_lock_file(parent: &Path) -> Result<(PathBuf, File), AiStoreError> {
    for _ in 0..TEMP_FILE_ATTEMPTS {
        let candidate = parent.join(format!(
            ".models.lock.tmp.{}.{:016x}",
            std::process::id(),
            next_temp_nonce()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(AiStoreError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    Err(AiStoreError::Io {
        path: parent.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not reserve temporary models.lock file",
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_catalogue::MODELS_LOCK_SCHEMA;

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "x0x-api-{label}-{}-{:016x}",
                std::process::id(),
                next_temp_nonce()
            ));
            ensure_private_dir(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn locked_for_bytes(bytes: &[u8]) -> LockedModel {
        let digest = hex::encode(Sha256::digest(bytes));
        LockedModel {
            id: "tiny-test-model".to_string(),
            sha256: digest,
            size_bytes: bytes.len() as u64,
            file: "tiny-test-model.gguf".to_string(),
            licence: "Apache-2.0".to_string(),
            repo: "unsloth/Tiny-Test-GGUF".to_string(),
            revision: "3885219b6810b007914f3a7950a8d1b469d598a5".to_string(),
        }
    }

    #[test]
    fn builtin_catalogue_validates_and_has_one_entry_per_tier() {
        let parsed: ModelCatalogue = serde_json::from_str(DEFAULT_CATALOGUE_JSON).unwrap();
        let cat = builtin_catalogue().unwrap();
        assert_eq!(cat, parsed);
        assert_eq!(cat.schema, 1);
        assert_eq!(cat.issued_at, 1_796_774_400);
        assert_eq!(cat.entries.len(), 4);

        let expected = [
            (MemoryTier::Gb16, "qwen3.5-9b-q4_k_m"),
            (MemoryTier::Gb32, "qwen3.8-27b-ud-q4_k_m"),
            (MemoryTier::Gb64, "qwen3.6-35b-a3b-ud-q6_k"),
            (MemoryTier::Helper, "qwen3.5-2b-q4_k_m"),
        ];
        for (tier, expected_id) in expected {
            let matching: Vec<_> = cat.entries.iter().filter(|e| e.tier == tier).collect();
            assert_eq!(matching.len(), 1);
            let entry = default_for_tier(&cat, tier).unwrap();
            assert_eq!(entry.id, expected_id);
            assert!(entry.shareable_by_default());
        }
    }

    #[test]
    fn default_for_tier_returns_none_when_tier_absent() {
        let mut cat = builtin_catalogue().unwrap();
        cat.entries.retain(|e| e.tier != MemoryTier::Helper);
        assert!(default_for_tier(&cat, MemoryTier::Helper).is_none());
        assert!(default_for_tier(&cat, MemoryTier::Gb16).is_some());
    }

    #[test]
    fn missing_lock_returns_empty_and_round_trips() {
        let dir = TestTempDir::new("lock-roundtrip");
        let nested_dir = dir.path().join("models");
        let lock_path = models_lock_path(&nested_dir);

        let missing = read_models_lock(&lock_path).unwrap();
        assert_eq!(missing, ModelsLock::empty());

        write_models_lock(&lock_path, &missing).unwrap();
        assert_eq!(read_models_lock(&lock_path).unwrap(), missing);

        let populated = ModelsLock {
            schema: MODELS_LOCK_SCHEMA,
            models: vec![locked_for_bytes(b"gguf-bytes")],
        };
        write_models_lock(&lock_path, &populated).unwrap();
        let read_back = read_models_lock(&lock_path).unwrap();
        assert_eq!(read_back, populated);
        assert_eq!(
            read_back.entry("tiny-test-model"),
            Some(&populated.models[0])
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let file_mode = std::fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
        }
    }

    #[test]
    fn malformed_or_invalid_lock_fails_closed() {
        let dir = TestTempDir::new("lock-malformed");
        let lock_path = models_lock_path(dir.path());

        std::fs::write(&lock_path, b"{not valid json").unwrap();
        assert!(matches!(
            read_models_lock(&lock_path),
            Err(AiStoreError::Json(_))
        ));

        std::fs::write(&lock_path, br#"{"schema":99,"models":[]}"#).unwrap();
        assert!(matches!(
            read_models_lock(&lock_path),
            Err(AiStoreError::Catalogue(CatalogueError::UnsupportedSchema {
                expected: 1,
                actual: 99
            }))
        ));

        let mut invalid = ModelsLock {
            schema: MODELS_LOCK_SCHEMA,
            models: vec![locked_for_bytes(b"gguf")],
        };
        invalid.models[0].size_bytes = 0;
        assert!(matches!(
            write_models_lock(&lock_path, &invalid),
            Err(AiStoreError::Catalogue(CatalogueError::ZeroSize { .. }))
        ));
    }

    #[test]
    fn verify_model_file_passes_multi_chunk_and_fails_on_size_or_hash_mismatch() {
        let dir = TestTempDir::new("verify-chunks");
        let model_path = dir.path().join("tiny-test-model.gguf");
        let content: Vec<u8> = (0..(HASH_CHUNK_SIZE * 2 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&model_path, &content).unwrap();

        let expected = locked_for_bytes(&content);
        verify_model_file(&model_path, &expected).unwrap();

        let mut wrong_size = expected.clone();
        wrong_size.size_bytes += 1;
        assert!(matches!(
            verify_model_file(&model_path, &wrong_size),
            Err(AiStoreError::SizeMismatch { .. })
        ));

        let mut corrupted = content.clone();
        corrupted[HASH_CHUNK_SIZE + 17] ^= 0x80;
        std::fs::write(&model_path, &corrupted).unwrap();
        assert!(matches!(
            verify_model_file(&model_path, &expected),
            Err(AiStoreError::Sha256Mismatch { .. })
        ));
    }

    #[test]
    fn verify_model_file_fails_on_missing_or_directory() {
        let dir = TestTempDir::new("verify-missing");
        let expected = locked_for_bytes(b"gguf");

        let missing = dir.path().join("absent.gguf");
        assert!(matches!(
            verify_model_file(&missing, &expected),
            Err(AiStoreError::Io { .. })
        ));
        assert!(matches!(
            verify_model_file(dir.path(), &expected),
            Err(AiStoreError::NotAFile { .. })
        ));
    }

    #[test]
    fn resolve_model_path_and_part_path_rules() {
        let base = Path::new("/tmp/x0x-models");
        assert_eq!(
            resolve_model_path(base, "sub/model.gguf").unwrap(),
            PathBuf::from("/tmp/x0x-models/sub/model.gguf")
        );
        assert_eq!(
            part_path_for(Path::new("/tmp/x0x-models/sub/model.gguf")),
            PathBuf::from("/tmp/x0x-models/sub/model.gguf.part")
        );
        assert!(matches!(
            resolve_model_path(base, "C:evil.gguf"),
            Err(AiStoreError::Catalogue(CatalogueError::InvalidFile(_)))
        ));
        assert!(matches!(
            resolve_model_path(base, "./model.gguf"),
            Err(AiStoreError::Catalogue(CatalogueError::InvalidFile(_)))
        ));
    }
}
