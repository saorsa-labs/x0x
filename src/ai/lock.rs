//! Fail-closed `models.lock` persistence and streaming model-file verification.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use x0x_api::ai_catalogue::{LockedModel, ModelsLock};

use crate::ai::AiError;

const HASH_CHUNK_SIZE: usize = 64 * 1024;
const TEMP_FILE_ATTEMPTS: usize = 32;

/// Read and validate `models.lock`. Returns an empty lock when the file is absent.
pub fn read_models_lock(path: &Path) -> Result<ModelsLock, AiError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(ModelsLock::empty()),
        Err(source) => {
            return Err(AiError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let lock: ModelsLock = serde_json::from_slice(&bytes)?;
    lock.validate()?;
    Ok(lock)
}

/// Validate and atomically write `models.lock` (same-directory temp file, fsync, rename).
pub fn write_models_lock(path: &Path, lock: &ModelsLock) -> Result<(), AiError> {
    lock.validate()?;
    let mut bytes = serde_json::to_vec_pretty(lock)?;
    bytes.push(b'\n');

    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|source| AiError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let (temp_path, mut temp_file) = create_temp_lock_file(parent)?;
    let write_result = (|| -> io::Result<()> {
        temp_file.write_all(&bytes)?;
        temp_file.sync_all()?;
        drop(temp_file);
        std::fs::rename(&temp_path, path)
    })();

    if let Err(source) = write_result {
        let _ = std::fs::remove_file(&temp_path);
        return Err(AiError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Verify an on-disk model file against its locked size and streaming SHA-256 digest.
pub fn verify_model_file(path: &Path, expected: &LockedModel) -> Result<(), AiError> {
    expected.validate()?;

    let mut file = File::open(path).map_err(|source| AiError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let metadata = file.metadata().map_err(|source| AiError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(AiError::NotAFile {
            path: path.to_path_buf(),
        });
    }

    let reported_size = metadata.len();
    if reported_size != expected.size_bytes {
        return Err(AiError::SizeMismatch {
            path: path.to_path_buf(),
            expected: expected.size_bytes,
            actual: reported_size,
        });
    }

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK_SIZE];
    let mut total_read = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|source| AiError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_read = total_read.saturating_add(n as u64);
    }

    if total_read != expected.size_bytes {
        return Err(AiError::SizeMismatch {
            path: path.to_path_buf(),
            expected: expected.size_bytes,
            actual: total_read,
        });
    }

    let actual_sha256 = hex::encode(hasher.finalize());
    if actual_sha256 != expected.sha256 {
        return Err(AiError::Sha256Mismatch {
            path: path.to_path_buf(),
            expected: expected.sha256.clone(),
            actual: actual_sha256,
        });
    }
    Ok(())
}

fn create_temp_lock_file(parent: &Path) -> Result<(PathBuf, File), AiError> {
    for _ in 0..TEMP_FILE_ATTEMPTS {
        let candidate = parent.join(format!(
            ".models.lock.tmp.{}.{:016x}",
            std::process::id(),
            rand::random::<u64>()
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
                return Err(AiError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    Err(AiError::Io {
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
    use tempfile::TempDir;
    use x0x_api::ai_catalogue::{CatalogueError, MODELS_LOCK_SCHEMA};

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
    fn missing_lock_returns_empty_and_round_trips() {
        let dir = TempDir::new().unwrap();
        let lock_path = dir.path().join("models.lock");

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
            let mode = std::fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn malformed_or_invalid_lock_fails_closed() {
        let dir = TempDir::new().unwrap();
        let lock_path = dir.path().join("models.lock");

        std::fs::write(&lock_path, b"{not valid json").unwrap();
        assert!(matches!(
            read_models_lock(&lock_path),
            Err(AiError::Json(_))
        ));

        std::fs::write(&lock_path, br#"{"schema":99,"models":[]}"#).unwrap();
        assert!(matches!(
            read_models_lock(&lock_path),
            Err(AiError::Catalogue(CatalogueError::UnsupportedSchema {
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
            Err(AiError::Catalogue(CatalogueError::ZeroSize { .. }))
        ));
    }

    #[test]
    fn verify_model_file_passes_multi_chunk_and_fails_on_size_or_hash_mismatch() {
        let dir = TempDir::new().unwrap();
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
            Err(AiError::SizeMismatch { .. })
        ));

        let mut corrupted = content.clone();
        corrupted[HASH_CHUNK_SIZE + 17] ^= 0x80;
        std::fs::write(&model_path, &corrupted).unwrap();
        assert!(matches!(
            verify_model_file(&model_path, &expected),
            Err(AiError::Sha256Mismatch { .. })
        ));
    }

    #[test]
    fn verify_model_file_fails_on_missing_or_directory() {
        let dir = TempDir::new().unwrap();
        let expected = locked_for_bytes(b"gguf");

        let missing = dir.path().join("absent.gguf");
        assert!(matches!(
            verify_model_file(&missing, &expected),
            Err(AiError::Io { .. })
        ));
        assert!(matches!(
            verify_model_file(dir.path(), &expected),
            Err(AiError::NotAFile { .. })
        ));
    }
}
