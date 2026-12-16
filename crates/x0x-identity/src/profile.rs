//! Permissive owner-profile persistence over plain `tokio::fs`.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// File name of the owner record, sibling of the `user.key` it describes.
pub const OWNER_PROFILE_FILE: &str = "owner.json";

/// The single owner recorded for an install (ADR-0036).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerProfile {
    /// Hex-encoded `UserId` (SHA-256 of the owner's ML-DSA-65 public key).
    pub user_id: String,
    /// Human-readable owner name, e.g. "David Irvine".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_name: Option<String>,
}

impl OwnerProfile {
    /// Record an owner for the install that keeps its user key at `key_path`.
    #[must_use]
    pub fn path_for_key(key_path: &Path) -> PathBuf {
        key_path.with_file_name(OWNER_PROFILE_FILE)
    }

    /// Persist next to the user key atomically (temp file, fsync, rename,
    /// and Unix parent-directory fsync).
    ///
    /// # Errors
    /// Returns the underlying IO error if the record cannot be written.
    pub async fn save_to(&self, path: &Path) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::other(format!("serialize owner profile: {e}")))?;
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || crate::secret_file::write_secret_file(&path, &bytes))
            .await
            .map_err(std::io::Error::other)?
    }

    /// Load the owner record, if one exists.
    ///
    /// # Errors
    /// Returns the underlying IO/parse error. A missing file is `Ok(None)`;
    /// a corrupt file is surfaced loudly.
    pub async fn load_from(path: &Path) -> std::io::Result<Option<Self>> {
        match tokio::fs::read(path).await {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| std::io::Error::other(format!("parse owner profile: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn owner_profile_round_trips_and_rejects_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("user.key");
        let path = OwnerProfile::path_for_key(&key_path);
        assert_eq!(path, dir.path().join(OWNER_PROFILE_FILE));
        assert!(OwnerProfile::load_from(&path).await.unwrap().is_none());

        let owner = OwnerProfile {
            user_id: "ab".repeat(32),
            human_name: Some("David Irvine".to_string()),
        };
        owner.save_to(&path).await.unwrap();
        assert_eq!(OwnerProfile::load_from(&path).await.unwrap(), Some(owner));

        tokio::fs::write(&path, b"{ not json").await.unwrap();
        assert!(OwnerProfile::load_from(&path).await.is_err());
    }
}
