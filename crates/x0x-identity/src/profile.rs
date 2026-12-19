//! Permissive owner-profile persistence over plain `tokio::fs`.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::AsyncWriteExt as _;

/// File name of the owner record, sibling of the `user.key` it describes.
pub const OWNER_PROFILE_FILE: &str = "owner.json";

/// `owner.json` `key_source` tag for a v1 24-word recovery phrase owner key.
pub const KEY_SOURCE_PHRASE_V1: &str = "phrase-v1";
/// `owner.json` `key_source` tag for a randomly generated owner key.
pub const KEY_SOURCE_RANDOM: &str = "random";
/// `owner.json` `key_source` tag for a raw 32-byte seed owner key.
pub const KEY_SOURCE_SEED: &str = "seed";

/// How an owner key was created or installed on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Random,
    Seed,
    NewPhrase,
    RecoverPhrase,
}

impl KeySource {
    /// Local `owner.json` `key_source` string tag.
    #[must_use]
    pub const fn owner_profile_tag(self) -> &'static str {
        match self {
            Self::Random => KEY_SOURCE_RANDOM,
            Self::Seed => KEY_SOURCE_SEED,
            Self::NewPhrase | Self::RecoverPhrase => KEY_SOURCE_PHRASE_V1,
        }
    }
}

/// The single owner recorded for an install (ADR-0036).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerProfile {
    /// Hex-encoded `UserId` (SHA-256 of the owner's ML-DSA-65 public key).
    pub user_id: String,
    /// Human-readable owner name, e.g. "David Irvine".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_name: Option<String>,
    /// Local provenance tag (`"phrase-v1"`, `"random"`, `"seed"`). Absent means `"unknown"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_source: Option<String>,
}

impl OwnerProfile {
    /// Map an `owner.json` `key_source` field to `"yes" | "no" | "unknown"`.
    #[must_use]
    pub fn recoverable_from_phrase(key_source: Option<&str>) -> &'static str {
        match key_source {
            Some(KEY_SOURCE_PHRASE_V1) => "yes",
            Some(KEY_SOURCE_RANDOM | KEY_SOURCE_SEED) => "no",
            _ => "unknown",
        }
    }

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
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(dir).await?;
        }
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::other(format!("serialize owner profile: {e}")))?;
        write_atomically(path, &bytes).await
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

async fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "profile path has no file name",
        )
    })?;
    let tmp = dir.join(format!(
        ".{}.{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let written = async {
        let mut file = tokio::fs::File::create(&tmp).await?;
        file.write_all(bytes).await?;
        file.sync_all().await?;
        tokio::fs::rename(&tmp, path).await
    }
    .await;
    if let Err(e) = written {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }
    #[cfg(unix)]
    tokio::fs::File::open(dir).await?.sync_all().await?;
    Ok(())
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
            key_source: Some(KEY_SOURCE_PHRASE_V1.to_string()),
        };
        owner.save_to(&path).await.unwrap();
        assert_eq!(OwnerProfile::load_from(&path).await.unwrap(), Some(owner));

        // Legacy owner.json without key_source must still deserialize with key_source = None.
        let legacy = serde_json::json!({ "user_id": "cd".repeat(32) });
        tokio::fs::write(&path, serde_json::to_vec(&legacy).unwrap())
            .await
            .unwrap();
        let loaded_legacy = OwnerProfile::load_from(&path).await.unwrap().unwrap();
        assert_eq!(loaded_legacy.key_source, None);
        assert_eq!(
            OwnerProfile::recoverable_from_phrase(loaded_legacy.key_source.as_deref()),
            "unknown"
        );
        assert_eq!(
            OwnerProfile::recoverable_from_phrase(Some(KEY_SOURCE_PHRASE_V1)),
            "yes"
        );
        assert_eq!(
            OwnerProfile::recoverable_from_phrase(Some(KEY_SOURCE_RANDOM)),
            "no"
        );
        assert_eq!(
            OwnerProfile::recoverable_from_phrase(Some(KEY_SOURCE_SEED)),
            "no"
        );

        tokio::fs::write(&path, b"{ not json").await.unwrap();
        assert!(OwnerProfile::load_from(&path).await.is_err());
    }
}
