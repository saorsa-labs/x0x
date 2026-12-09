use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Supported schema version for [`ModelCatalogue`].
pub const MODEL_CATALOGUE_SCHEMA: u32 = 1;

/// Supported schema version for [`ModelsLock`].
pub const MODELS_LOCK_SCHEMA: u32 = 1;

const MAX_MODEL_ID_LEN: usize = 64;
const MAX_MODEL_FILE_LEN: usize = 255;
const REVISION_HEX_LEN: usize = 40;
const SHA256_HEX_LEN: usize = 64;

/// Machine memory tier used to select a default local model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MemoryTier {
    /// 16 GB unified memory or equivalent.
    #[serde(rename = "16gb")]
    Gb16,
    /// 32 GB unified memory or equivalent.
    #[serde(rename = "32gb")]
    Gb32,
    /// 64 GB unified memory or equivalent.
    #[serde(rename = "64gb")]
    Gb64,
    /// Always-on low-footprint helper tier.
    #[serde(rename = "helper")]
    Helper,
}

impl MemoryTier {
    /// Canonical serde / CLI label for this tier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gb16 => "16gb",
            Self::Gb32 => "32gb",
            Self::Gb64 => "64gb",
            Self::Helper => "helper",
        }
    }
}

impl fmt::Display for MemoryTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validation failure for a [`ModelCatalogue`] or [`ModelsLock`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogueError {
    /// Schema version is unsupported.
    #[error("unsupported schema version: expected {expected}, got {actual}")]
    UnsupportedSchema {
        /// Expected schema version.
        expected: u32,
        /// Schema version found in the document.
        actual: u32,
    },
    /// Catalogue contains no model entries.
    #[error("model catalogue must contain at least one entry")]
    EmptyEntries,
    /// Two entries share the same model id.
    #[error("duplicate model id: {0}")]
    DuplicateId(String),
    /// Model id violates `[a-z0-9][a-z0-9._-]{0,63}`.
    #[error("invalid model id {0:?}: must match [a-z0-9][a-z0-9._-]{{0,63}}")]
    InvalidId(String),
    /// Revision is not 40 lowercase hex characters.
    #[error("invalid revision {0:?}: must be 40 lowercase hexadecimal characters")]
    InvalidRevision(String),
    /// SHA-256 digest is not 64 lowercase hex characters.
    #[error("invalid sha256 {0:?}: must be 64 lowercase hexadecimal characters")]
    InvalidSha256(String),
    /// Model size is zero.
    #[error("invalid size_bytes for model {id:?}: must be greater than zero")]
    ZeroSize {
        /// Model id whose size was zero.
        id: String,
    },
    /// Repository does not match `owner/name` of `[A-Za-z0-9._-]`.
    #[error("invalid repo {0:?}: must be owner/name using [A-Za-z0-9._-]")]
    InvalidRepo(String),
    /// File path is empty, over 255 bytes, absolute, contains `:`, `\`, control characters,
    /// empty/`.`/`..` segments, or is not `.gguf`.
    #[error(
        "invalid file path {0:?}: must be a relative .gguf path <= 255 bytes without ':', '\\\\', control chars, or empty/'.'/'..' segments"
    )]
    InvalidFile(String),
    /// Licence string is empty or blank.
    #[error("empty licence for model {id:?}")]
    EmptyLicence {
        /// Model id whose licence was empty.
        id: String,
    },
}

/// One pinned model entry in a signed [`ModelCatalogue`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueEntry {
    /// Stable local identifier matching `[a-z0-9][a-z0-9._-]{0,63}`.
    pub id: String,
    /// Recommended memory tier.
    pub tier: MemoryTier,
    /// Upstream `owner/name` repository.
    pub repo: String,
    /// Pinned 40-character lowercase hex git revision.
    pub revision: String,
    /// Relative path to the `.gguf` artifact inside the repository.
    pub file: String,
    /// Exact artifact size in bytes.
    pub size_bytes: u64,
    /// Exact 64-character lowercase hex SHA-256 digest of the artifact.
    pub sha256: String,
    /// SPDX licence identifier or licence name.
    pub licence: String,
    /// Upstream base model identifier.
    pub base_model: String,
}

impl CatalogueEntry {
    /// Returns `true` only for exact `Apache-2.0` or `MIT` SPDX identifiers.
    #[must_use]
    pub fn shareable_by_default(&self) -> bool {
        is_shareable_licence(&self.licence)
    }

    /// Validate all pinned fields of this catalogue entry.
    pub fn validate(&self) -> Result<(), CatalogueError> {
        validate_model_fields(
            &self.id,
            &self.repo,
            &self.revision,
            &self.file,
            self.size_bytes,
            &self.sha256,
            &self.licence,
        )
    }
}

/// Signed model catalogue describing recommended pinned models.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCatalogue {
    /// Schema version (must be `1`).
    pub schema: u32,
    /// Unix timestamp (seconds) when the catalogue was issued.
    pub issued_at: u64,
    /// Pinned catalogue entries.
    pub entries: Vec<CatalogueEntry>,
}

impl ModelCatalogue {
    /// Fail-closed validation of schema, uniqueness, and every entry.
    pub fn validate(&self) -> Result<(), CatalogueError> {
        if self.schema != MODEL_CATALOGUE_SCHEMA {
            return Err(CatalogueError::UnsupportedSchema {
                expected: MODEL_CATALOGUE_SCHEMA,
                actual: self.schema,
            });
        }
        if self.entries.is_empty() {
            return Err(CatalogueError::EmptyEntries);
        }
        let mut seen_ids = BTreeSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !seen_ids.insert(entry.id.as_str()) {
                return Err(CatalogueError::DuplicateId(entry.id.clone()));
            }
        }
        Ok(())
    }
}

/// One locally locked model entry persisted in `models.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedModel {
    /// Stable local identifier matching `[a-z0-9][a-z0-9._-]{0,63}`.
    pub id: String,
    /// Exact 64-character lowercase hex SHA-256 digest of the artifact.
    pub sha256: String,
    /// Exact artifact size in bytes.
    pub size_bytes: u64,
    /// Relative path to the `.gguf` artifact.
    pub file: String,
    /// SPDX licence identifier or licence name.
    pub licence: String,
    /// Upstream `owner/name` repository.
    pub repo: String,
    /// Pinned 40-character lowercase hex git revision.
    pub revision: String,
}

impl LockedModel {
    /// Returns `true` only for exact `Apache-2.0` or `MIT` SPDX identifiers.
    #[must_use]
    pub fn shareable_by_default(&self) -> bool {
        is_shareable_licence(&self.licence)
    }

    /// Validate all pinned fields of this locked model record.
    pub fn validate(&self) -> Result<(), CatalogueError> {
        validate_model_fields(
            &self.id,
            &self.repo,
            &self.revision,
            &self.file,
            self.size_bytes,
            &self.sha256,
            &self.licence,
        )
    }
}

/// Local fail-closed lockfile of installed models (`models.lock`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelsLock {
    /// Schema version (must be `1`).
    pub schema: u32,
    /// Locally locked models.
    pub models: Vec<LockedModel>,
}

impl ModelsLock {
    /// Construct an empty schema-v1 lockfile.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            schema: MODELS_LOCK_SCHEMA,
            models: Vec::new(),
        }
    }

    /// Look up a locked model by its `id`.
    #[must_use]
    pub fn entry(&self, id: &str) -> Option<&LockedModel> {
        self.models.iter().find(|model| model.id == id)
    }

    /// Fail-closed validation of schema, uniqueness, and every locked model.
    pub fn validate(&self) -> Result<(), CatalogueError> {
        if self.schema != MODELS_LOCK_SCHEMA {
            return Err(CatalogueError::UnsupportedSchema {
                expected: MODELS_LOCK_SCHEMA,
                actual: self.schema,
            });
        }
        let mut seen_ids = BTreeSet::new();
        for model in &self.models {
            model.validate()?;
            if !seen_ids.insert(model.id.as_str()) {
                return Err(CatalogueError::DuplicateId(model.id.clone()));
            }
        }
        Ok(())
    }
}

impl Default for ModelsLock {
    fn default() -> Self {
        Self::empty()
    }
}

fn is_shareable_licence(licence: &str) -> bool {
    matches!(licence, "Apache-2.0" | "MIT")
}

fn validate_model_fields(
    id: &str,
    repo: &str,
    revision: &str,
    file: &str,
    size_bytes: u64,
    sha256: &str,
    licence: &str,
) -> Result<(), CatalogueError> {
    validate_id(id)?;
    validate_repo(repo)?;
    validate_lower_hex(revision, REVISION_HEX_LEN)
        .map_err(|()| CatalogueError::InvalidRevision(revision.to_string()))?;
    validate_file(file)?;
    if size_bytes == 0 {
        return Err(CatalogueError::ZeroSize { id: id.to_string() });
    }
    validate_lower_hex(sha256, SHA256_HEX_LEN)
        .map_err(|()| CatalogueError::InvalidSha256(sha256.to_string()))?;
    if licence.trim().is_empty() {
        return Err(CatalogueError::EmptyLicence { id: id.to_string() });
    }
    Ok(())
}

fn validate_id(id: &str) -> Result<(), CatalogueError> {
    let Some(&first) = id.as_bytes().first() else {
        return Err(CatalogueError::InvalidId(id.to_string()));
    };
    if id.len() > MAX_MODEL_ID_LEN
        || !(first.is_ascii_lowercase() || first.is_ascii_digit())
        || id.bytes().all(|b| b == b'.')
        || !id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(CatalogueError::InvalidId(id.to_string()));
    }
    Ok(())
}

fn validate_lower_hex(value: &str, expected_len: usize) -> Result<(), ()> {
    if value.len() == expected_len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(())
    }
}

fn validate_repo(repo: &str) -> Result<(), CatalogueError> {
    let Some((owner, name)) = repo.split_once('/') else {
        return Err(CatalogueError::InvalidRepo(repo.to_string()));
    };
    if name.contains('/') || !is_repo_segment(owner) || !is_repo_segment(name) {
        return Err(CatalogueError::InvalidRepo(repo.to_string()));
    }
    Ok(())
}

fn is_repo_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(crate) fn validate_file(file: &str) -> Result<(), CatalogueError> {
    if file.is_empty()
        || file.len() > MAX_MODEL_FILE_LEN
        || file.starts_with('/')
        || Path::new(file).is_absolute()
        || file.contains("..")
        || file.contains('\\')
        || file.contains(':')
        || file.chars().any(char::is_control)
        || file
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || !file.ends_with(".gguf")
        || file == ".gguf"
        || file.ends_with("/.gguf")
    {
        return Err(CatalogueError::InvalidFile(file.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry() -> CatalogueEntry {
        CatalogueEntry {
            id: "qwen3.5-9b-q4_k_m".to_string(),
            tier: MemoryTier::Gb16,
            repo: "unsloth/Qwen3.5-9B-GGUF".to_string(),
            revision: "3885219b6810b007914f3a7950a8d1b469d598a5".to_string(),
            file: "Qwen3.5-9B-Q4_K_M.gguf".to_string(),
            size_bytes: 5_680_522_464,
            sha256: "03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8".to_string(),
            licence: "Apache-2.0".to_string(),
            base_model: "Qwen/Qwen3.5-9B".to_string(),
        }
    }

    fn sample_catalogue() -> ModelCatalogue {
        ModelCatalogue {
            schema: MODEL_CATALOGUE_SCHEMA,
            issued_at: 1_796_774_400,
            entries: vec![sample_entry()],
        }
    }

    fn sample_locked_model() -> LockedModel {
        let entry = sample_entry();
        LockedModel {
            id: entry.id,
            sha256: entry.sha256,
            size_bytes: entry.size_bytes,
            file: entry.file,
            licence: entry.licence,
            repo: entry.repo,
            revision: entry.revision,
        }
    }

    #[test]
    fn memory_tier_serde_names() {
        let cases = [
            (MemoryTier::Gb16, "\"16gb\""),
            (MemoryTier::Gb32, "\"32gb\""),
            (MemoryTier::Gb64, "\"64gb\""),
            (MemoryTier::Helper, "\"helper\""),
        ];
        for (tier, expected) in cases {
            assert_eq!(serde_json::to_string(&tier).unwrap(), expected);
            assert_eq!(serde_json::from_str::<MemoryTier>(expected).unwrap(), tier);
        }
        assert!(serde_json::from_str::<MemoryTier>("\"Gb16\"").is_err());
    }

    #[test]
    fn shareable_by_default_only_apache_and_mit() {
        let mut entry = sample_entry();
        entry.licence = "Apache-2.0".to_string();
        assert!(entry.shareable_by_default());

        entry.licence = "MIT".to_string();
        assert!(entry.shareable_by_default());

        for non_default in [
            "apache-2.0",
            "mit",
            "Apache-2.0 OR MIT",
            "Gemma",
            "LFM-1.0",
            "BSD-3-Clause",
            "GPL-3.0-only",
        ] {
            entry.licence = non_default.to_string();
            assert!(
                !entry.shareable_by_default(),
                "expected {non_default:?} not to be shareable by default"
            );
        }
    }

    #[test]
    fn valid_catalogue_and_subdir_file_pass() {
        let mut cat = sample_catalogue();
        assert!(cat.validate().is_ok());

        cat.entries[0].file = "UD-Q4_K_M/model-00001-of-00002.gguf".to_string();
        assert!(cat.validate().is_ok());
    }

    #[test]
    fn catalogue_rejects_bad_schema_empty_entries_and_duplicate_id() {
        let mut wrong_schema = sample_catalogue();
        wrong_schema.schema = 2;
        assert!(matches!(
            wrong_schema.validate(),
            Err(CatalogueError::UnsupportedSchema {
                expected: 1,
                actual: 2
            })
        ));

        let mut empty = sample_catalogue();
        empty.entries.clear();
        assert!(matches!(
            empty.validate(),
            Err(CatalogueError::EmptyEntries)
        ));

        let mut dup = sample_catalogue();
        dup.entries.push(sample_entry());
        assert!(matches!(
            dup.validate(),
            Err(CatalogueError::DuplicateId(id)) if id == "qwen3.5-9b-q4_k_m"
        ));
    }

    #[test]
    fn catalogue_rejects_invalid_ids() {
        let max_len_id = "a".repeat(64);
        let mut ok_cat = sample_catalogue();
        ok_cat.entries[0].id = max_len_id;
        assert!(ok_cat.validate().is_ok());

        ok_cat.entries[0].id = "0model.v1_a-b".to_string();
        assert!(ok_cat.validate().is_ok());

        for bad in [
            "".to_string(),
            "a".repeat(65),
            ".".to_string(),
            "..".to_string(),
            "...".to_string(),
            ".hidden".to_string(),
            "-leading-dash".to_string(),
            "_leading-underscore".to_string(),
            "Uppercase".to_string(),
            "has space".to_string(),
            "slash/id".to_string(),
            "bang!".to_string(),
        ] {
            let mut cat = sample_catalogue();
            cat.entries[0].id = bad.clone();
            assert!(
                matches!(cat.validate(), Err(CatalogueError::InvalidId(_))),
                "expected id {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn catalogue_rejects_invalid_revision_and_sha256() {
        for bad_rev in [
            "3885219b6810b007914f3a7950a8d1b469d598a",
            "3885219b6810b007914f3a7950a8d1b469d598a50",
            "3885219B6810b007914f3a7950a8d1b469d598a5",
            "3885219g6810b007914f3a7950a8d1b469d598a5",
        ] {
            let mut cat = sample_catalogue();
            cat.entries[0].revision = bad_rev.to_string();
            assert!(matches!(
                cat.validate(),
                Err(CatalogueError::InvalidRevision(_))
            ));
        }

        for bad_sha in [
            "03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e",
            "03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e80",
            "03B74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8",
            "03z74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8",
        ] {
            let mut cat = sample_catalogue();
            cat.entries[0].sha256 = bad_sha.to_string();
            assert!(matches!(
                cat.validate(),
                Err(CatalogueError::InvalidSha256(_))
            ));
        }
    }

    #[test]
    fn catalogue_rejects_zero_size_bad_repo_bad_file_and_empty_licence() {
        let mut zero = sample_catalogue();
        zero.entries[0].size_bytes = 0;
        assert!(matches!(
            zero.validate(),
            Err(CatalogueError::ZeroSize { .. })
        ));

        for bad_repo in [
            "",
            "noslash",
            "a/b/c",
            "/name",
            "owner/",
            "owner/na me",
            "../name",
            "owner/..",
            "owner/name?rev=1",
        ] {
            let mut cat = sample_catalogue();
            cat.entries[0].repo = bad_repo.to_string();
            assert!(
                matches!(cat.validate(), Err(CatalogueError::InvalidRepo(_))),
                "expected {bad_repo:?} to be rejected"
            );
        }

        let max_len_file = format!("{}.gguf", "a".repeat(250));
        assert_eq!(max_len_file.len(), 255);
        let mut ok_file_cat = sample_catalogue();
        ok_file_cat.entries[0].file = max_len_file;
        assert!(ok_file_cat.validate().is_ok());

        let over_len_file = format!("{}.gguf", "a".repeat(251));
        assert_eq!(over_len_file.len(), 256);

        let bad_files = [
            "".to_string(),
            "/etc/model.gguf".to_string(),
            "../model.gguf".to_string(),
            "a/../model.gguf".to_string(),
            "foo..bar.gguf".to_string(),
            "dir\\model.gguf".to_string(),
            "model\0.gguf".to_string(),
            "model\n.gguf".to_string(),
            "model\t.gguf".to_string(),
            "model\x1f.gguf".to_string(),
            "C:evil.gguf".to_string(),
            "sub/a:b.gguf".to_string(),
            "./model.gguf".to_string(),
            "a/./model.gguf".to_string(),
            "a//model.gguf".to_string(),
            over_len_file,
            "model.bin".to_string(),
            "model.GGUF".to_string(),
            ".gguf".to_string(),
            "sub/.gguf".to_string(),
        ];
        for bad_file in bad_files {
            let mut cat = sample_catalogue();
            cat.entries[0].file = bad_file.clone();
            assert!(
                matches!(cat.validate(), Err(CatalogueError::InvalidFile(_))),
                "expected {bad_file:?} to be rejected"
            );
        }

        for bad_licence in ["", "   "] {
            let mut cat = sample_catalogue();
            cat.entries[0].licence = bad_licence.to_string();
            assert!(matches!(
                cat.validate(),
                Err(CatalogueError::EmptyLicence { .. })
            ));
        }
    }

    #[test]
    fn models_lock_validation_and_lookup() {
        let empty = ModelsLock::empty();
        assert!(empty.validate().is_ok());
        assert!(empty.entry("missing").is_none());

        let lock = ModelsLock {
            schema: MODELS_LOCK_SCHEMA,
            models: vec![sample_locked_model()],
        };
        assert!(lock.validate().is_ok());
        assert_eq!(
            lock.entry("qwen3.5-9b-q4_k_m"),
            Some(&sample_locked_model())
        );
        assert!(lock.entry("other").is_none());

        let mut bad_schema = lock.clone();
        bad_schema.schema = 0;
        assert!(matches!(
            bad_schema.validate(),
            Err(CatalogueError::UnsupportedSchema { .. })
        ));

        let mut dup = lock.clone();
        dup.models.push(sample_locked_model());
        assert!(matches!(
            dup.validate(),
            Err(CatalogueError::DuplicateId(_))
        ));

        let mut bad_file = lock;
        bad_file.models[0].file = "../escape.gguf".to_string();
        assert!(matches!(
            bad_file.validate(),
            Err(CatalogueError::InvalidFile(_))
        ));
    }

    #[test]
    fn serde_denies_unknown_fields() {
        let cat_json = serde_json::json!({
            "schema": 1,
            "issued_at": 1796774400u64,
            "entries": [],
            "extra": true
        });
        assert!(serde_json::from_value::<ModelCatalogue>(cat_json).is_err());

        let entry_json = serde_json::json!({
            "id": "qwen3.5-9b-q4_k_m",
            "tier": "16gb",
            "repo": "unsloth/Qwen3.5-9B-GGUF",
            "revision": "3885219b6810b007914f3a7950a8d1b469d598a5",
            "file": "Qwen3.5-9B-Q4_K_M.gguf",
            "size_bytes": 5680522464u64,
            "sha256": "03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8",
            "licence": "Apache-2.0",
            "base_model": "Qwen/Qwen3.5-9B",
            "extra": 1
        });
        assert!(serde_json::from_value::<CatalogueEntry>(entry_json).is_err());

        let lock_json = serde_json::json!({
            "schema": 1,
            "models": [],
            "extra": true
        });
        assert!(serde_json::from_value::<ModelsLock>(lock_json).is_err());

        let locked_json = serde_json::json!({
            "id": "qwen3.5-9b-q4_k_m",
            "sha256": "03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8",
            "size_bytes": 5680522464u64,
            "file": "Qwen3.5-9B-Q4_K_M.gguf",
            "licence": "Apache-2.0",
            "repo": "unsloth/Qwen3.5-9B-GGUF",
            "revision": "3885219b6810b007914f3a7950a8d1b469d598a5",
            "extra": 1
        });
        assert!(serde_json::from_value::<LockedModel>(locked_json).is_err());
    }
}
