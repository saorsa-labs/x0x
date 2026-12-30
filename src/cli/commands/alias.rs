//! Local-only contact aliases (`agent@owner` or bare alias -> agent id + optional harness id).
//!
//! Stored strictly locally under `<data_dir>/aliases.json` (mode `0600`, written
//! atomically). Resolution never performs network lookups and never changes trust,
//! grant, or wire semantics.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::cli::OutputFormat;

/// Local alias file stored under the x0x data directory.
pub const ALIASES_FILE: &str = "aliases.json";

/// Current schema version for `aliases.json`.
pub const ALIASES_SCHEMA_VERSION: u32 = 1;

const MAX_ALIAS_LEN: usize = 128;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Target stored for one local alias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasTarget {
    /// 64-hex lowercase daemon agent id.
    pub agent_id: String,
    /// Optional 64-hex lowercase harness sub-agent id hosted on `agent_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_id: Option<String>,
}

/// On-disk local alias table (`<data_dir>/aliases.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasStore {
    pub version: u32,
    #[serde(default)]
    pub aliases: BTreeMap<String, AliasTarget>,
}

impl Default for AliasStore {
    fn default() -> Self {
        Self {
            version: ALIASES_SCHEMA_VERSION,
            aliases: BTreeMap::new(),
        }
    }
}

/// Path to `aliases.json` under `data_dir`.
#[must_use]
pub fn aliases_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ALIASES_FILE)
}

/// Return `true` when `s` is a 64-character ASCII hex id.
#[must_use]
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate a 64-hex id and return its lowercase canonical string.
pub fn validate_hex64_id(field: &str, value: &str) -> Result<String> {
    if !is_hex64(value) {
        bail!("{field} must be a 64-character hex id (got {value:?})");
    }
    Ok(value.to_ascii_lowercase())
}

/// Validate alias syntax: lowercase ASCII letters, digits, `-`, `_`, `.`,
/// and at most one `@`. Rejects 64-hex ids, leading `-`, `.` / `..`, and empty parts.
pub fn validate_alias(alias: &str) -> Result<()> {
    if alias.is_empty() || alias.len() > MAX_ALIAS_LEN {
        bail!("invalid alias {alias:?}: must be 1..={MAX_ALIAS_LEN} characters");
    }
    if is_hex64(alias) {
        bail!("invalid alias {alias:?}: cannot be a 64-hex id");
    }
    if !alias.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.' | b'@')
    }) {
        bail!(
            "invalid alias {alias:?}: use lowercase letters, digits, '-', '_', '.', and at most one '@'"
        );
    }
    let at_count = alias.bytes().filter(|&b| b == b'@').count();
    if at_count > 1 {
        bail!("invalid alias {alias:?}: may contain at most one '@'");
    }
    if let Some((left, right)) = alias.split_once('@') {
        validate_alias_part(alias, "agent", left)?;
        validate_alias_part(alias, "owner", right)?;
    } else {
        validate_alias_part(alias, "alias", alias)?;
    }
    Ok(())
}

fn validate_alias_part(full: &str, label: &str, part: &str) -> Result<()> {
    if part.is_empty() {
        bail!("invalid alias {full:?}: {label} part cannot be empty");
    }
    if part.starts_with('-') || matches!(part, "." | "..") {
        bail!("invalid alias {full:?}: {label} part cannot start with '-' or be '.' or '..'");
    }
    Ok(())
}

/// Flush the parent directory entry after a rename. Windows has no directory
/// fsync, so this does nothing there.
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

impl AliasStore {
    /// Load `<data_dir>/aliases.json`. Returns an empty store if the file does not exist.
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = aliases_path(data_dir);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
        };
        if !meta.file_type().is_file() {
            bail!(
                "refusing to read {}: not a regular file (symlink or special file)",
                path.display()
            );
        }
        let raw =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let store: Self =
            serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))?;
        if store.version != 0 && store.version != ALIASES_SCHEMA_VERSION {
            bail!(
                "unsupported aliases schema version {} in {} (expected {ALIASES_SCHEMA_VERSION})",
                store.version,
                path.display()
            );
        }
        Ok(store)
    }

    /// Atomically write `<data_dir>/aliases.json` with mode `0600` on Unix.
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        if !data_dir.exists() {
            std::fs::create_dir_all(data_dir)
                .with_context(|| format!("create {}", data_dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        let target = aliases_path(data_dir);
        if let Ok(meta) = std::fs::symlink_metadata(&target) {
            if !meta.file_type().is_file() {
                bail!(
                    "refusing to overwrite {}: not a regular file (symlink or special file)",
                    target.display()
                );
            }
        }

        let mut bytes = serde_json::to_vec_pretty(self).context("serialize aliases")?;
        bytes.push(b'\n');

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = data_dir.join(format!(".{ALIASES_FILE}.{}.{seq}.tmp", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .with_context(|| format!("create temp file {}", tmp.display()))?;
        let write_res = (|| -> Result<()> {
            file.write_all(&bytes)
                .with_context(|| format!("write {}", tmp.display()))?;
            file.sync_all()
                .with_context(|| format!("fsync {}", tmp.display()))?;
            drop(file);
            std::fs::rename(&tmp, &target)
                .with_context(|| format!("rename {} -> {}", tmp.display(), target.display()))?;
            sync_parent_dir(&target)
                .with_context(|| format!("fsync parent dir of {}", target.display()))?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        write_res
    }

    /// Look up an alias target by exact alias name.
    #[must_use]
    pub fn get(&self, alias: &str) -> Option<&AliasTarget> {
        self.aliases.get(alias)
    }

    /// Add a validated alias entry, rejecting collisions with existing entries.
    pub fn add(
        &mut self,
        alias: &str,
        agent_id: &str,
        harness_id: Option<&str>,
    ) -> Result<AliasTarget> {
        validate_alias(alias)?;
        let normalized_agent = validate_hex64_id("agent_id", agent_id)?;
        let normalized_harness = harness_id
            .map(|h| validate_hex64_id("harness_id", h))
            .transpose()?;
        if self.aliases.contains_key(alias) {
            bail!(
                "local alias {alias:?} already exists (run `x0x alias remove {alias}` first to replace it)"
            );
        }
        let target = AliasTarget {
            agent_id: normalized_agent,
            harness_id: normalized_harness,
        };
        self.version = ALIASES_SCHEMA_VERSION;
        self.aliases.insert(alias.to_string(), target.clone());
        Ok(target)
    }

    /// Remove an alias entry, returning an error if it does not exist.
    pub fn remove(&mut self, alias: &str) -> Result<AliasTarget> {
        self.aliases.remove(alias).ok_or_else(|| {
            anyhow::anyhow!(
                "unknown local alias {alias:?} (run `x0x alias list` to view local aliases)"
            )
        })
    }
}

/// Resolve a non-64-hex target against `<data_dir>/aliases.json`.
///
/// Returns `(resolved_agent_id, was_resolved_from_alias)`. 64-hex targets bypass
/// disk I/O completely and return `(target, false)`.
pub fn resolve_agent_target_in(data_dir: Option<&Path>, target: &str) -> Result<(String, bool)> {
    if is_hex64(target) {
        return Ok((target.to_string(), false));
    }
    if let Some(dir) = data_dir {
        let store = AliasStore::load(dir)?;
        if let Some(entry) = store.get(target) {
            return Ok((entry.agent_id.clone(), true));
        }
    }
    Ok((target.to_string(), false))
}

/// Resolve an optional `--to-rider` target against `<data_dir>/aliases.json`.
///
/// When `target` matches a local alias that carries a `harness_id`, returns that
/// `harness_id`. Otherwise returns `target` unchanged.
pub fn resolve_rider_target_in(data_dir: Option<&Path>, target: &str) -> Result<String> {
    if is_hex64(target) {
        return Ok(target.to_string());
    }
    if let Some(dir) = data_dir {
        let store = AliasStore::load(dir)?;
        if let Some(entry) = store.get(target) {
            if let Some(harness_id) = &entry.harness_id {
                return Ok(harness_id.clone());
            }
        }
    }
    Ok(target.to_string())
}

/// Hint appended to errors when an unknown non-hex target was passed.
#[must_use]
pub fn unknown_target_alias_hint(target: &str) -> String {
    format!(
        "hint: {target:?} is not a 64-hex id or a local alias; run `x0x alias list` to view local aliases"
    )
}

/// `x0x alias add <alias> <agent-id> [--harness-id <sub-agent-id>]` against `data_dir`.
pub fn add_in(
    data_dir: &Path,
    alias: &str,
    agent_id: &str,
    harness_id: Option<&str>,
    format: OutputFormat,
) -> Result<()> {
    let mut store = AliasStore::load(data_dir)?;
    let target = store.add(alias, agent_id, harness_id)?;
    store.save(data_dir)?;
    match format {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "alias": alias,
                    "agent_id": target.agent_id,
                    "harness_id": target.harness_id,
                    "path": aliases_path(data_dir).display().to_string(),
                }))?
            );
        }
        OutputFormat::Text => match &target.harness_id {
            Some(sub) => println!("Added alias {alias} -> {} (harness {sub})", target.agent_id),
            None => println!("Added alias {alias} -> {}", target.agent_id),
        },
    }
    Ok(())
}

/// `x0x alias list [--json]` against `data_dir`.
pub fn list_in(data_dir: &Path, format: OutputFormat) -> Result<()> {
    let store = AliasStore::load(data_dir)?;
    match format {
        OutputFormat::Json => {
            let entries: Vec<serde_json::Value> = store
                .aliases
                .iter()
                .map(|(alias, target)| {
                    serde_json::json!({
                        "alias": alias,
                        "agent_id": target.agent_id,
                        "harness_id": target.harness_id,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "aliases": entries,
                    "path": aliases_path(data_dir).display().to_string(),
                }))?
            );
        }
        OutputFormat::Text => {
            if store.aliases.is_empty() {
                println!("No local aliases configured.");
                println!("Add one with: x0x alias add <alias> <agent-id> [--harness-id <sub-id>]");
                return Ok(());
            }
            for (alias, target) in &store.aliases {
                match &target.harness_id {
                    Some(sub) => println!("{alias}  {}  harness={sub}", target.agent_id),
                    None => println!("{alias}  {}", target.agent_id),
                }
            }
        }
    }
    Ok(())
}

/// `x0x alias remove <alias>` against `data_dir`.
pub fn remove_in(data_dir: &Path, alias: &str, format: OutputFormat) -> Result<()> {
    let mut store = AliasStore::load(data_dir)?;
    let removed = store.remove(alias)?;
    store.save(data_dir)?;
    match format {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "removed": alias,
                    "agent_id": removed.agent_id,
                    "harness_id": removed.harness_id,
                }))?
            );
        }
        OutputFormat::Text => {
            println!("Removed alias {alias} (was {})", removed.agent_id);
        }
    }
    Ok(())
}

/// `x0x alias add <alias> <agent-id> [--harness-id <sub-agent-id>]`.
pub fn add(
    data_dir_override: Option<&Path>,
    instance: Option<&str>,
    alias: &str,
    agent_id: &str,
    harness_id: Option<&str>,
    format: OutputFormat,
) -> Result<()> {
    let data_dir = x0x_client::rider::resolve_data_dir_with(data_dir_override, instance)?;
    add_in(&data_dir, alias, agent_id, harness_id, format)
}

/// `x0x alias list [--json]`.
pub fn list(
    data_dir_override: Option<&Path>,
    instance: Option<&str>,
    format: OutputFormat,
) -> Result<()> {
    let data_dir = x0x_client::rider::resolve_data_dir_with(data_dir_override, instance)?;
    list_in(&data_dir, format)
}

/// `x0x alias remove <alias>`.
pub fn remove(
    data_dir_override: Option<&Path>,
    instance: Option<&str>,
    alias: &str,
    format: OutputFormat,
) -> Result<()> {
    let data_dir = x0x_client::rider::resolve_data_dir_with(data_dir_override, instance)?;
    remove_in(&data_dir, alias, format)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_id(b: &str) -> String {
        b.repeat(32)
    }

    #[test]
    fn alias_validation_accepts_valid_and_rejects_invalid_names() {
        for good in ["ben", "klaus@olga", "a.b-c_1@owner-2.dev", "0", "a1@b2"] {
            assert!(validate_alias(good).is_ok(), "expected valid: {good:?}");
        }
        for bad in [
            "",
            "Ben",
            "klaus@Olga",
            "@olga",
            "klaus@",
            "a@b@c",
            "-flag",
            "klaus@-olga",
            ".",
            "..",
            "klaus@.",
            "klaus@..",
            "has space",
            "a/b",
            "a:b",
            &hex_id("ab"),
            &"a".repeat(MAX_ALIAS_LEN + 1),
        ] {
            assert!(validate_alias(bad).is_err(), "expected invalid: {bad:?}");
        }
    }

    #[test]
    fn alias_store_roundtrip_permissions_and_collision_handling() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(AliasStore::load(dir.path())
            .expect("empty load")
            .aliases
            .is_empty());

        let agent = hex_id("AA");
        let sub = hex_id("BB");
        let mut store = AliasStore::default();
        store
            .add("klaus@olga", &agent, Some(&sub))
            .expect("add klaus@olga");
        store.add("ben", &hex_id("cc"), None).expect("add ben");

        // Collision rejected.
        let err = store
            .add("klaus@olga", &hex_id("dd"), None)
            .expect_err("collision must fail");
        assert!(err.to_string().contains("already exists"), "{err}");
        assert!(
            err.to_string().contains("x0x alias remove klaus@olga"),
            "{err}"
        );

        // Invalid targets rejected.
        assert!(store.add("bad1", "not-hex", None).is_err());
        assert!(store.add("bad2", &"aa".repeat(31), None).is_err());
        assert!(store.add("bad3", &agent, Some("short")).is_err());

        store.save(dir.path()).expect("save");
        let path = aliases_path(dir.path());
        assert!(path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "aliases.json must be mode 0600, got {mode:o}");
        }

        let loaded = AliasStore::load(dir.path()).expect("reload");
        assert_eq!(
            loaded.get("klaus@olga"),
            Some(&AliasTarget {
                agent_id: "aa".repeat(32),
                harness_id: Some("bb".repeat(32)),
            })
        );
        assert_eq!(
            loaded.get("ben"),
            Some(&AliasTarget {
                agent_id: "cc".repeat(32),
                harness_id: None,
            })
        );

        // Remove and re-add.
        let mut loaded = loaded;
        loaded.remove("klaus@olga").expect("remove");
        assert!(loaded.remove("klaus@olga").is_err());
        loaded
            .add("klaus@olga", &hex_id("ee"), None)
            .expect("re-add after remove");
        loaded.save(dir.path()).expect("resave");
        assert_eq!(
            AliasStore::load(dir.path())
                .expect("reload")
                .get("klaus@olga")
                .expect("entry")
                .agent_id,
            hex_id("ee")
        );
    }

    #[test]
    fn resolve_helpers_match_aliases_and_preserve_hex_or_unknown() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = AliasStore::default();
        store
            .add("klaus@olga", &hex_id("11"), Some(&hex_id("22")))
            .expect("add");
        store.add("ben", &hex_id("33"), None).expect("add");
        store.save(dir.path()).expect("save");

        let raw_hex = hex_id("99");
        assert_eq!(
            resolve_agent_target_in(Some(dir.path()), &raw_hex).expect("hex"),
            (raw_hex.clone(), false)
        );
        assert_eq!(
            resolve_agent_target_in(Some(dir.path()), "klaus@olga").expect("alias"),
            (hex_id("11"), true)
        );
        assert_eq!(
            resolve_agent_target_in(Some(dir.path()), "missing@peer").expect("missing"),
            ("missing@peer".to_string(), false)
        );
        assert_eq!(
            resolve_rider_target_in(Some(dir.path()), "klaus@olga").expect("rider"),
            hex_id("22")
        );
        assert_eq!(
            resolve_rider_target_in(Some(dir.path()), "ben").expect("no harness"),
            "ben"
        );
        assert!(unknown_target_alias_hint("ghost").contains("x0x alias list"));
    }

    #[test]
    fn alias_commands_add_list_remove_succeed_in_temp_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        add_in(
            dir.path(),
            "klaus@olga",
            &hex_id("aa"),
            Some(&hex_id("bb")),
            OutputFormat::Json,
        )
        .expect("add");
        list_in(dir.path(), OutputFormat::Text).expect("list text");
        list_in(dir.path(), OutputFormat::Json).expect("list json");
        remove_in(dir.path(), "klaus@olga", OutputFormat::Text).expect("remove");
        assert!(AliasStore::load(dir.path())
            .expect("load")
            .aliases
            .is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn alias_store_refuses_symlink_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("real.json");
        std::fs::write(&target, "{}").expect("write");
        std::os::unix::fs::symlink(&target, aliases_path(dir.path())).expect("symlink");
        assert!(AliasStore::load(dir.path()).is_err());
        assert!(AliasStore::default().save(dir.path()).is_err());
    }
}
