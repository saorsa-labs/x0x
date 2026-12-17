//! User identity CLI commands.

use anyhow::{Context, Result};
use std::path::PathBuf;

use x0x_identity::identity::UserKeypair;
use x0x_identity::profile::OwnerProfile;
use x0x_identity::storage::{load_user_keypair_from, save_user_keypair_to};
use x0x_identity::KeyError;

/// Default user identity key path (`<x0x home>/user.key`; the x0x home is
/// `$X0X_HOME` when set, else `~/.x0x` — issue #456).
pub fn default_user_key_path() -> Result<PathBuf> {
    let home = x0x_identity::storage::default_home_dir()
        .context("could not determine default identity directory")?;
    Ok(home.join("user.key"))
}

/// User identity key path of a NAMED daemon instance (issue #456): the
/// `--name` target for `x0x user-id create` mirrors the daemon's instance
/// identity-dir rule (`.x0x-<name>` beside the default x0x home).
pub fn instance_user_key_path(name: &str) -> Result<PathBuf> {
    let dir = x0x_identity::storage::default_instance_dir(name)
        .with_context(|| format!("could not resolve identity directory for instance '{name}'"))?;
    Ok(dir.join("user.key"))
}

/// What `x0x user-id create` prints after it writes a key.
///
/// x0xd reads the owner key only at start-up, so a
/// running daemon keeps answering `409 no owner` until it restarts. The key is
/// also the one file x0x cannot regenerate, so the notice asks for a backup.
/// `instance` is the global `--name` selector, echoed into the commands.
pub fn post_create_notice(
    path: &std::path::Path,
    instance: Option<&str>,
    daemon_running: bool,
) -> String {
    let sel = instance
        .map(|name| format!(" --name {name}"))
        .unwrap_or_default();
    let key = path.display();
    let next = if daemon_running {
        format!(
            "x0xd is running and reads the owner key only at start-up. \
             Restart it to load the key: `x0x{sel} stop`, then `x0x{sel} start`."
        )
    } else {
        format!("x0xd reads the owner key at start-up. The next `x0x{sel} start` loads it.")
    };
    format!(
        "Created user identity keypair at {key}\n\
         Back up {key} now. It is your owner key, and x0x cannot recover it if it is lost.\n\
         {next}"
    )
}

/// Whether a daemon for this instance is listening now, so
/// `user-id create` can say a restart is needed.
pub fn daemon_running(instance: Option<&str>) -> bool {
    daemon_listening(instance)
}

/// Best-effort check that a daemon for this instance is
/// listening on the address in its `api.port` file. A stale file from a
/// crashed daemon fails the connect, so it does not count as running.
fn daemon_listening(name: Option<&str>) -> bool {
    let Ok(port_file) = port_file_path(name) else {
        return false;
    };
    let Ok(addr) = std::fs::read_to_string(&port_file) else {
        return false;
    };
    let Ok(addr) = addr.trim().parse::<std::net::SocketAddr>() else {
        return false;
    };
    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300)).is_ok()
}

pub(crate) fn port_file_path(name: Option<&str>) -> Result<std::path::PathBuf> {
    Ok(crate::server::default_data_dir_for_instance(name).join("api.port"))
}

pub fn resolve_sync_data_dir(
    path: Option<&std::path::Path>,
    name: Option<&str>,
) -> Option<PathBuf> {
    resolve_sync_data_dir_in(
        path,
        name,
        default_user_key_path().ok().as_deref(),
        name.and_then(|instance| instance_user_key_path(instance).ok())
            .as_deref(),
        dirs::config_dir().as_deref(),
        dirs::data_dir().as_deref(),
    )
}

fn resolve_sync_data_dir_in(
    path: Option<&std::path::Path>,
    name: Option<&str>,
    default_key_path: Option<&std::path::Path>,
    instance_key_path: Option<&std::path::Path>,
    config_base: Option<&std::path::Path>,
    data_base: Option<&std::path::Path>,
) -> Option<PathBuf> {
    match (path, name) {
        (Some(p), None) if default_key_path == Some(p) => Some(
            crate::server::resolve_daemon_data_dir_in(config_base, data_base, None),
        ),
        (Some(p), Some(instance)) if instance_key_path == Some(p) => Some(
            crate::server::resolve_daemon_data_dir_in(config_base, data_base, Some(instance)),
        ),
        (Some(p), _) => p.parent().map(std::path::Path::to_path_buf),
        (None, _) => Some(crate::server::resolve_daemon_data_dir_in(
            config_base,
            data_base,
            name,
        )),
    }
}

/// Inter-process lock around the `user.key` + `owner.json` two-file update
/// (review R2). Per-file writes stay atomic (temp+rename); the lock
/// prevents two concurrent creates/rotates from interleaving their write
/// pairs. Crash semantics: a crash between the two writes leaves a
/// key/owner MISMATCH — the fail-closed refusing state — recovered by
/// re-running with `--rotate-owner`; a stale lock older than
/// [`ROTATE_LOCK_STALE_AFTER_SECS`] is stolen (the holder cannot be alive
/// meaningfully past that without a hung filesystem).
const ROTATE_LOCK_STALE_AFTER_SECS: u64 = 60;

struct RotateLock {
    path: std::path::PathBuf,
    released: bool,
}

impl RotateLock {
    /// Acquire `<key>.ownerlock` exclusively; steals locks older than the
    /// stale threshold.
    ///
    /// # Errors
    /// Returns an error when the lock is held by a live process, or the
    /// filesystem refuses the lock file.
    async fn acquire(key_path: &std::path::Path) -> Result<Self> {
        // `<key-file-name>.ownerlock` (sibling of the key; NOT
        // with_extension — that would rename user.key to user.ownerlock).
        let path = key_path.with_file_name(format!(
            "{}.ownerlock",
            key_path.file_name().map_or_else(
                || "user.key".to_string(),
                |n| n.to_string_lossy().into_owned()
            )
        ));
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => Ok(Self {
                path,
                released: false,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale = tokio::fs::metadata(&path)
                    .await
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age.as_secs() > ROTATE_LOCK_STALE_AFTER_SECS);
                if !stale {
                    anyhow::bail!(
                        "another user-id create/rotate appears to be in progress \
                         (lock {}); retry shortly or remove the file if stale",
                        path.display()
                    );
                }
                let _ = tokio::fs::remove_file(&path).await;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|e| {
                        anyhow::anyhow!("failed to acquire rotate lock {}: {e}", path.display())
                    })?;
                Ok(Self {
                    path,
                    released: false,
                })
            }
            Err(e) => Err(anyhow::anyhow!(
                "failed to create rotate lock {}: {e}",
                path.display()
            )),
        }
    }

    fn release(&mut self) {
        if !self.released {
            let _ = std::fs::remove_file(&self.path);
            self.released = true;
        }
    }
}

impl Drop for RotateLock {
    fn drop(&mut self) {
        self.release();
    }
}

/// `x0x user-id create [PATH]` — create a user identity keypair on disk.
///
/// Overwrites an existing key at the target path ONLY for the same identity
/// or with `--rotate-owner` (ADR-0036); a different identity refuses.
///
/// With `from_seed_hex` (issue #95), the keypair is derived
/// deterministically from the 32-byte seed via FIPS 204 seeded KeyGen:
/// same seed → same keypair on any machine. Without it, random keygen.
///
/// ADR-0036 owner singleton: the first create records an
/// [`OwnerProfile`] beside the key
/// (`owner.json`). A later create that would install a DIFFERENT `UserId`
/// refuses unless `rotate_owner` is set — replacing the owner is a
/// deliberate act, and the agent certificates are re-issued on the next
/// daemon start (the old ones bind to the previous owner). Re-creating the
/// same identity (e.g. from the same seed) is idempotent.
pub async fn create(
    output: Option<PathBuf>,
    from_seed_hex: Option<&str>,
    rotate_owner: bool,
) -> Result<PathBuf> {
    create_with_data_dir(output, None, from_seed_hex, rotate_owner)
        .await
        .map(|(path, _)| path)
}

/// Summary of foreign-owner sync entries quarantined during an owner change.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct QuarantineReport {
    /// Quarantine directory path when one or more items were moved.
    pub quarantine_dir: Option<PathBuf>,
    /// Number of register records moved.
    pub records_moved: usize,
    /// Number of device enrollments moved.
    pub enrollments_moved: usize,
    /// Number of pending profile-apply entries moved.
    pub pending_applies_moved: usize,
    /// Number of pending journal-intent entries moved.
    pub journal_intents_moved: usize,
}

impl QuarantineReport {
    /// Total number of quarantined items across all sync files.
    #[must_use]
    pub fn total_moved(&self) -> usize {
        self.records_moved
            + self.enrollments_moved
            + self.pending_applies_moved
            + self.journal_intents_moved
    }
}

impl From<crate::owner_sync::QuarantineSummary> for QuarantineReport {
    fn from(s: crate::owner_sync::QuarantineSummary) -> Self {
        Self {
            quarantine_dir: s.quarantine_dir,
            records_moved: s.records_moved,
            enrollments_moved: s.enrollments_moved,
            pending_applies_moved: s.pending_applies_moved,
            journal_intents_moved: s.journal_intents_moved,
        }
    }
}

/// Create or rotate a user identity keypair, quarantining foreign-owner sync state under `data_dir` on `--rotate-owner`.
pub async fn create_with_data_dir(
    output: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    from_seed_hex: Option<&str>,
    rotate_owner: bool,
) -> Result<(PathBuf, Option<QuarantineReport>)> {
    let custom_output = output.is_some();
    let path = match output {
        Some(path) => path,
        None => default_user_key_path()?,
    };
    let sync_data_dir = data_dir.or_else(|| {
        if custom_output {
            path.parent().map(std::path::Path::to_path_buf)
        } else {
            Some(crate::server::resolve_daemon_data_dir(None))
        }
    });

    let keypair = match from_seed_hex {
        Some(hex_seed) => {
            let bytes = hex::decode(hex_seed.trim())
                .context("--from-seed must be hex (64 hex chars encoding 32 bytes)")?;
            let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                anyhow::anyhow!(
                    "--from-seed must encode exactly 32 bytes (64 hex chars), got {} bytes",
                    bytes.len()
                )
            })?;
            UserKeypair::from_seed(&seed)
                .map_err(|e| anyhow::anyhow!("failed to derive user keypair from seed: {e}"))?
        }
        None => UserKeypair::generate()
            .map_err(|e| anyhow::anyhow!("failed to generate user keypair: {e}"))?,
    };

    // Review R2: the two-file update runs under an inter-process lock so
    // concurrent creates/rotates cannot interleave (crash leaves the
    // fail-closed mismatch, never a silent authority swap).
    let _rotate_lock = RotateLock::acquire(&path).await?;

    // ADR-0036: one owner per install. The record lives beside the key so a
    // custom PATH scopes the owner to that identity directory (which is the
    // instance data dir for named daemon installs).
    let owner_path = OwnerProfile::path_for_key(&path);
    let existing_owner = OwnerProfile::load_from(&owner_path)
        .await
        .with_context(|| format!("failed to read owner profile at {}", owner_path.display()))?;
    let new_user_id = hex::encode(keypair.user_id().as_bytes());
    if let Some(owner) = &existing_owner {
        if owner.user_id != new_user_id && !rotate_owner {
            anyhow::bail!(
                "refusing to replace owner {} with {}: one owner per install \
                 (ADR-0036). Pass --rotate-owner to replace the owner; agent \
                 certificates are re-issued on the next daemon start.",
                owner.user_id,
                new_user_id
            );
        }
    }

    // Review P0/P1 — fail closed on a pre-existing key file even when NO
    // owner record exists (a pre-0036 install): the resident key's identity
    // IS the owner until explicitly rotated. An unreadable existing key
    // also refuses (never overwrite what cannot be compared).
    if tokio::fs::try_exists(&path).await.unwrap_or(false) && !rotate_owner {
        // (--rotate-owner skips the load entirely: replacing a key we
        // cannot read is exactly what rotation is FOR.)
        let existing_key = load_user_keypair_from(&path).await.map_err(|e| {
            anyhow::anyhow!(
                "existing user key at {} is unreadable ({e}); pass --rotate-owner \
                 to replace it deliberately",
                path.display()
            )
        })?;
        let existing_id = hex::encode(existing_key.user_id().as_bytes());
        if existing_id != new_user_id && !rotate_owner {
            anyhow::bail!(
                "refusing to overwrite user key {} with a different identity \
                 {}: one owner per install (ADR-0036). Pass --rotate-owner; \
                 agent certificates are re-issued on the next daemon start.",
                existing_id,
                new_user_id
            );
        }
    }

    // Transactional ordering (review P1): both writes are atomic
    // (temp+rename). On a crash BETWEEN them the install is left
    // key-new/owner-old (or vice versa) — a MISMATCH, which the daemon and
    // create both treat as fail-closed refusal; re-running with
    // --rotate-owner restores consistency. Never a silent authority swap.
    save_user_keypair_to(&keypair, &path)
        .await
        .with_context(|| format!("failed to write user keypair to {}", path.display()))?;

    let quarantined = if rotate_owner {
        match sync_data_dir.as_deref() {
            Some(dir) => Some(
                crate::owner_sync::quarantine_foreign_owner_state(dir, &keypair.user_id())
                    .await
                    .map(QuarantineReport::from)
                    .map_err(|e| {
                        anyhow::anyhow!("failed to quarantine foreign owner sync state: {e}")
                    })?,
            ),
            None => None,
        }
    } else {
        None
    };

    // Record (or re-affirm) the owner. A rotation keeps the recorded
    // human_name — the name belongs to whoever manages the install and can
    // be changed separately via `PUT /profile`.
    let owner = OwnerProfile {
        user_id: new_user_id,
        human_name: existing_owner.and_then(|o| o.human_name),
    };
    owner
        .save_to(&owner_path)
        .await
        .with_context(|| format!("failed to write owner profile to {}", owner_path.display()))?;

    Ok((path, quarantined))
}

/// Report produced by `x0x user-id inspect`.
#[derive(Debug, serde::Serialize)]
pub struct InspectReport {
    /// Path of the inspected key file.
    pub path: String,
    /// Full hex-encoded UserId (SHA-256 of the ML-DSA-65 public key).
    pub user_id: String,
    /// Four-word speakable form of the UserId, when derivable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_words: Option<String>,
    /// Always true on success; failures return an error (non-zero exit).
    pub valid: bool,
}

/// `x0x user-id inspect [PATH]` — read and validate a user identity file.
///
/// Pure local file operation: deserialises the file as a [`UserKeypair`] and
/// reports the derived `user_id` and four-word form. Never requires a running
/// daemon — the symmetric counterpart of `x0x user-id create`.
pub async fn inspect(input: Option<PathBuf>) -> Result<InspectReport> {
    let path = match input {
        Some(path) => path,
        None => default_user_key_path()?,
    };

    let keypair = match load_user_keypair_from(&path).await {
        Ok(keypair) => keypair,
        Err(KeyError::Storage(err)) if err.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!(
                "no user identity file at {}; create one with `x0x user-id create` (or run `x0x setup`)",
                path.display()
            );
        }
        Err(KeyError::Storage(err)) => {
            return Err(anyhow::Error::new(err)
                .context(format!("cannot read user identity file {}", path.display())));
        }
        Err(err) => {
            return Err(anyhow::Error::new(err)
                .context(format!("invalid user identity file {}", path.display())));
        }
    };
    let user_id = hex::encode(keypair.user_id().as_bytes());
    let user_words = four_word_networking::IdentityEncoder::new()
        .encode_hex(&user_id)
        .ok()
        .map(|w| w.to_string());

    Ok(InspectReport {
        path: path.display().to_string(),
        user_id,
        user_words,
        valid: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::ensure;

    #[tokio::test]
    async fn create_writes_loadable_user_keypair() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let path = temp_dir.path().join("user.key");

        let resolved = create(Some(path.clone()), None, false).await?;

        ensure!(
            resolved == path,
            "resolved path should match requested path"
        );
        ensure!(path.is_file(), "user key file should exist");
        ensure!(
            path.metadata()?.len() > 0,
            "user key file should not be empty"
        );
        let loaded = load_user_keypair_from(&path).await?;
        let _user_id = loaded.user_id();

        Ok(())
    }

    #[tokio::test]
    async fn inspect_reports_user_id_and_words_for_valid_file() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let path = temp_dir.path().join("user.key");
        create(Some(path.clone()), None, false).await?;
        let expected = hex::encode(load_user_keypair_from(&path).await?.user_id().as_bytes());

        let report = inspect(Some(path.clone())).await?;

        ensure!(report.valid, "valid file must report valid=true");
        ensure!(
            report.user_id == expected,
            "inspect must derive the same user_id the storage layer loads"
        );
        ensure!(
            report.user_words.is_some(),
            "a 32-byte user_id must yield a four-word form"
        );
        ensure!(
            report.path == path.display().to_string(),
            "report must echo the inspected path"
        );
        Ok(())
    }

    #[tokio::test]
    async fn create_from_seed_is_deterministic_across_machines() -> Result<()> {
        // Issue #95: same seed must yield the same UserKeypair every time —
        // this is the contract mnemonic-based identity portability rests on.
        let temp_dir = tempfile::tempdir()?;
        let seed_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

        // Each key gets its own directory: ADR-0036 records the install
        // owner beside the key (owner.json), and this seed-determinism test
        // is about DERIVATION, not the owner singleton.
        let path_a = temp_dir.path().join("a/user.key");
        let path_b = temp_dir.path().join("b/user.key");
        create(Some(path_a.clone()), Some(seed_hex), false).await?;
        create(Some(path_b.clone()), Some(seed_hex), false).await?;

        let id_a = load_user_keypair_from(&path_a).await?.user_id();
        let id_b = load_user_keypair_from(&path_b).await?.user_id();
        ensure!(id_a == id_b, "same seed must derive the same user_id");

        let path_c = temp_dir.path().join("c/user.key");
        let other_seed = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        create(Some(path_c.clone()), Some(other_seed), false).await?;
        let id_c = load_user_keypair_from(&path_c).await?.user_id();
        ensure!(
            id_a != id_c,
            "different seeds must derive different user_ids"
        );
        Ok(())
    }

    #[tokio::test]
    async fn create_from_seed_rejects_bad_seed_encoding() {
        let temp_dir = tempfile::tempdir().expect("tmpdir");
        let path = temp_dir.path().join("user.key");

        assert!(
            create(Some(path.clone()), Some("not-hex"), false)
                .await
                .is_err(),
            "non-hex seed must be rejected"
        );
        assert!(
            create(Some(path.clone()), Some("aabb"), false)
                .await
                .is_err(),
            "short seed must be rejected"
        );
        assert!(
            !path.exists(),
            "no key file may be written when the seed is invalid"
        );
    }

    #[tokio::test]
    async fn inspect_missing_file_fails_naming_the_path() {
        let temp_dir = tempfile::tempdir().expect("tmpdir");
        let path = temp_dir.path().join("nope.key");

        let err = inspect(Some(path.clone()))
            .await
            .expect_err("missing file must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!("no user identity file at {}", path.display())),
            "missing file error must report absence clearly: {msg}"
        );
        assert!(
            msg.contains("x0x user-id create"),
            "missing file error must mention create command: {msg}"
        );
        assert!(
            !msg.contains("invalid user identity file"),
            "missing file must not be reported as invalid: {msg}"
        );
    }

    #[tokio::test]
    async fn inspect_malformed_file_fails() {
        let temp_dir = tempfile::tempdir().expect("tmpdir");
        let path = temp_dir.path().join("garbage.key");
        std::fs::write(&path, b"not-a-bincode-user-keypair").expect("write");

        let err = inspect(Some(path.clone()))
            .await
            .expect_err("malformed file must fail validation");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!("invalid user identity file {}", path.display())),
            "malformed file error must report invalid identity file: {msg}"
        );
        assert!(
            !msg.contains("no user identity file"),
            "malformed file must not be reported as missing: {msg}"
        );
    }

    // ── ADR-0036: owner singleton ────────────────────────────────────────

    #[tokio::test]
    async fn second_create_with_different_owner_refuses_without_rotate() {
        // WHY: the owner key is the install's authority (ADR-0036). Without
        // this guard a stray `user-id create` would silently re-root every
        // issued certificate and the daemon would adopt a foreign owner.
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("user.key");
        create(Some(path.clone()), Some(SEED_A), false)
            .await
            .unwrap();

        let err = create(Some(path.clone()), Some(SEED_B), false)
            .await
            .expect_err("a second, different owner must be refused");
        assert!(
            err.to_string().contains("--rotate-owner"),
            "error must name the escape hatch: {err}"
        );

        // The original owner record and key survive the refusal.
        let owner = OwnerProfile::load_from(&OwnerProfile::path_for_key(&path))
            .await
            .unwrap()
            .expect("owner record survives");
        let id_a = load_user_keypair_from(&path).await.unwrap().user_id();
        assert_eq!(owner.user_id, hex::encode(id_a.as_bytes()));
    }

    #[tokio::test]
    async fn rotate_owner_replaces_the_record_and_preserves_human_name() {
        // WHY: rotation is the explicit path to change owners; it must not
        // lose the recorded human name (that is the operator's label, not a
        // property of either key).
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("user.key");
        create(Some(path.clone()), Some(SEED_A), false)
            .await
            .unwrap();
        let owner_path = OwnerProfile::path_for_key(&path);
        let mut owner = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();
        owner.human_name = Some("David Irvine".to_string());
        owner.save_to(&owner_path).await.unwrap();

        create(Some(path.clone()), Some(SEED_B), true)
            .await
            .unwrap();

        let rotated = OwnerProfile::load_from(&owner_path)
            .await
            .unwrap()
            .expect("rotated owner record exists");
        let id_b = load_user_keypair_from(&path).await.unwrap().user_id();
        assert_eq!(rotated.user_id, hex::encode(id_b.as_bytes()));
        assert_eq!(rotated.human_name.as_deref(), Some("David Irvine"));
    }

    #[tokio::test]
    async fn recreating_the_same_identity_is_idempotent() {
        // WHY: re-running create with the SAME seed is a restore, not a
        // rotation — refusing it would break key recovery workflows.
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("user.key");
        create(Some(path.clone()), Some(SEED_A), false)
            .await
            .unwrap();
        create(Some(path.clone()), Some(SEED_A), false)
            .await
            .expect("same user_id must not require --rotate-owner");
    }

    #[tokio::test]
    async fn pre0036_key_without_owner_record_still_refuses_different_identity() {
        // WHY (review P0/P1): an install from before ADR-0036 has a user
        // key but no owner.json. The resident key's identity is the owner
        // until explicitly rotated — a create with a different identity
        // must refuse even without a record, and the daemon adopts the
        // resident key on first start.
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("user.key");
        // Seed-A key, no owner.json (simulate pre-0036 by writing the key
        // through create then removing the record).
        create(Some(path.clone()), Some(SEED_A), false)
            .await
            .unwrap();
        let owner_path = OwnerProfile::path_for_key(&path);
        tokio::fs::remove_file(&owner_path).await.unwrap();

        let err = create(Some(path.clone()), Some(SEED_B), false)
            .await
            .expect_err("different identity over an ownerless key must refuse");
        assert!(
            err.to_string().contains("--rotate-owner"),
            "error names the escape hatch: {err}"
        );

        // Corrupt resident key: refuse rather than overwrite blindly.
        tokio::fs::write(&path, b"garbage").await.unwrap();
        let err = create(Some(path.clone()), Some(SEED_A), false)
            .await
            .expect_err("unreadable existing key must refuse");
        assert!(
            err.to_string().contains("unreadable"),
            "error names the reason: {err}"
        );
        // Explicit rotation recovers.
        create(Some(path.clone()), Some(SEED_A), true)
            .await
            .expect("rotate recovers an unreadable key");
    }

    const SEED_A: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    /// Issue #456: `--name` targets the named instance's identity dir
    /// (`.x0x-<name>/user.key`), mirroring the daemon's `--name` rule.
    #[test]
    fn instance_user_key_path_targets_instance_dir() {
        let path = instance_user_key_path("alice").expect("path resolves");
        let rendered = path.to_string_lossy();
        assert!(
            rendered.ends_with(".x0x-alice/user.key"),
            "unexpected instance user key path: {rendered}"
        );
    }
    const SEED_B: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    /// With a daemon running, the notice names the restart
    /// (stop, then start) and the backup, so the next enrol does not loop.
    #[test]
    fn post_create_notice_names_restart_and_backup_when_running() {
        let path = std::path::Path::new("/home/u/.x0x/user.key");
        let notice = post_create_notice(path, None, true);
        assert!(
            notice.starts_with("Created user identity keypair at /home/u/.x0x/user.key"),
            "{notice}"
        );
        assert!(
            notice.contains("Back up /home/u/.x0x/user.key now"),
            "{notice}"
        );
        assert!(notice.contains("x0xd is running"), "{notice}");
        assert!(notice.contains("`x0x stop`, then `x0x start`"), "{notice}");
    }

    /// With no daemon running, the notice says the next start
    /// loads the key and does not ask for a stop.
    #[test]
    fn post_create_notice_says_next_start_loads_key_when_stopped() {
        let path = std::path::Path::new("/home/u/.x0x/user.key");
        let notice = post_create_notice(path, None, false);
        assert!(notice.contains("Back up"), "{notice}");
        assert!(
            notice.contains("The next `x0x start` loads it."),
            "{notice}"
        );
        assert!(!notice.contains("x0x stop"), "{notice}");
    }

    /// A named instance gets `--name` in the commands it is told
    /// to run, so the restart hits the right daemon.
    #[test]
    fn post_create_notice_echoes_instance_selector() {
        let path = std::path::Path::new("/home/u/.x0x-alice/user.key");
        let notice = post_create_notice(path, Some("alice"), true);
        assert!(
            notice.contains("`x0x --name alice stop`, then `x0x --name alice start`"),
            "{notice}"
        );
    }

    #[tokio::test]
    async fn rotate_owner_quarantines_foreign_sync_state_and_preserves_new_owner_enrollments() {
        let temp_dir = tempfile::tempdir().unwrap();
        let key_path = temp_dir.path().join("user.key");
        let data_dir = temp_dir.path().join("data");
        create_with_data_dir(
            Some(key_path.clone()),
            Some(data_dir.clone()),
            Some(SEED_A),
            false,
        )
        .await
        .unwrap();
        let old_owner = load_user_keypair_from(&key_path).await.unwrap();
        let new_owner_seed = hex::decode(SEED_B).unwrap();
        let new_owner =
            UserKeypair::from_seed(new_owner_seed.as_slice().try_into().unwrap()).unwrap();

        let store = crate::owner_sync::OwnerSyncStore::load(&data_dir)
            .await
            .unwrap();
        let foreign_rec = crate::owner_sync::VersionedRecord::sign(
            crate::owner_sync::SyncKind::MachineNames,
            &hex::encode([0x11u8; 32]),
            &crate::owner_sync::SyncValue::MachineNames {
                display_name: Some("old".to_string()),
                machine_name: None,
            },
            crate::owner_sync::RecordClock {
                version: 1,
                signed_at_ms: 1_000,
                writer_machine: [0x11; 32],
            },
            &old_owner,
        )
        .unwrap();
        store
            .commit_batch(vec![foreign_rec], &old_owner.user_id())
            .await
            .unwrap();
        store
            .enroll(
                crate::owner_sync::OwnerEnrollment::sign(
                    x0x_identity::identity::MachineId([0x22; 32]),
                    &new_owner,
                    2_000,
                    None,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        drop(store);

        let (_, quarantined) =
            create_with_data_dir(Some(key_path), Some(data_dir.clone()), Some(SEED_B), true)
                .await
                .unwrap();
        let summary = quarantined.expect("rotate returns summary");
        assert_eq!(summary.records_moved, 1);
        assert_eq!(summary.enrollments_moved, 0);

        let reloaded = crate::owner_sync::OwnerSyncStore::load(&data_dir)
            .await
            .unwrap();
        assert!(reloaded
            .stored_value(
                crate::owner_sync::SyncKind::MachineNames,
                &hex::encode([0x11u8; 32]),
            )
            .await
            .is_none());
        assert!(
            reloaded
                .is_enrolled(
                    &x0x_identity::identity::MachineId([0x22; 32]),
                    &new_owner.user_id(),
                )
                .await
        );
    }

    struct EnvVarGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &std::path::Path) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, prev }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn resolve_sync_data_dir_ignores_x0x_home_and_honors_name_and_config() {
        let temp_dir = tempfile::tempdir().unwrap();
        let x0x_home = temp_dir.path().join("x0x-home");
        let default_key = x0x_home.join("user.key");
        let alice_key = temp_dir.path().join(".x0x-alice").join("user.key");
        let custom_key = temp_dir.path().join("custom").join("user.key");
        let config_base = temp_dir.path().join("config");
        let data_base = temp_dir.path().join("data");

        assert_eq!(
            resolve_sync_data_dir_in(
                None,
                None,
                Some(&default_key),
                None,
                Some(&config_base),
                Some(&data_base),
            ),
            Some(data_base.join("x0x"))
        );
        assert_eq!(
            resolve_sync_data_dir_in(
                None,
                Some("alice"),
                Some(&default_key),
                Some(&alice_key),
                Some(&config_base),
                Some(&data_base),
            ),
            Some(data_base.join("x0x-alice"))
        );
        assert_eq!(
            resolve_sync_data_dir_in(
                Some(&default_key),
                None,
                Some(&default_key),
                None,
                Some(&config_base),
                Some(&data_base),
            ),
            Some(data_base.join("x0x"))
        );
        assert_eq!(
            resolve_sync_data_dir_in(
                Some(&alice_key),
                Some("alice"),
                Some(&default_key),
                Some(&alice_key),
                Some(&config_base),
                Some(&data_base),
            ),
            Some(data_base.join("x0x-alice"))
        );
        assert_eq!(
            resolve_sync_data_dir_in(
                Some(&custom_key),
                None,
                Some(&default_key),
                None,
                Some(&config_base),
                Some(&data_base),
            ),
            Some(temp_dir.path().join("custom"))
        );

        let alice_config = config_base.join("x0x-alice").join("config.toml");
        std::fs::create_dir_all(alice_config.parent().unwrap()).unwrap();
        let custom_alice_data = temp_dir.path().join("custom-alice-data");
        std::fs::write(
            &alice_config,
            format!("data_dir = \"{}\"\n", custom_alice_data.display()),
        )
        .unwrap();
        assert_eq!(
            resolve_sync_data_dir_in(
                None,
                Some("alice"),
                Some(&default_key),
                Some(&alice_key),
                Some(&config_base),
                Some(&data_base),
            ),
            Some(custom_alice_data)
        );

        let unnamed_config = config_base.join("x0x").join("config.toml");
        std::fs::create_dir_all(unnamed_config.parent().unwrap()).unwrap();
        std::fs::write(&unnamed_config, "instance_name = \"carol\"\n").unwrap();
        assert_eq!(
            resolve_sync_data_dir_in(
                None,
                None,
                Some(&default_key),
                None,
                Some(&config_base),
                Some(&data_base),
            ),
            Some(data_base.join("x0x-carol"))
        );

        let _guard = EnvVarGuard::set("X0X_HOME", &x0x_home);
        let resolved_unnamed = resolve_sync_data_dir(None, None);
        let resolved_alice = resolve_sync_data_dir(None, Some("alice"));
        assert_eq!(
            resolved_unnamed,
            Some(crate::server::resolve_daemon_data_dir(None))
        );
        assert_eq!(
            resolved_alice,
            Some(crate::server::resolve_daemon_data_dir(Some("alice")))
        );
        assert_ne!(resolved_unnamed.as_deref(), Some(x0x_home.as_path()));
        assert_ne!(resolved_alice.as_deref(), Some(x0x_home.as_path()));
    }

    #[tokio::test]
    async fn rotate_owner_with_name_and_x0x_home_quarantines_daemon_data_dir() {
        let temp_dir = tempfile::tempdir().unwrap();
        let x0x_home = temp_dir.path().join("x0x-home");
        let config_base = temp_dir.path().join("config");
        let data_base = temp_dir.path().join("data");
        let unnamed_key = x0x_home.join("user.key");
        let alice_key = temp_dir.path().join(".x0x-alice").join("user.key");

        let unnamed_data_dir = resolve_sync_data_dir_in(
            Some(&unnamed_key),
            None,
            Some(&unnamed_key),
            None,
            Some(&config_base),
            Some(&data_base),
        )
        .unwrap();
        let alice_data_dir = resolve_sync_data_dir_in(
            Some(&alice_key),
            Some("alice"),
            Some(&unnamed_key),
            Some(&alice_key),
            Some(&config_base),
            Some(&data_base),
        )
        .unwrap();
        assert_eq!(unnamed_data_dir, data_base.join("x0x"));
        assert_eq!(alice_data_dir, data_base.join("x0x-alice"));

        create_with_data_dir(
            Some(unnamed_key.clone()),
            Some(unnamed_data_dir.clone()),
            Some(SEED_A),
            false,
        )
        .await
        .unwrap();
        create_with_data_dir(
            Some(alice_key.clone()),
            Some(alice_data_dir.clone()),
            Some(SEED_A),
            false,
        )
        .await
        .unwrap();
        let old_owner = load_user_keypair_from(&unnamed_key).await.unwrap();

        for (dir, label) in [
            (&x0x_home, "decoy"),
            (&unnamed_data_dir, "unnamed"),
            (&alice_data_dir, "alice"),
        ] {
            let store = crate::owner_sync::OwnerSyncStore::load(dir).await.unwrap();
            let rec = crate::owner_sync::VersionedRecord::sign(
                crate::owner_sync::SyncKind::MachineNames,
                &hex::encode([0x11u8; 32]),
                &crate::owner_sync::SyncValue::MachineNames {
                    display_name: Some(label.to_string()),
                    machine_name: None,
                },
                crate::owner_sync::RecordClock {
                    version: 1,
                    signed_at_ms: 1_000,
                    writer_machine: [0x11; 32],
                },
                &old_owner,
            )
            .unwrap();
            store
                .commit_batch(vec![rec], &old_owner.user_id())
                .await
                .unwrap();
        }

        let (_, q_unnamed) = create_with_data_dir(
            Some(unnamed_key),
            Some(unnamed_data_dir.clone()),
            Some(SEED_B),
            true,
        )
        .await
        .unwrap();
        let (_, q_alice) = create_with_data_dir(
            Some(alice_key),
            Some(alice_data_dir.clone()),
            Some(SEED_B),
            true,
        )
        .await
        .unwrap();

        assert_eq!(q_unnamed.unwrap().records_moved, 1);
        assert_eq!(q_alice.unwrap().records_moved, 1);

        let key = hex::encode([0x11u8; 32]);
        let reloaded_unnamed = crate::owner_sync::OwnerSyncStore::load(&unnamed_data_dir)
            .await
            .unwrap();
        assert!(reloaded_unnamed
            .stored_value(crate::owner_sync::SyncKind::MachineNames, &key)
            .await
            .is_none());

        let reloaded_alice = crate::owner_sync::OwnerSyncStore::load(&alice_data_dir)
            .await
            .unwrap();
        assert!(reloaded_alice
            .stored_value(crate::owner_sync::SyncKind::MachineNames, &key)
            .await
            .is_none());

        let reloaded_decoy = crate::owner_sync::OwnerSyncStore::load(&x0x_home)
            .await
            .unwrap();
        assert!(reloaded_decoy
            .stored_value(crate::owner_sync::SyncKind::MachineNames, &key)
            .await
            .is_some());
    }
}
