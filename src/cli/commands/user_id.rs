//! User identity CLI commands.

use anyhow::{Context, Result};
use std::path::PathBuf;

use x0x_identity::identity::UserKeypair;
use x0x_identity::profile::OwnerProfile;
use x0x_identity::storage::{load_user_keypair_from, save_user_keypair_to};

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
    let data_dir = dirs::data_dir().context("cannot determine data directory")?;
    let dir_name = match name {
        Some(instance) => format!("x0x-{instance}"),
        None => "x0x".to_string(),
    };
    Ok(data_dir.join(dir_name).join("api.port"))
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
    create_with_force(output, from_seed_hex, rotate_owner, false).await
}

/// `x0x user-id create [PATH]` with explicit `--force` confirmation for
/// overwriting a foreign or unreadable on-disk `user.key` during
/// `--rotate-owner`.
pub async fn create_with_force(
    output: Option<PathBuf>,
    from_seed_hex: Option<&str>,
    rotate_owner: bool,
    force: bool,
) -> Result<PathBuf> {
    let path = match output {
        Some(path) => path,
        None => default_user_key_path()?,
    };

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

    let key_exists = tokio::fs::try_exists(&path)
        .await
        .with_context(|| format!("failed to check existing user key at {}", path.display()))?;

    // Review P0/P1 — fail closed on a pre-existing key file even when NO
    // owner record exists (a pre-0036 install): the resident key's identity
    // IS the owner until explicitly rotated. An unreadable existing key
    // also refuses (never overwrite what cannot be compared).
    if key_exists && !rotate_owner {
        let existing_key = load_user_keypair_from(&path).await.map_err(|e| {
            anyhow::anyhow!(
                "existing user key at {} is unreadable ({e}); pass --rotate-owner \
                 to replace it deliberately",
                path.display()
            )
        })?;
        let existing_id = hex::encode(existing_key.user_id().as_bytes());
        if existing_id != new_user_id {
            anyhow::bail!(
                "refusing to overwrite user key {} with a different identity \
                 {}: one owner per install (ADR-0036). Pass --rotate-owner; \
                 agent certificates are re-issued on the next daemon start.",
                existing_id,
                new_user_id
            );
        }
    } else if key_exists && rotate_owner && !force {
        match load_user_keypair_from(&path).await {
            Ok(existing_key) => {
                let existing_id = hex::encode(existing_key.user_id().as_bytes());
                match &existing_owner {
                    Some(owner) if owner.user_id == existing_id => {}
                    Some(owner) => {
                        anyhow::bail!(
                            "refusing to overwrite {} (user id {}) because this install's recorded owner is {}: to keep and adopt this key as the install owner, run `x0x user-id adopt`. `--rotate-owner` generates a NEW key and overwrites user.key; pass `--rotate-owner --force` to confirm replacing it.",
                            path.display(),
                            existing_id,
                            owner.user_id
                        );
                    }
                    None => {
                        anyhow::bail!(
                            "refusing to overwrite {} (user id {}) because this install has no recorded owner in {}: to keep and adopt this key as the install owner, run `x0x user-id adopt`. `--rotate-owner` generates a NEW key and overwrites user.key; pass `--rotate-owner --force` to confirm replacing it.",
                            path.display(),
                            existing_id,
                            owner_path.display()
                        );
                    }
                }
            }
            Err(e) => {
                anyhow::bail!(
                    "refusing to overwrite unreadable user key at {} ({e}): if you meant to keep a copied key, restore a valid key and run `x0x user-id adopt`. `--rotate-owner` generates a NEW key and overwrites user.key; pass `--rotate-owner --force` to confirm replacing it.",
                    path.display()
                );
            }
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

    Ok(path)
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

    let keypair = load_user_keypair_from(&path)
        .await
        .with_context(|| format!("invalid user identity file {}", path.display()))?;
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
        assert!(
            format!("{err:#}").contains(&path.display().to_string()),
            "error must identify the offending file: {err:#}"
        );
    }

    #[tokio::test]
    async fn inspect_malformed_file_fails() {
        let temp_dir = tempfile::tempdir().expect("tmpdir");
        let path = temp_dir.path().join("garbage.key");
        std::fs::write(&path, b"not-a-bincode-user-keypair").expect("write");

        assert!(
            inspect(Some(path)).await.is_err(),
            "malformed file must fail validation"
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
        assert!(
            create(Some(path.clone()), Some(SEED_A), true)
                .await
                .is_err(),
            "rotate without --force must refuse an unreadable key"
        );
        create_with_force(Some(path.clone()), Some(SEED_A), true, true)
            .await
            .expect("rotate with --force recovers an unreadable key");
    }

    #[tokio::test]
    async fn rotate_owner_refuses_foreign_key_without_force_and_preserves_bytes() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("user.key");
        create(Some(path.clone()), Some(SEED_A), false)
            .await
            .unwrap();
        let owner_path = OwnerProfile::path_for_key(&path);
        let original_owner = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();

        let foreign_dir = tempfile::tempdir().unwrap();
        let foreign_path = foreign_dir.path().join("user.key");
        create(Some(foreign_path.clone()), Some(SEED_B), false)
            .await
            .unwrap();
        let foreign_bytes = std::fs::read(&foreign_path).unwrap();
        std::fs::write(&path, &foreign_bytes).unwrap();

        let err = create_with_force(Some(path.clone()), None, true, false)
            .await
            .expect_err("rotating over a foreign user.key without --force must refuse");
        let msg = err.to_string();
        let adopt_pos = msg
            .find("x0x user-id adopt")
            .expect("error must name `x0x user-id adopt`");
        let rotate_pos = msg
            .find("--rotate-owner")
            .expect("error must name `--rotate-owner`");
        let force_pos = msg.find("--force").expect("error must name `--force`");
        assert!(
            adopt_pos < rotate_pos && adopt_pos < force_pos,
            "error must name `x0x user-id adopt` first: {msg}"
        );
        assert!(
            msg.contains("generates a NEW key") && msg.contains("overwrites user.key"),
            "error must state that --rotate-owner generates a NEW key and overwrites user.key: {msg}"
        );

        assert_eq!(std::fs::read(&path).unwrap(), foreign_bytes);
        let owner_after = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();
        assert_eq!(owner_after.user_id, original_owner.user_id);
    }

    #[tokio::test]
    async fn rotate_owner_allows_foreign_key_with_force() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("user.key");
        create(Some(path.clone()), Some(SEED_A), false)
            .await
            .unwrap();
        let owner_path = OwnerProfile::path_for_key(&path);
        let mut owner = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();
        owner.human_name = Some("Operator".to_string());
        owner.save_to(&owner_path).await.unwrap();
        let id_a = owner.user_id;

        let foreign_dir = tempfile::tempdir().unwrap();
        let foreign_path = foreign_dir.path().join("user.key");
        create(Some(foreign_path.clone()), Some(SEED_B), false)
            .await
            .unwrap();
        let id_b = hex::encode(
            load_user_keypair_from(&foreign_path)
                .await
                .unwrap()
                .user_id()
                .as_bytes(),
        );
        std::fs::write(&path, std::fs::read(&foreign_path).unwrap()).unwrap();

        create_with_force(Some(path.clone()), None, true, true)
            .await
            .expect("rotating over a foreign user.key with --force must succeed");

        let new_id = hex::encode(
            load_user_keypair_from(&path)
                .await
                .unwrap()
                .user_id()
                .as_bytes(),
        );
        assert_ne!(new_id, id_a);
        assert_ne!(new_id, id_b);
        let updated = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();
        assert_eq!(updated.user_id, new_id);
        assert_eq!(updated.human_name.as_deref(), Some("Operator"));
    }

    #[tokio::test]
    async fn rotate_owner_with_matching_key_rotates_without_force() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("user.key");
        create(Some(path.clone()), Some(SEED_A), false)
            .await
            .unwrap();

        create_with_force(Some(path.clone()), Some(SEED_B), true, false)
            .await
            .expect("normal rotation with matching key must succeed without --force");

        let id_b = hex::encode(
            load_user_keypair_from(&path)
                .await
                .unwrap()
                .user_id()
                .as_bytes(),
        );
        let owner = OwnerProfile::load_from(&OwnerProfile::path_for_key(&path))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(owner.user_id, id_b);
    }

    #[tokio::test]
    async fn rotate_owner_refuses_unreadable_key_without_force_and_allows_with_force() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("user.key");
        create(Some(path.clone()), Some(SEED_A), false)
            .await
            .unwrap();
        std::fs::write(&path, b"corrupt-key-bytes").unwrap();

        let err = create_with_force(Some(path.clone()), Some(SEED_B), true, false)
            .await
            .expect_err("rotating over an unreadable key without --force must refuse");
        let msg = err.to_string();
        let adopt_pos = msg
            .find("x0x user-id adopt")
            .expect("error must name `x0x user-id adopt`");
        let rotate_pos = msg
            .find("--rotate-owner")
            .expect("error must name `--rotate-owner`");
        let force_pos = msg.find("--force").expect("error must name `--force`");
        assert!(
            adopt_pos < rotate_pos && adopt_pos < force_pos,
            "error must name `x0x user-id adopt` first: {msg}"
        );
        assert!(
            msg.contains("generates a NEW key") && msg.contains("overwrites user.key"),
            "error must state that --rotate-owner generates a NEW key and overwrites user.key: {msg}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"corrupt-key-bytes");

        create_with_force(Some(path.clone()), Some(SEED_B), true, true)
            .await
            .expect("rotating over an unreadable key with --force must succeed");
        let id_b = hex::encode(
            load_user_keypair_from(&path)
                .await
                .unwrap()
                .user_id()
                .as_bytes(),
        );
        let owner = OwnerProfile::load_from(&OwnerProfile::path_for_key(&path))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(owner.user_id, id_b);
    }

    #[tokio::test]
    async fn rotate_owner_refuses_unrecorded_key_without_force() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("user.key");
        let src_dir = tempfile::tempdir().unwrap();
        let src_path = src_dir.path().join("user.key");
        create(Some(src_path.clone()), Some(SEED_A), false)
            .await
            .unwrap();
        let copied_bytes = std::fs::read(&src_path).unwrap();
        std::fs::write(&path, &copied_bytes).unwrap();

        let err = create_with_force(Some(path.clone()), Some(SEED_B), true, false)
            .await
            .expect_err("rotating over an unrecorded user.key without --force must refuse");
        let msg = err.to_string();
        let adopt_pos = msg
            .find("x0x user-id adopt")
            .expect("error must name `x0x user-id adopt`");
        let rotate_pos = msg
            .find("--rotate-owner")
            .expect("error must name `--rotate-owner`");
        assert!(
            adopt_pos < rotate_pos,
            "error must name `x0x user-id adopt` first: {msg}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), copied_bytes);

        create_with_force(Some(path.clone()), Some(SEED_B), true, true)
            .await
            .expect("rotating over an unrecorded user.key with --force must succeed");
    }

    #[tokio::test]
    async fn rotate_owner_on_fresh_install_needs_no_force() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("user.key");

        create_with_force(Some(path.clone()), Some(SEED_A), true, false)
            .await
            .expect("fresh install with --rotate-owner needs no --force");
        assert!(path.is_file());
        assert!(OwnerProfile::load_from(&OwnerProfile::path_for_key(&path))
            .await
            .unwrap()
            .is_some());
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
}
