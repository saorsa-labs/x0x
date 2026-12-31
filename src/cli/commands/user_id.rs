//! User identity CLI commands.

use anyhow::{Context, Result};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::cli::commands::recovery_io::{
    harden_process_memory, show_and_confirm_new_phrase, SecretPrompter,
};
use x0x_api::{daemon_paths, owner_quarantine};
use x0x_identity::identity::UserKeypair;
use x0x_identity::profile::{KeySource, OwnerProfile, KEY_SOURCE_PHRASE_V1};
use x0x_identity::recovery;
use x0x_identity::storage::{load_user_keypair_from, save_user_keypair_to};
use x0x_identity::KeyError;
use zeroize::Zeroizing;

pub(crate) fn short_id(user_id: &str) -> String {
    match user_id.get(..12) {
        Some(head) => format!("{head}…"),
        None => user_id.to_string(),
    }
}

pub use x0x_api::owner_quarantine::QuarantineReport;

fn resolve_daemon_data_dir_in(
    config_base: Option<&Path>,
    data_base: Option<&Path>,
    name: Option<&str>,
) -> PathBuf {
    daemon_paths::resolve_daemon_data_dir_with(config_base, data_base, name, |text| {
        let parsed = toml::from_str::<toml::Table>(text).ok();
        let instance_name = parsed
            .as_ref()
            .and_then(|t| t.get("instance_name"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        let data_dir = parsed
            .as_ref()
            .and_then(|t| t.get("data_dir"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        (instance_name, data_dir)
    })
}

pub(crate) fn resolve_daemon_data_dir(name: Option<&str>) -> PathBuf {
    resolve_daemon_data_dir_in(
        dirs::config_dir().as_deref(),
        dirs::data_dir().as_deref(),
        name,
    )
}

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

/// What to do after a running x0xd created or returned the owner through
/// `POST /agent/user-id`. The key is live, but owner sync starts only at
/// start-up, so owner commands stay `409` until a restart.
pub fn live_create_notice(instance: Option<&str>, restart_required: bool) -> String {
    if !restart_required {
        return "x0xd loaded the user key live; no restart is needed.".to_string();
    }
    let sel = instance
        .map(|name| format!(" --name {name}"))
        .unwrap_or_default();
    format!(
        "x0xd loaded the user key live, but owner sync, device enrolment and \
         `x0x{sel} owner machines` start only after a restart: `x0x{sel} stop`, \
         then `x0x{sel} start`."
    )
}

/// Format a 64-hex `UserId` as its four-word identity + short hex id (`word-word-word-word (12chars…)`).
pub fn format_owner_label(user_id_hex: &str) -> String {
    match four_word_networking::IdentityEncoder::new()
        .encode_hex(user_id_hex)
        .ok()
        .map(|w| w.to_string())
    {
        Some(words) => format!("{words} ({})", short_id(user_id_hex)),
        None => short_id(user_id_hex),
    }
}

/// Post-create notice tailored to the [`KeySource`].
pub fn post_create_notice_for_source(
    path: &std::path::Path,
    instance: Option<&str>,
    daemon_running: bool,
    source: KeySource,
    user_id: Option<&str>,
) -> String {
    match source {
        KeySource::Random | KeySource::Seed => post_create_notice(path, instance, daemon_running),
        KeySource::NewPhrase | KeySource::RecoverPhrase => {
            let sel = instance
                .map(|name| format!(" --name {name}"))
                .unwrap_or_default();
            let key = path.display();
            let verb = if source == KeySource::RecoverPhrase {
                "Recovered"
            } else {
                "Created"
            };
            let owner_line = if source == KeySource::RecoverPhrase {
                user_id
                    .map(|uid| {
                        format!(
                            "Derived owner: {} (compare with your other machines)\n",
                            format_owner_label(uid)
                        )
                    })
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let next = if daemon_running {
                format!(
                    "x0xd is running and reads the owner key only at start-up. \
                     Restart it to load the key: `x0x{sel} stop`, then `x0x{sel} start`."
                )
            } else {
                format!("x0xd reads the owner key at start-up. The next `x0x{sel} start` loads it.")
            };
            format!(
                "{verb} user identity keypair at {key}\n\
                 {owner_line}\
                 Your 24-word recovery phrase re-derives this same owner offline on any machine; x0x does not store the phrase.\n\
                 {next}"
            )
        }
    }
}

/// Whether a daemon for this instance is listening now, so
/// `user-id create` can say a restart is needed.
pub fn daemon_running(instance: Option<&str>) -> bool {
    daemon_listening(instance)
}

pub fn daemon_running_with_data_dir(
    data_dir_override: Option<&Path>,
    instance: Option<&str>,
) -> bool {
    if let Some(dir) = data_dir_override.filter(|p| !p.as_os_str().is_empty()) {
        return daemon_listening_at_port_file(&dir.join("api.port"));
    }
    daemon_listening(instance)
}

pub fn daemon_live_in_data_dir(data_dir: &Path) -> bool {
    match registered_daemon_probes() {
        Some(probes) => daemon_alive(data_dir, &probes),
        None => daemon_listening_in_data_dir(data_dir),
    }
}

pub fn daemon_live_for_instance(instance: Option<&str>) -> bool {
    daemon_live_in_data_dir(&resolve_daemon_data_dir(instance))
}

pub fn same_data_dir_as_instance(data_dir: &Path, instance: Option<&str>) -> bool {
    same_file_path(data_dir, &resolve_daemon_data_dir(instance))
}

/// Best-effort check that a daemon for this instance is
/// listening on the address in its `api.port` file. A stale file from a
/// crashed daemon fails the connect, so it does not count as running.
fn port_file_path_in(
    config_base: Option<&Path>,
    data_base: Option<&Path>,
    name: Option<&str>,
) -> PathBuf {
    resolve_daemon_data_dir_in(config_base, data_base, name).join("api.port")
}

fn daemon_listening_in(
    config_base: Option<&Path>,
    data_base: Option<&Path>,
    name: Option<&str>,
) -> bool {
    daemon_listening_at_port_file(&port_file_path_in(config_base, data_base, name))
}

fn daemon_listening_at_port_file(port_file: &Path) -> bool {
    let Ok(addr) = std::fs::read_to_string(port_file) else {
        return false;
    };
    let Ok(addr) = addr.trim().parse::<std::net::SocketAddr>() else {
        return false;
    };
    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300)).is_ok()
}

fn daemon_listening(name: Option<&str>) -> bool {
    daemon_listening_in(
        dirs::config_dir().as_deref(),
        dirs::data_dir().as_deref(),
        name,
    )
}

pub(crate) fn port_file_path(name: Option<&str>) -> Result<std::path::PathBuf> {
    Ok(resolve_daemon_data_dir(name).join("api.port"))
}

pub fn resolve_sync_data_dir(
    path: Option<&std::path::Path>,
    name: Option<&str>,
) -> Option<PathBuf> {
    resolve_sync_data_dir_with(None, path, name)
}

pub fn resolve_sync_data_dir_with(
    data_dir_override: Option<&std::path::Path>,
    path: Option<&std::path::Path>,
    name: Option<&str>,
) -> Option<PathBuf> {
    resolve_sync_data_dir_in_with(
        data_dir_override,
        path,
        name,
        default_user_key_path().ok().as_deref(),
        name.and_then(|instance| instance_user_key_path(instance).ok())
            .as_deref(),
        dirs::config_dir().as_deref(),
        dirs::data_dir().as_deref(),
    )
}

#[cfg(test)]
pub(crate) fn resolve_sync_data_dir_in(
    path: Option<&std::path::Path>,
    name: Option<&str>,
    default_key_path: Option<&std::path::Path>,
    instance_key_path: Option<&std::path::Path>,
    config_base: Option<&std::path::Path>,
    data_base: Option<&std::path::Path>,
) -> Option<PathBuf> {
    resolve_sync_data_dir_in_with(
        None,
        path,
        name,
        default_key_path,
        instance_key_path,
        config_base,
        data_base,
    )
}

pub(crate) fn resolve_sync_data_dir_in_with(
    data_dir_override: Option<&std::path::Path>,
    path: Option<&std::path::Path>,
    name: Option<&str>,
    default_key_path: Option<&std::path::Path>,
    instance_key_path: Option<&std::path::Path>,
    config_base: Option<&std::path::Path>,
    data_base: Option<&std::path::Path>,
) -> Option<PathBuf> {
    let daemon_dir = |inst: Option<&str>| {
        data_dir_override
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| resolve_daemon_data_dir_in(config_base, data_base, inst))
    };
    match (path, name) {
        (Some(p), None) if default_key_path == Some(p) => Some(daemon_dir(None)),
        (Some(p), Some(instance)) if instance_key_path == Some(p) => {
            Some(daemon_dir(Some(instance)))
        }
        (Some(p), _) => p.parent().map(std::path::Path::to_path_buf),
        (None, _) => Some(daemon_dir(name)),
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

pub(crate) struct RotateLock {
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
    pub(crate) async fn acquire(key_path: &std::path::Path) -> Result<Self> {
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
    create_with_data_dir(output, None, from_seed_hex, rotate_owner, force)
        .await
        .map(|(path, _)| path)
}

/// Create or rotate a user identity keypair, quarantining foreign-owner sync state under `data_dir` on `--rotate-owner`.
pub async fn create_with_data_dir(
    output: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    from_seed_hex: Option<&str>,
    rotate_owner: bool,
    force: bool,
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
            Some(resolve_daemon_data_dir(None))
        }
    });

    let keypair = match from_seed_hex {
        Some(hex_seed) => derive_keypair_from_hex_seed(hex_seed)?,
        None => UserKeypair::generate()
            .map_err(|e| anyhow::anyhow!("failed to generate user keypair: {e}"))?,
    };
    let source = if from_seed_hex.is_some() {
        KeySource::Seed
    } else {
        KeySource::Random
    };
    write_keypair_with_data_dir(
        path,
        sync_data_dir,
        &keypair,
        source,
        rotate_owner,
        force,
        false,
    )
    .await
}

fn derive_keypair_from_hex_seed(hex_seed: &str) -> Result<UserKeypair> {
    let bytes = Zeroizing::new(
        hex::decode(hex_seed.trim())
            .context("seed must be hex (64 hex chars encoding 32 bytes)")?,
    );
    let seed_slice: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        anyhow::anyhow!(
            "seed must encode exactly 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        )
    })?;
    let seed = Zeroizing::new(seed_slice);
    UserKeypair::from_seed(&seed)
        .map_err(|e| anyhow::anyhow!("failed to derive user keypair from seed: {e}"))
}

fn resolve_target_and_sync_dir(
    output: Option<PathBuf>,
    data_dir: Option<PathBuf>,
) -> Result<(PathBuf, Option<PathBuf>)> {
    let custom_output = output.is_some();
    let path = match output {
        Some(path) => path,
        None => default_user_key_path()?,
    };
    let sync_data_dir = data_dir.or_else(|| {
        if custom_output {
            path.parent().map(std::path::Path::to_path_buf)
        } else {
            Some(resolve_daemon_data_dir(None))
        }
    });
    Ok((path, sync_data_dir))
}

/// Generate a fresh 24-word recovery-phrase-backed owner identity (`--phrase`).
///
/// Validates terminal availability and ensures no existing owner/key is present
/// before generating entropy or acquiring any lock or creating any directory.
pub async fn create_phrase_with_data_dir(
    output: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    prompter: &mut dyn SecretPrompter,
) -> Result<(PathBuf, Option<QuarantineReport>)> {
    harden_process_memory();
    if !prompter.has_secret_terminal() {
        anyhow::bail!(
            "a recovery phrase can only be shown on an interactive terminal (no controlling terminal available); nothing was written"
        );
    }
    let (path, sync_data_dir) = resolve_target_and_sync_dir(output, data_dir)?;
    let owner_path = OwnerProfile::path_for_key(&path);
    if let Some(owner) = OwnerProfile::load_from(&owner_path)
        .await
        .with_context(|| format!("failed to read owner profile at {}", owner_path.display()))?
    {
        anyhow::bail!(
            "refusing --phrase: this install already has owner {} at {}; nothing was written",
            short_id(&owner.user_id),
            owner_path.display()
        );
    }
    if tokio::fs::try_exists(&path).await.unwrap_or(false) {
        anyhow::bail!(
            "refusing --phrase: user key already exists at {}; nothing was written",
            path.display()
        );
    }

    let (phrase, entropy) = recovery::generate();
    let keypair = recovery::derive_owner(&entropy)?;
    drop(entropy);
    show_and_confirm_new_phrase(&phrase, prompter)?;
    drop(phrase);

    write_keypair_with_data_dir(
        path,
        sync_data_dir,
        &keypair,
        KeySource::NewPhrase,
        false,
        false,
        false,
    )
    .await
}

/// Recover an existing owner identity from a 24-word recovery phrase (`--recover`).
///
/// Parses, checksum-verifies, and derives the `UserId` BEFORE acquiring any lock
/// or creating any directory or file. Refuses on mismatch with `owner.json` or
/// `user.key`, and is idempotent when the same identity is already installed.
pub async fn create_recover_with_data_dir(
    output: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    prompter: &mut dyn SecretPrompter,
) -> Result<(PathBuf, Option<QuarantineReport>)> {
    harden_process_memory();
    let raw = prompter.read_recovery_phrase()?;
    let entropy = recovery::parse(&raw)?;
    drop(raw);
    let keypair = recovery::derive_owner(&entropy)?;
    drop(entropy);

    let (path, sync_data_dir) = resolve_target_and_sync_dir(output, data_dir)?;
    let new_user_id = hex::encode(keypair.user_id().as_bytes());
    let owner_path = OwnerProfile::path_for_key(&path);
    let existing_owner = OwnerProfile::load_from(&owner_path)
        .await
        .with_context(|| format!("failed to read owner profile at {}", owner_path.display()))?;
    if let Some(owner) = &existing_owner {
        if owner.user_id != new_user_id {
            anyhow::bail!(
                "refusing to recover owner {} into install owned by {} (one owner per install, ADR-0036); nothing was written",
                short_id(&new_user_id),
                short_id(&owner.user_id)
            );
        }
    }
    let key_exists = tokio::fs::try_exists(&path).await.unwrap_or(false);
    if key_exists {
        let existing_key = load_user_keypair_from(&path).await.map_err(|e| {
            anyhow::anyhow!(
                "existing user key at {} is unreadable ({e}); nothing was written",
                path.display()
            )
        })?;
        let existing_id = hex::encode(existing_key.user_id().as_bytes());
        if existing_id != new_user_id {
            anyhow::bail!(
                "refusing to overwrite user key {} with recovered owner {} (one owner per install, ADR-0036); nothing was written",
                short_id(&existing_id),
                short_id(&new_user_id)
            );
        }
        if existing_owner.as_ref().is_some_and(|o| {
            o.user_id == new_user_id && o.key_source.as_deref() == Some(KEY_SOURCE_PHRASE_V1)
        }) {
            return Ok((path, None));
        }
    }

    write_keypair_with_data_dir(
        path,
        sync_data_dir,
        &keypair,
        KeySource::RecoverPhrase,
        false,
        false,
        key_exists,
    )
    .await
}

/// Derive an owner identity from a 64-hex seed read from TTY/stdin (`--from-seed-stdin`).
pub async fn create_from_seed_stdin_with_data_dir(
    output: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    rotate_owner: bool,
    force: bool,
    prompter: &mut dyn SecretPrompter,
) -> Result<(PathBuf, Option<QuarantineReport>)> {
    harden_process_memory();
    let raw = prompter.read_seed_hex()?;
    let keypair = derive_keypair_from_hex_seed(&raw)?;
    drop(raw);
    let (path, sync_data_dir) = resolve_target_and_sync_dir(output, data_dir)?;
    write_keypair_with_data_dir(
        path,
        sync_data_dir,
        &keypair,
        KeySource::Seed,
        rotate_owner,
        force,
        false,
    )
    .await
}

/// Read the 64-hex seed for the online --from-seed-stdin path (#2416)
/// without writing anything, so the caller can send it to the running
/// daemon's POST /agent/user-id and reuse the same value for the local
/// fallback write if that daemon is older (404/405).
pub fn read_seed_hex_once(prompter: &mut dyn SecretPrompter) -> Result<Zeroizing<String>> {
    harden_process_memory();
    prompter.read_seed_hex()
}

/// Local create from an already-read 64-hex seed (#2416 fallback when the
/// running daemon has no POST /agent/user-id). Same writes as
/// --from-seed-stdin without rotation.
pub async fn create_from_seed_hex_with_data_dir(
    output: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    seed_hex: &str,
) -> Result<(PathBuf, Option<QuarantineReport>)> {
    let keypair = derive_keypair_from_hex_seed(seed_hex)?;
    let (path, sync_data_dir) = resolve_target_and_sync_dir(output, data_dir)?;
    write_keypair_with_data_dir(
        path,
        sync_data_dir,
        &keypair,
        KeySource::Seed,
        false,
        false,
        false,
    )
    .await
}

/// Write a pre-derived owner keypair under `RotateLock` and update `owner.json` (`key_source`).
pub(crate) async fn write_keypair_with_data_dir(
    path: PathBuf,
    sync_data_dir: Option<PathBuf>,
    keypair: &UserKeypair,
    source: KeySource,
    rotate_owner: bool,
    force: bool,
    skip_key_rewrite_if_matching: bool,
) -> Result<(PathBuf, Option<QuarantineReport>)> {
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
                "refusing to replace owner {} with {}: one owner per install (ADR-0036). \
                 To adopt an already-copied user.key, run `x0x user-id adopt`. \
                 To generate a NEW owner key and overwrite user.key, pass --rotate-owner; \
                 agent certificates are re-issued on the next daemon start.",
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
    let mut key_already_matches = false;
    if key_exists && !rotate_owner {
        let existing_key = load_user_keypair_from(&path).await.map_err(|e| {
            anyhow::anyhow!(
                "existing user key at {} is unreadable ({e}); if replacing with an \
                 already-copied key use `x0x user-id adopt <SOURCE_KEY>`, or pass \
                 --rotate-owner to generate a NEW key and overwrite user.key",
                path.display()
            )
        })?;
        let existing_id = hex::encode(existing_key.user_id().as_bytes());
        if existing_id != new_user_id {
            anyhow::bail!(
                "refusing to overwrite user key {} with a different identity {}: \
                 one owner per install (ADR-0036). To adopt an already-copied user.key, \
                 run `x0x user-id adopt`. To generate a NEW key and overwrite user.key, \
                 pass --rotate-owner; agent certificates are re-issued on the next daemon start.",
                existing_id,
                new_user_id
            );
        }
        key_already_matches = existing_id == new_user_id;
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
    if !(skip_key_rewrite_if_matching && key_already_matches) {
        save_user_keypair_to(keypair, &path)
            .await
            .with_context(|| format!("failed to write user keypair to {}", path.display()))?;
    }

    let quarantined = if rotate_owner {
        match sync_data_dir.as_deref() {
            Some(dir) => Some(
                owner_quarantine::quarantine_foreign_owner_state(
                    dir,
                    *keypair.user_id().as_bytes(),
                )
                .await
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
    let (human_name, existing_key_source, same_owner) = match existing_owner {
        Some(o) => {
            let same = o.user_id == new_user_id;
            (o.human_name, o.key_source, same)
        }
        None => (None, None, false),
    };
    let next_key_source = if rotate_owner || !same_owner {
        Some(source.owner_profile_tag().to_string())
    } else if matches!(source, KeySource::NewPhrase | KeySource::RecoverPhrase) {
        Some(KEY_SOURCE_PHRASE_V1.to_string())
    } else {
        existing_key_source.or_else(|| Some(source.owner_profile_tag().to_string()))
    };
    let owner = OwnerProfile {
        user_id: new_user_id,
        human_name,
        key_source: next_key_source,
    };
    owner
        .save_to(&owner_path)
        .await
        .with_context(|| format!("failed to write owner profile to {}", owner_path.display()))?;

    Ok((path, quarantined))
}

/// Outcome of ensure_owner_live: the owner key the daemon should use.
pub struct EnsuredOwner {
    /// The owner keypair now on disk.
    pub keypair: UserKeypair,
    /// Path of the user key file.
    pub path: PathBuf,
    /// True when this call wrote a new key; false when an owner already
    /// existed and was returned unchanged (idempotent).
    pub created: bool,
    /// The rotate lock, still held. The caller (POST /agent/user-id) keeps
    /// it until the agent certificate is persisted and the owner is bound
    /// live, so a concurrent CLI rotate cannot slip in between (#2416).
    #[allow(dead_code)] // held for its Drop: released after the live bind
    rotate_lock: RotateLock,
}

/// Why ensure_owner_live did not produce an owner key.
#[derive(Debug)]
pub enum EnsureOwnerError {
    /// The seed is not 64 hex chars encoding 32 bytes.
    InvalidSeed(String),
    /// A user id already exists and the seed names a different owner.
    IdentityMismatch {
        /// The existing owner.
        existing: String,
        /// The owner the seed derives.
        requested: String,
    },
    /// owner.json or user.key is unreadable, or the two disagree, or the
    /// recorded owner key is missing.
    StoreCorrupt(String),
    /// Another create/rotate holds the rotate lock.
    LockBusy(String),
    /// Writing the key or owner record failed.
    Persistence(String),
}

/// Create the install's owner key, or return the existing one (#2416,
/// POST /agent/user-id). Never overwrites or rotates: when user.key or
/// owner.json already records an owner, that owner is returned. Uses the
/// same rotate lock and atomic writes as the CLI create path.
///
/// With no seed and no existing key, a fresh random owner key is generated.
///
/// # Errors
/// See EnsureOwnerError.
///
/// bound_owner: the owner the running daemon is already bound to (its
/// live user key, or the issuer of a certificate-only device's agent
/// certificate). When set and this call would create a NEW owner (no key
/// and no owner record on disk), only a seed deriving that same owner is
/// accepted; anything else is refused before anything is written.
pub async fn ensure_owner_live(
    key_path: PathBuf,
    from_seed_hex: Option<&str>,
    bound_owner: Option<x0x_identity::identity::UserId>,
) -> std::result::Result<EnsuredOwner, EnsureOwnerError> {
    let seeded = match from_seed_hex {
        Some(hex_seed) => Some(
            derive_keypair_from_hex_seed(hex_seed)
                .map_err(|e| EnsureOwnerError::InvalidSeed(e.to_string()))?,
        ),
        None => None,
    };
    let _rotate_lock = match RotateLock::acquire(&key_path).await {
        Ok(lock) => lock,
        Err(e) => {
            let msg = e.to_string();
            // Only a lock held by another create/rotate is "busy"; other
            // failures (permissions, I/O) are persistence errors even if a
            // lock file happens to exist.
            if msg.contains("in progress") {
                return Err(EnsureOwnerError::LockBusy(msg));
            }
            return Err(EnsureOwnerError::Persistence(msg));
        }
    };

    let owner_path = OwnerProfile::path_for_key(&key_path);
    let existing_owner = OwnerProfile::load_from(&owner_path).await.map_err(|e| {
        EnsureOwnerError::StoreCorrupt(format!(
            "owner profile at {} is unreadable: {e}",
            owner_path.display()
        ))
    })?;
    let key_exists = tokio::fs::try_exists(&key_path).await.map_err(|e| {
        EnsureOwnerError::StoreCorrupt(format!(
            "cannot determine whether the user key exists at {}: {e}",
            key_path.display()
        ))
    })?;

    if key_exists {
        let existing = load_user_keypair_from(&key_path).await.map_err(|e| {
            EnsureOwnerError::StoreCorrupt(format!(
                "existing user key at {} is unreadable: {e}",
                key_path.display()
            ))
        })?;
        let existing_id = hex::encode(existing.user_id().as_bytes());
        if let Some(owner) = &existing_owner {
            if owner.user_id != existing_id {
                return Err(EnsureOwnerError::StoreCorrupt(format!(
                    "owner profile records {} but the user key is {}",
                    short_id(&owner.user_id),
                    short_id(&existing_id)
                )));
            }
        }
        if let Some(seeded) = &seeded {
            let requested = hex::encode(seeded.user_id().as_bytes());
            if requested != existing_id {
                return Err(EnsureOwnerError::IdentityMismatch {
                    existing: existing_id,
                    requested,
                });
            }
        }
        if existing_owner.is_none() {
            // Pre-ADR-0036 install: record the resident owner, as the
            // daemon does at start-up.
            let owner = OwnerProfile {
                user_id: existing_id,
                human_name: None,
                key_source: None,
            };
            owner.save_to(&owner_path).await.map_err(|e| {
                EnsureOwnerError::Persistence(format!(
                    "failed to write owner profile to {}: {e}",
                    owner_path.display()
                ))
            })?;
        }
        return Ok(EnsuredOwner {
            keypair: existing,
            path: key_path,
            created: false,
            rotate_lock: _rotate_lock,
        });
    }

    if let Some(owner) = &existing_owner {
        // The recorded owner's key is missing: restoring it needs the seed
        // of that same owner. Anything else would install a different owner.
        match &seeded {
            Some(seeded) if hex::encode(seeded.user_id().as_bytes()) == owner.user_id => {}
            Some(seeded) => {
                return Err(EnsureOwnerError::IdentityMismatch {
                    existing: owner.user_id.clone(),
                    requested: hex::encode(seeded.user_id().as_bytes()),
                });
            }
            None => {
                return Err(EnsureOwnerError::StoreCorrupt(format!(
                    "install is owned by {} but the user key is missing at {}",
                    short_id(&owner.user_id),
                    key_path.display()
                )));
            }
        }
    }

    if let Some(bound) = bound_owner {
        let bound_hex = hex::encode(bound.as_bytes());
        match &seeded {
            Some(seeded) if hex::encode(seeded.user_id().as_bytes()) == bound_hex => {}
            other => {
                return Err(EnsureOwnerError::IdentityMismatch {
                    existing: bound_hex,
                    requested: other
                        .as_ref()
                        .map(|kp| hex::encode(kp.user_id().as_bytes()))
                        .unwrap_or_else(|| "a new random owner".to_string()),
                });
            }
        }
    }

    let (keypair, source) = match seeded {
        Some(kp) => (kp, KeySource::Seed),
        None => (
            UserKeypair::generate().map_err(|e| {
                EnsureOwnerError::Persistence(format!("key generation failed: {e}"))
            })?,
            KeySource::Random,
        ),
    };
    save_user_keypair_to(&keypair, &key_path)
        .await
        .map_err(|e| {
            EnsureOwnerError::Persistence(format!(
                "failed to write user keypair to {}: {e}",
                key_path.display()
            ))
        })?;
    let owner = OwnerProfile {
        user_id: hex::encode(keypair.user_id().as_bytes()),
        human_name: existing_owner.and_then(|o| o.human_name),
        key_source: Some(source.owner_profile_tag().to_string()),
    };
    owner.save_to(&owner_path).await.map_err(|e| {
        EnsureOwnerError::Persistence(format!(
            "failed to write owner profile to {}: {e}",
            owner_path.display()
        ))
    })?;
    Ok(EnsuredOwner {
        keypair,
        path: key_path,
        created: true,
        rotate_lock: _rotate_lock,
    })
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
    /// Whether `owner.json` records a v1 recovery phrase (`"yes"`, `"no"`, or `"unknown"`).
    pub recoverable_from_phrase: &'static str,
    /// Present only when `--verify-phrase` is requested: whether the phrase derives `user_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phrase_matches: Option<bool>,
}

/// True when `path` does not exist and no `owner.json` is recorded beside it.
/// Used by `x0x user-id inspect` so a fresh install, which has no owner key
/// until `x0x setup`, is not reported as an error while an owned install whose
/// `user.key` is missing still fails loudly.
pub fn user_key_is_missing(path: &Path) -> bool {
    let key_not_found =
        matches!(std::fs::metadata(path), Err(err) if err.kind() == std::io::ErrorKind::NotFound);
    if !key_not_found {
        return false;
    }
    let owner_path = OwnerProfile::path_for_key(path);
    matches!(std::fs::metadata(&owner_path), Err(err) if err.kind() == std::io::ErrorKind::NotFound)
}

/// Plain message for `x0x user-id inspect` on a fresh install with no owner key.
pub const NO_OWNER_KEY_YET: &str = "no owner key yet; `x0x setup` creates one";

/// `x0x user-id inspect [PATH]` — read and validate a user identity file.
///
/// Pure local file operation: deserialises the file as a [`UserKeypair`] and
/// reports the derived `user_id` and four-word form. Never requires a running
/// daemon — the symmetric counterpart of `x0x user-id create`.
pub async fn inspect(input: Option<PathBuf>) -> Result<InspectReport> {
    let mut noop = crate::cli::commands::recovery_io::TtySecretPrompter;
    inspect_with_verify(input, false, &mut noop).await
}

/// `x0x user-id inspect [PATH] [--verify-phrase]` — optionally verify a 24-word
/// recovery phrase against the inspected `user.key` via `prompter`.
pub async fn inspect_with_verify(
    input: Option<PathBuf>,
    verify_phrase: bool,
    prompter: &mut dyn SecretPrompter,
) -> Result<InspectReport> {
    let path = match input {
        Some(path) => path,
        None => default_user_key_path()?,
    };

    let keypair = match load_user_keypair_from(&path).await {
        Ok(keypair) => keypair,
        Err(KeyError::Storage(err)) if err.kind() == std::io::ErrorKind::NotFound => {
            let owner_path = OwnerProfile::path_for_key(&path);
            match OwnerProfile::load_from(&owner_path).await {
                Ok(Some(owner)) => {
                    anyhow::bail!(
                        "install is owned by {} but the user key is missing at {}; restore it from backup or run `x0x user-id create --recover`",
                        short_id(&owner.user_id),
                        path.display()
                    );
                }
                Err(owner_err) => {
                    anyhow::bail!(
                        "owner profile at {} is unreadable ({owner_err}) and the user key is missing at {}",
                        owner_path.display(),
                        path.display()
                    );
                }
                Ok(None) => {
                    anyhow::bail!(
                        "no user identity file at {}; run `x0x setup` to create one, or `x0x user-id create --recover` for an existing owner",
                        path.display()
                    );
                }
            }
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

    let owner_path = OwnerProfile::path_for_key(&path);
    let recoverable_from_phrase = match OwnerProfile::load_from(&owner_path).await {
        Ok(Some(owner)) if owner.user_id == user_id => {
            OwnerProfile::recoverable_from_phrase(owner.key_source.as_deref())
        }
        _ => "unknown",
    };

    let phrase_matches = if verify_phrase {
        harden_process_memory();
        let raw = prompter.read_recovery_phrase()?;
        let entropy = recovery::parse(&raw)?;
        drop(raw);
        let derived = recovery::derive_owner(&entropy)?;
        drop(entropy);
        let derived_id = hex::encode(derived.user_id().as_bytes());
        Some(derived_id == user_id)
    } else {
        None
    };

    Ok(InspectReport {
        path: path.display().to_string(),
        user_id,
        user_words,
        valid: true,
        recoverable_from_phrase,
        phrase_matches,
    })
}

/// Report produced by `x0x user-id adopt`.
#[derive(Debug, serde::Serialize)]
pub struct AdoptReport {
    /// Target `user.key` path.
    pub path: String,
    /// Full hex-encoded adopted UserId.
    pub user_id: String,
    /// Four-word speakable form of the UserId, when derivable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_words: Option<String>,
    /// Previous recorded owner UserId when switching owners.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_user_id: Option<String>,
    /// Whether `owner.json` already recorded `user_id`.
    pub already_matched: bool,
    /// Whether a `<SOURCE_KEY>` file was copied into `path`.
    pub copied_source: bool,
    /// Quarantine directory path when foreign-owner sync state was moved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantine_dir: Option<String>,
    /// Number of foreign register records quarantined.
    pub quarantined_records: usize,
    /// Number of foreign device enrollments quarantined.
    pub quarantined_enrollments: usize,
    /// Number of foreign pending-apply entries quarantined.
    pub quarantined_pending_applies: usize,
    /// Number of foreign journal-intent entries quarantined.
    pub quarantined_journal_intents: usize,
}

fn confirm_owner_switch_tty(old_id: &str, new_id: &str, instance: Option<&str>) -> Result<bool> {
    confirm_owner_switch_with_tty(old_id, new_id, instance, std::io::stdin().is_terminal())
}

pub(crate) fn confirm_owner_switch_with_tty(
    old_id: &str,
    new_id: &str,
    instance: Option<&str>,
    is_tty: bool,
) -> Result<bool> {
    if !is_tty {
        let sel = instance
            .map(|name| format!(" --name {name}"))
            .unwrap_or_default();
        anyhow::bail!(
            "refusing to switch owner from {old_id} to {new_id} without an interactive terminal; \
             re-run `x0x{sel} user-id adopt --yes` to confirm"
        );
    }
    let mut stderr = std::io::stderr();
    writeln!(
        stderr,
        "This will switch install owner from {old_id} to {new_id} and quarantine foreign-owner sync state."
    )?;
    write!(stderr, "Continue? [y/N] ")?;
    stderr.flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let trimmed = line.trim().to_ascii_lowercase();
    Ok(matches!(trimmed.as_str(), "y" | "yes"))
}

fn same_file_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Why `x0x user-id adopt` must not change the owner now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdoptBlocker {
    /// A supervisor runs x0xd or would start it again.
    Supervised,
    /// An x0xd process runs without a supervisor, or something holds the
    /// data directory's instance lock.
    Unsupervised,
}

/// How a local daemon was asked to stop by the handover path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopMethod {
    LocalApi,
    #[cfg(unix)]
    Sigterm,
    #[cfg(any(windows, test))]
    WindowsTcpHandover,
}

/// Receipt returned when a local daemon was asked to stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StopAsked {
    pub(crate) initial_pid: Option<u32>,
    pub(crate) method: StopMethod,
}

/// Result of asking a local daemon directory to stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StopOutcome {
    /// No process holds `instance.lock`.
    NotRunning,
    /// The running daemon was asked to stop.
    Asked(StopAsked),
}

pub(crate) type StopFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<StopOutcome>> + Send + 'a>>;
pub(crate) type WaitStoppedFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>;

/// The checks for a running x0xd that only core can make. Core registers them
/// at start-up, because CLI code must not depend on core.
#[derive(Clone, Copy)]
pub(crate) struct DaemonProbes {
    /// Whether a supervisor runs the named instance or would start it again.
    pub(crate) supervisor_would_respawn: fn(Option<&str>, &Path) -> bool,
    /// The pid of the live x0xd recorded in a data directory.
    pub(crate) live_pid: fn(&Path) -> Option<u32>,
    /// Whether a process holds the instance lock of a data directory. An
    /// error means that the lock state is unknown.
    pub(crate) instance_lock_held: fn(&Path) -> std::io::Result<bool>,
    /// Ask the local daemon owning `instance_dir` to stop via socket/pipe or
    /// platform handover.
    pub(crate) request_stop: for<'a> fn(&'a Path) -> StopFuture<'a>,
    /// Wait until the daemon owning `instance_dir` has stopped (using the lock).
    pub(crate) wait_stopped:
        for<'a> fn(&'a Path, &'a StopAsked, std::time::Duration) -> WaitStoppedFuture<'a>,
}

static DAEMON_PROBES: OnceLock<DaemonProbes> = OnceLock::new();

/// Register core's checks. The first registration in a process wins.
pub(crate) fn register_daemon_probes(probes: DaemonProbes) {
    let _ = DAEMON_PROBES.set(probes);
}

pub(crate) fn registered_daemon_probes() -> Option<DaemonProbes> {
    DAEMON_PROBES.get().copied()
}

/// Without the checks, a command that changes the owner cannot know that x0xd
/// is stopped, so it refuses.
pub(crate) fn require_daemon_probes(
    probes: Option<DaemonProbes>,
    action: &str,
) -> Result<DaemonProbes> {
    probes.with_context(|| {
        format!("cannot {action}: the checks for a running x0xd are not registered in this process")
    })
}

/// x0xd reads the owner key at start-up only. A live process counts even
/// when it does not listen, as during start-up and shutdown.
pub(crate) fn adopt_blocker(
    name: Option<&str>,
    data_dir: &Path,
    probes: &DaemonProbes,
) -> Option<AdoptBlocker> {
    if (probes.supervisor_would_respawn)(name, data_dir) {
        Some(AdoptBlocker::Supervised)
    } else if (probes.live_pid)(data_dir).is_some()
        || daemon_listening_in_data_dir(data_dir)
        || instance_lock_blocks_adopt(data_dir, probes)
    {
        Some(AdoptBlocker::Unsupervised)
    } else {
        None
    }
}

/// Whether an x0xd uses `data_dir`, listening or not. A lock that cannot be
/// checked counts as held.
pub(crate) fn daemon_alive(data_dir: &Path, probes: &DaemonProbes) -> bool {
    (probes.live_pid)(data_dir).is_some()
        || daemon_listening_in_data_dir(data_dir)
        || (probes.instance_lock_held)(data_dir).unwrap_or(true)
}

pub(crate) fn daemon_listening_in_data_dir(data_dir: &Path) -> bool {
    daemon_listening_at_port_file(&data_dir.join("api.port"))
}

/// The kernel lock also reveals a holder that the pid check cannot: on
/// Windows, without a recorded pid, or in a process not named `x0xd`. A lock
/// that cannot be checked blocks too.
fn instance_lock_blocks_adopt(data_dir: &Path, probes: &DaemonProbes) -> bool {
    (probes.instance_lock_held)(data_dir).unwrap_or_else(|error| {
        eprintln!(
            "warning: cannot check the x0xd instance lock in {} ({error}); assuming that x0xd \
             is running",
            data_dir.display()
        );
        true
    })
}

pub fn format_stop_selector(data_dir_override: Option<&Path>, instance: Option<&str>) -> String {
    let mut sel = String::new();
    if let Some(dir) = data_dir_override.filter(|p| !p.as_os_str().is_empty()) {
        let word = crate::cli::commands::setup::shell_word(&dir.display().to_string());
        sel.push_str(&format!(" --data-dir {word}"));
    }
    if let Some(name) = instance {
        sel.push_str(&format!(" --name {name}"));
    }
    sel
}

fn refuse_adopt_if(
    blocker: Option<AdoptBlocker>,
    instance: Option<&str>,
    data_dir_override: Option<&Path>,
) -> Result<()> {
    match blocker {
        None => Ok(()),
        Some(AdoptBlocker::Supervised) => {
            let sel = format_stop_selector(None, instance);
            anyhow::bail!(
                "cannot adopt user identity while x0xd is running or autostart would start it again; \
                 stop it first with `x0x{sel} stop --for-good`, then retry"
            );
        }
        Some(AdoptBlocker::Unsupervised) => {
            let sel = format_stop_selector(data_dir_override, instance);
            anyhow::bail!(
                "cannot adopt user identity while x0xd is running; stop it first with `x0x{sel} \
                 stop`, then retry once it has exited"
            );
        }
    }
}

/// Adopt an existing `user.key` or copy `<SOURCE_KEY>` as this install's owner identity.
pub async fn adopt(
    source_key: Option<&Path>,
    instance: Option<&str>,
    yes: bool,
) -> Result<AdoptReport> {
    adopt_with_data_dir(None, source_key, instance, yes).await
}

pub async fn adopt_with_data_dir(
    data_dir_override: Option<&Path>,
    source_key: Option<&Path>,
    instance: Option<&str>,
    yes: bool,
) -> Result<AdoptReport> {
    let probes = require_daemon_probes(registered_daemon_probes(), "adopt user identity")?;
    let target_key_path = match instance {
        Some(name) => instance_user_key_path(name)?,
        None => default_user_key_path()?,
    };
    let default_data_dir = resolve_daemon_data_dir(instance);
    let override_dir = data_dir_override
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .filter(|dir| !same_file_path(dir, &default_data_dir));
    let extra_quarantine_dir = override_dir.as_ref().map(|_| default_data_dir.clone());
    let primary_data_dir = override_dir
        .clone()
        .unwrap_or_else(|| default_data_dir.clone());
    adopt_with_dirs(
        target_key_path,
        primary_data_dir,
        extra_quarantine_dir,
        source_key,
        instance,
        yes,
        |name| {
            if let Some(blocker) = adopt_blocker(name, &default_data_dir, &probes) {
                return Some((blocker, None));
            }
            if let Some(ref custom) = override_dir {
                if let Some(blocker) = adopt_blocker(name, custom, &probes) {
                    return Some((blocker, Some(custom.clone())));
                }
            }
            None
        },
        |old_id, new_id| confirm_owner_switch_tty(old_id, new_id, instance),
    )
    .await
}

#[cfg(test)]
pub(crate) async fn adopt_with<F, C>(
    target_key_path: PathBuf,
    data_dir: PathBuf,
    source_key: Option<&Path>,
    instance: Option<&str>,
    yes: bool,
    find_blocker: F,
    confirm_switch: C,
) -> Result<AdoptReport>
where
    F: Fn(Option<&str>) -> Option<AdoptBlocker>,
    C: FnOnce(&str, &str) -> Result<bool>,
{
    adopt_with_dirs(
        target_key_path,
        data_dir,
        None,
        source_key,
        instance,
        yes,
        |name| find_blocker(name).map(|b| (b, None)),
        confirm_switch,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn adopt_with_dirs<F, C>(
    target_key_path: PathBuf,
    data_dir: PathBuf,
    extra_quarantine_dir: Option<PathBuf>,
    source_key: Option<&Path>,
    instance: Option<&str>,
    yes: bool,
    find_blocker: F,
    confirm_switch: C,
) -> Result<AdoptReport>
where
    F: Fn(Option<&str>) -> Option<(AdoptBlocker, Option<PathBuf>)>,
    C: FnOnce(&str, &str) -> Result<bool>,
{
    if let Some((blocker, dir)) = find_blocker(instance) {
        refuse_adopt_if(Some(blocker), instance, dir.as_deref())?;
    }

    let _rotate_lock = RotateLock::acquire(&target_key_path).await?;

    let read_path = source_key.unwrap_or(target_key_path.as_path());
    let keypair = load_user_keypair_from(read_path)
        .await
        .with_context(|| format!("invalid user identity file {}", read_path.display()))?;
    let new_user_id = hex::encode(keypair.user_id().as_bytes());
    let user_words = four_word_networking::IdentityEncoder::new()
        .encode_hex(&new_user_id)
        .ok()
        .map(|w| w.to_string());

    let owner_path = OwnerProfile::path_for_key(&target_key_path);
    let existing_owner = OwnerProfile::load_from(&owner_path)
        .await
        .with_context(|| format!("failed to read owner profile at {}", owner_path.display()))?;

    let already_matched = existing_owner
        .as_ref()
        .is_some_and(|owner| owner.user_id == new_user_id);
    let previous_user_id = existing_owner
        .as_ref()
        .filter(|owner| owner.user_id != new_user_id)
        .map(|owner| owner.user_id.clone());

    if let Some(old_id) = previous_user_id.as_deref() {
        if !yes && !confirm_switch(old_id, &new_user_id)? {
            anyhow::bail!("aborted owner switch from {old_id} to {new_user_id}");
        }
    }

    // The confirmation prompt can take any time, and x0xd may start during it.
    if let Some((blocker, dir)) = find_blocker(instance) {
        refuse_adopt_if(Some(blocker), instance, dir.as_deref())?;
    }

    let copied_source = match source_key {
        Some(src) if !same_file_path(src, &target_key_path) => {
            save_user_keypair_to(&keypair, &target_key_path)
                .await
                .with_context(|| {
                    format!(
                        "failed to write user keypair to {}",
                        target_key_path.display()
                    )
                })?;
            true
        }
        _ => false,
    };

    let mut quarantined =
        owner_quarantine::quarantine_foreign_owner_state(&data_dir, *keypair.user_id().as_bytes())
            .await
            .map_err(|e| anyhow::anyhow!("failed to quarantine foreign owner sync state: {e}"))?;
    if let Some(extra_dir) = extra_quarantine_dir.as_deref().filter(|d| d.exists()) {
        let extra = owner_quarantine::quarantine_foreign_owner_state(
            extra_dir,
            *keypair.user_id().as_bytes(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("failed to quarantine foreign owner sync state: {e}"))?;
        if quarantined.quarantine_dir.is_none() {
            quarantined.quarantine_dir = extra.quarantine_dir;
        }
        quarantined.records_moved += extra.records_moved;
        quarantined.enrollments_moved += extra.enrollments_moved;
        quarantined.pending_applies_moved += extra.pending_applies_moved;
        quarantined.journal_intents_moved += extra.journal_intents_moved;
    }

    if !already_matched {
        let owner = OwnerProfile {
            user_id: new_user_id.clone(),
            human_name: None,
            key_source: None,
        };
        owner.save_to(&owner_path).await.with_context(|| {
            format!("failed to write owner profile to {}", owner_path.display())
        })?;
    }

    Ok(AdoptReport {
        path: target_key_path.display().to_string(),
        user_id: new_user_id,
        user_words,
        previous_user_id,
        already_matched,
        copied_source,
        quarantine_dir: quarantined.quarantine_dir.map(|p| p.display().to_string()),
        quarantined_records: quarantined.records_moved,
        quarantined_enrollments: quarantined.enrollments_moved,
        quarantined_pending_applies: quarantined.pending_applies_moved,
        quarantined_journal_intents: quarantined.journal_intents_moved,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::commands::test_support::AdoptFixture;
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
            msg.contains("x0x setup"),
            "missing file error must mention setup: {msg}"
        );
        assert!(
            !msg.contains("--phrase"),
            "missing file error must not suggest a recovery phrase: {msg}"
        );
        assert!(
            !msg.contains("invalid user identity file"),
            "missing file must not be reported as invalid: {msg}"
        );
    }

    #[test]
    fn default_missing_owner_key_is_detected_without_treating_a_present_file_as_missing() {
        let temp_dir = tempfile::tempdir().expect("tmpdir");
        let missing = temp_dir.path().join("user.key");
        assert!(user_key_is_missing(&missing));

        let owner_path = OwnerProfile::path_for_key(&missing);
        std::fs::write(&owner_path, br#"{"user_id":"deadbeef"}"#).expect("write owner.json");
        assert!(
            !user_key_is_missing(&missing),
            "owned install with missing user.key must not be treated as a fresh install"
        );
        std::fs::remove_file(&owner_path).expect("remove owner.json");
        assert!(user_key_is_missing(&missing));

        std::fs::write(&missing, b"present").expect("write");
        assert!(!user_key_is_missing(&missing));
        assert!(NO_OWNER_KEY_YET.contains("x0x setup"));
        assert!(!NO_OWNER_KEY_YET.contains("--phrase"));
    }

    #[tokio::test]
    async fn inspect_reports_error_when_owner_json_exists_without_user_key() {
        let temp_dir = tempfile::tempdir().expect("tmpdir");
        let key_path = temp_dir.path().join("user.key");
        let owner_path = OwnerProfile::path_for_key(&key_path);
        let owner = OwnerProfile {
            user_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            human_name: None,
            key_source: Some(x0x_identity::profile::KEY_SOURCE_PHRASE_V1.to_string()),
        };
        owner.save_to(&owner_path).await.expect("save owner.json");

        assert!(!user_key_is_missing(&key_path));
        let err = inspect(Some(key_path.clone()))
            .await
            .expect_err("owned install missing user.key must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("install is owned by 0123456789ab"),
            "unexpected error: {msg}"
        );
        assert!(
            msg.contains(&format!("user key is missing at {}", key_path.display())),
            "unexpected error: {msg}"
        );

        std::fs::write(&owner_path, b"not-json").expect("write corrupt owner.json");
        assert!(!user_key_is_missing(&key_path));
        let corrupt_err = inspect(Some(key_path))
            .await
            .expect_err("corrupt owner.json with missing user.key must fail");
        let corrupt_msg = format!("{corrupt_err:#}");
        assert!(
            corrupt_msg.contains("unreadable") && corrupt_msg.contains("user key is missing"),
            "unexpected error: {corrupt_msg}"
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

    #[test]
    fn live_create_notice_names_the_restart_only_when_required() {
        let notice = live_create_notice(Some("alice"), true);
        assert!(
            notice.contains("`x0x --name alice stop`, then `x0x --name alice start`"),
            "{notice}"
        );
        assert!(notice.contains("owner sync"), "{notice}");
        let live = live_create_notice(None, false);
        assert!(live.contains("no restart is needed"), "{live}");
        assert!(!live.contains("x0x stop"), "{live}");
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

    #[test]
    fn post_create_notice_for_recover_prints_derived_owner_label() {
        let path = std::path::Path::new("/home/u/.x0x/user.key");
        let uid = "0deee5c515e8d6b885d6ca771ea602c86b5e4d75873bfedf25f071c1e2092c59";
        let words = four_word_networking::IdentityEncoder::new()
            .encode_hex(uid)
            .unwrap()
            .to_string();
        let notice =
            post_create_notice_for_source(path, None, false, KeySource::RecoverPhrase, Some(uid));
        assert!(
            notice.contains("Recovered user identity keypair"),
            "{notice}"
        );
        assert!(notice.contains("Derived owner:"), "{notice}");
        assert!(notice.contains(&words), "{notice}");
        assert!(notice.contains("0deee5c515e8…"), "{notice}");
    }

    #[tokio::test]
    async fn mismatch_create_wording_names_adopt_first_and_explains_rotate_overwrites() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("user.key");
        create(Some(path.clone()), Some(SEED_A), false)
            .await
            .unwrap();

        let err = create(Some(path), Some(SEED_B), false)
            .await
            .expect_err("different owner refuses")
            .to_string();
        let adopt_pos = err.find("x0x user-id adopt").expect("names adopt");
        let rotate_pos = err.find("--rotate-owner").expect("names rotate");
        assert!(adopt_pos < rotate_pos, "adopt must precede rotate: {err}");
        assert!(err.contains("NEW") && err.contains("overwrite"), "{err}");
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
        assert_eq!(resolved_unnamed, Some(resolve_daemon_data_dir(None)));
        assert_eq!(resolved_alice, Some(resolve_daemon_data_dir(Some("alice"))));
        assert_ne!(resolved_unnamed.as_deref(), Some(x0x_home.as_path()));
        assert_ne!(resolved_alice.as_deref(), Some(x0x_home.as_path()));
    }

    #[tokio::test]
    async fn daemon_listening_and_port_file_honor_custom_data_dir() {
        let temp_dir = tempfile::tempdir().unwrap();
        let config_base = temp_dir.path().join("config");
        let data_base = temp_dir.path().join("data");
        let custom_default_data = temp_dir.path().join("custom-default-data");
        let custom_alice_data = temp_dir.path().join("custom-alice-data");
        std::fs::create_dir_all(config_base.join("x0x")).unwrap();
        std::fs::create_dir_all(config_base.join("x0x-alice")).unwrap();
        std::fs::create_dir_all(&custom_default_data).unwrap();
        std::fs::create_dir_all(&custom_alice_data).unwrap();
        std::fs::write(
            config_base.join("x0x").join("config.toml"),
            format!("data_dir = \"{}\"\n", custom_default_data.display()),
        )
        .unwrap();
        std::fs::write(
            config_base.join("x0x-alice").join("config.toml"),
            format!("data_dir = \"{}\"\n", custom_alice_data.display()),
        )
        .unwrap();

        assert_eq!(
            port_file_path_in(Some(&config_base), Some(&data_base), None),
            custom_default_data.join("api.port")
        );
        assert_eq!(
            port_file_path_in(Some(&config_base), Some(&data_base), Some("alice")),
            custom_alice_data.join("api.port")
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::fs::write(custom_default_data.join("api.port"), addr.to_string()).unwrap();

        assert!(daemon_listening_in(
            Some(&config_base),
            Some(&data_base),
            None
        ));
        assert!(!daemon_listening_in(
            Some(&config_base),
            Some(&data_base),
            Some("alice")
        ));

        let err = adopt_with(
            temp_dir.path().join("user.key"),
            custom_default_data.clone(),
            None,
            None,
            true,
            |name| adopt_blocker(name, &custom_default_data, &X0XD_STOPPED),
            |_, _| Ok(true),
        )
        .await
        .expect_err("must refuse when daemon is listening on custom data_dir api.port");
        assert!(err.to_string().contains("stop"), "{err}");

        drop(listener);
        assert!(!daemon_listening_in(
            Some(&config_base),
            Some(&data_base),
            None
        ));
    }

    /// Fake probes for a stopped x0xd that no supervisor runs.
    const X0XD_STOPPED: DaemonProbes = DaemonProbes {
        supervisor_would_respawn: |_, _| false,
        live_pid: |_| None,
        instance_lock_held: |_| Ok(false),
        request_stop: |_| Box::pin(async { Ok(StopOutcome::NotRunning) }),
        wait_stopped: |_, _, _| Box::pin(async { Ok(()) }),
    };

    #[test]
    fn adopt_refuses_without_registered_probes() {
        let err = require_daemon_probes(None, "adopt user identity")
            .err()
            .expect("missing probes must block adopt")
            .to_string();
        assert!(err.contains("not registered"), "{err}");
    }

    #[tokio::test]
    async fn adopt_refuses_a_live_x0xd_that_does_not_listen() {
        let fixture = AdoptFixture::new().await;
        let before = fixture.owner_bytes();
        let data_dir = fixture.data_dir();
        let probes = DaemonProbes {
            live_pid: |_| Some(5128),
            ..X0XD_STOPPED
        };
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        for port_file in [None, Some(closed.to_string())] {
            if let Some(addr) = port_file {
                std::fs::write(data_dir.join("api.port"), addr).unwrap();
            }
            let err = fixture
                .adopt(None, |name| adopt_blocker(name, &data_dir, &probes))
                .await
                .expect_err("a live x0xd must block adopt")
                .to_string();
            assert!(err.contains("`x0x stop`"), "{err}");
            assert_eq!(fixture.owner_bytes(), before);
        }
    }

    #[tokio::test]
    async fn adopt_refuses_when_a_supervisor_would_start_x0xd() {
        let fixture = AdoptFixture::new().await;
        let before = fixture.owner_bytes();
        let data_dir = fixture.data_dir();
        let probes = DaemonProbes {
            supervisor_would_respawn: |_, _| true,
            ..X0XD_STOPPED
        };
        for (instance, want) in [
            (None, "`x0x stop --for-good`"),
            (Some("alice"), "`x0x --name alice stop --for-good`"),
        ] {
            let err = fixture
                .adopt(instance, |name| adopt_blocker(name, &data_dir, &probes))
                .await
                .expect_err("a loaded job must block adopt")
                .to_string();
            assert!(err.contains(want), "{err}");
            assert_eq!(fixture.owner_bytes(), before);
        }
        let named = refuse_adopt_if(Some(AdoptBlocker::Unsupervised), Some("alice"), None)
            .expect_err("a live x0xd must block adopt")
            .to_string();
        assert!(named.contains("`x0x --name alice stop`"), "{named}");

        let custom = refuse_adopt_if(
            Some(AdoptBlocker::Unsupervised),
            Some("alice"),
            Some(Path::new("/tmp/custom dir")),
        )
        .expect_err("a live --data-dir x0xd must block adopt")
        .to_string();
        assert!(
            custom.contains("`x0x --data-dir \"/tmp/custom dir\" --name alice stop`"),
            "{custom}"
        );
    }

    #[tokio::test]
    async fn adopt_checks_again_before_writing() {
        let fixture = AdoptFixture::new().await;
        let before = fixture.owner_bytes();
        let checks = std::cell::Cell::new(0);
        fixture
            .adopt(None, |_| {
                checks.set(checks.get() + 1);
                (checks.get() > 1).then_some(AdoptBlocker::Unsupervised)
            })
            .await
            .expect_err("x0xd started after the first check");
        assert_eq!(checks.get(), 2);
        assert_eq!(fixture.owner_bytes(), before);
    }

    #[tokio::test]
    async fn adopt_acquires_rotate_lock_before_reading_target_key() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target_key_path = temp_dir.path().join("user.key");
        let data_dir = temp_dir.path().join("data");
        let _held = RotateLock::acquire(&target_key_path).await.unwrap();

        let err = adopt_with(
            target_key_path,
            data_dir,
            None,
            None,
            true,
            |_| None,
            |_, _| Ok(true),
        )
        .await
        .expect_err("lock contention must fail before reading missing target key");
        assert!(err.to_string().contains("in progress"), "{err}");
    }

    #[derive(Default)]
    struct MockSecretPrompter {
        has_tty: bool,
        secret_sink: Vec<String>,
        shown_words: Vec<String>,
        always_wrong: bool,
        recover_phrase: Option<String>,
        seed_hex: Option<String>,
    }

    impl SecretPrompter for MockSecretPrompter {
        fn has_secret_terminal(&self) -> bool {
            self.has_tty
        }

        fn show_phrase_and_wait(&mut self, phrase: &recovery::RecoveryPhrase) -> Result<()> {
            self.secret_sink.push(phrase.as_str().to_string());
            self.shown_words = phrase.words().map(str::to_string).collect();
            Ok(())
        }

        fn prompt_confirm_word(&mut self, position: usize) -> Result<Zeroizing<String>> {
            if self.always_wrong {
                return Ok(Zeroizing::new("zzzz".to_string()));
            }
            let word = self
                .shown_words
                .get(position - 1)
                .cloned()
                .unwrap_or_default();
            Ok(Zeroizing::new(word))
        }

        fn secret_note(&mut self, message: &str) -> Result<()> {
            self.secret_sink.push(message.to_string());
            Ok(())
        }

        fn read_recovery_phrase(&mut self) -> Result<Zeroizing<String>> {
            let s = self
                .recover_phrase
                .clone()
                .ok_or_else(|| anyhow::anyhow!("no recover phrase configured"))?;
            Ok(Zeroizing::new(s))
        }

        fn read_seed_hex(&mut self) -> Result<Zeroizing<String>> {
            let s = self
                .seed_hex
                .clone()
                .ok_or_else(|| anyhow::anyhow!("no seed hex configured"))?;
            Ok(Zeroizing::new(s))
        }
    }

    #[tokio::test]
    async fn recovery_n_home_round_trip_five_homes() {
        let dir = tempfile::tempdir().unwrap();
        let home_orig = dir.path().join("home-0");
        let orig_key = home_orig.join("user.key");
        let mut prompter = MockSecretPrompter {
            has_tty: true,
            ..Default::default()
        };
        create_phrase_with_data_dir(
            Some(orig_key.clone()),
            Some(home_orig.clone()),
            &mut prompter,
        )
        .await
        .expect("phrase create");
        let phrase = prompter.secret_sink[0].clone();
        let orig_id = inspect(Some(orig_key.clone())).await.unwrap();
        assert_eq!(orig_id.recoverable_from_phrase, "yes");

        for i in 1..=5 {
            let h = dir.path().join(format!("home-{i}"));
            let k = h.join("user.key");
            let mut rp = MockSecretPrompter {
                recover_phrase: Some(phrase.clone()),
                ..Default::default()
            };
            create_recover_with_data_dir(Some(k.clone()), Some(h), &mut rp)
                .await
                .expect("recover home");
            let rep = inspect(Some(k)).await.unwrap();
            assert_eq!(rep.user_id, orig_id.user_id);
            assert_eq!(rep.recoverable_from_phrase, "yes");
        }
    }

    #[tokio::test]
    async fn recovery_bad_checksum_wrong_count_unknown_word_writes_nothing_and_leaks_no_word() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("missing-dir");
        let target_key = target_dir.join("user.key");

        let bad_cs = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        let wrong_count = "abandon abandon abandon";
        let secret_typo = "abandon abandon secretword999 abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

        for bad in [bad_cs, wrong_count, secret_typo] {
            let mut rp = MockSecretPrompter {
                recover_phrase: Some(bad.to_string()),
                ..Default::default()
            };
            let err = create_recover_with_data_dir(
                Some(target_key.clone()),
                Some(dir.path().to_path_buf()),
                &mut rp,
            )
            .await
            .expect_err("invalid phrase must fail");
            let msg = format!("{err:#}");
            assert!(!msg.contains("secretword999"), "{msg}");
            assert!(!target_dir.exists(), "no dir/lock/file may be created");
        }
    }

    #[tokio::test]
    async fn recovery_existing_random_key_refuses_and_preserves_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("user.key");
        create(Some(key_path.clone()), None, false).await.unwrap();
        let key_before = std::fs::read(&key_path).unwrap();
        let owner_before = std::fs::read(OwnerProfile::path_for_key(&key_path)).unwrap();

        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let mut rp = MockSecretPrompter {
            recover_phrase: Some(phrase.to_string()),
            ..Default::default()
        };
        let err = create_recover_with_data_dir(
            Some(key_path.clone()),
            Some(dir.path().to_path_buf()),
            &mut rp,
        )
        .await
        .expect_err("recover over different random key must refuse");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("0deee5c515e8"),
            "must name new short id: {msg}"
        );
        assert_eq!(std::fs::read(&key_path).unwrap(), key_before);
        assert_eq!(
            std::fs::read(OwnerProfile::path_for_key(&key_path)).unwrap(),
            owner_before
        );
    }

    #[tokio::test]
    async fn recovery_same_id_is_idempotent_and_upgrades_key_source() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("user.key");
        let entropy = recovery::Entropy::from_bytes([0x00; 32]);
        let kp = recovery::derive_owner(&entropy).unwrap();
        let xi_hex = Zeroizing::new(hex::encode(recovery::derive_xi(&entropy).as_slice()));
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

        // Seed install has identical UserId with key_source = "seed".
        create(Some(key_path.clone()), Some(&xi_hex), false)
            .await
            .unwrap();
        let key_bytes_before = std::fs::read(&key_path).unwrap();
        assert_eq!(
            inspect(Some(key_path.clone()))
                .await
                .unwrap()
                .recoverable_from_phrase,
            "no"
        );

        let mut rp = MockSecretPrompter {
            recover_phrase: Some(phrase.to_string()),
            ..Default::default()
        };
        create_recover_with_data_dir(
            Some(key_path.clone()),
            Some(dir.path().to_path_buf()),
            &mut rp,
        )
        .await
        .expect("same-id recover succeeds");
        assert_eq!(std::fs::read(&key_path).unwrap(), key_bytes_before);
        let owner = OwnerProfile::load_from(&OwnerProfile::path_for_key(&key_path))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(owner.user_id, hex::encode(kp.user_id().as_bytes()));
        assert_eq!(owner.key_source.as_deref(), Some(KEY_SOURCE_PHRASE_V1));

        // Second recover is strictly idempotent.
        create_recover_with_data_dir(
            Some(key_path.clone()),
            Some(dir.path().to_path_buf()),
            &mut rp,
        )
        .await
        .expect("second recover idempotent");
    }

    #[tokio::test]
    async fn recovery_owner_key_lost_restore_and_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("user.key");
        let mut p = MockSecretPrompter {
            has_tty: true,
            ..Default::default()
        };
        create_phrase_with_data_dir(
            Some(key_path.clone()),
            Some(dir.path().to_path_buf()),
            &mut p,
        )
        .await
        .unwrap();
        let phrase = p.secret_sink[0].clone();
        let orig_bytes = std::fs::read(&key_path).unwrap();
        std::fs::remove_file(&key_path).unwrap();

        // Mismatching phrase against Lost owner.json refuses and writes nothing.
        let other_phrase = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";
        let mut wrong = MockSecretPrompter {
            recover_phrase: Some(other_phrase.to_string()),
            ..Default::default()
        };
        let err = create_recover_with_data_dir(
            Some(key_path.clone()),
            Some(dir.path().to_path_buf()),
            &mut wrong,
        )
        .await
        .expect_err("mismatching Lost owner must refuse");
        assert!(format!("{err:#}").contains("3e6da5e4b982"));
        assert!(!key_path.exists());

        // Matching phrase restores user.key.
        let mut right = MockSecretPrompter {
            recover_phrase: Some(phrase),
            ..Default::default()
        };
        create_recover_with_data_dir(
            Some(key_path.clone()),
            Some(dir.path().to_path_buf()),
            &mut right,
        )
        .await
        .expect("matching Lost restore succeeds");
        assert_eq!(std::fs::read(&key_path).unwrap(), orig_bytes);
    }

    #[tokio::test]
    async fn recovery_phrase_no_terminal_refuses_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("nested/user.key");
        let mut p = MockSecretPrompter {
            has_tty: false,
            ..Default::default()
        };
        let err = create_phrase_with_data_dir(
            Some(key_path.clone()),
            Some(dir.path().to_path_buf()),
            &mut p,
        )
        .await
        .expect_err("no terminal must refuse");
        assert!(format!("{err:#}").contains("terminal"));
        assert!(!dir.path().join("nested").exists());
    }

    #[tokio::test]
    async fn recovery_phrase_wrong_confirmation_aborts_with_no_key() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("nested/user.key");
        let mut p = MockSecretPrompter {
            has_tty: true,
            always_wrong: true,
            ..Default::default()
        };
        let err = create_phrase_with_data_dir(
            Some(key_path.clone()),
            Some(dir.path().to_path_buf()),
            &mut p,
        )
        .await
        .expect_err("3 wrong confirmations must abort");
        assert!(format!("{err:#}").contains("3 attempts"));
        assert!(!key_path.exists());
        assert!(!dir.path().join("nested").exists());
    }

    #[tokio::test]
    async fn recovery_phrase_tracing_capture_contains_no_phrase() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone, Default)]
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        struct Guard(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Guard {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for BufWriter {
            type Writer = Guard;
            fn make_writer(&'a self) -> Self::Writer {
                Guard(Arc::clone(&self.0))
            }
        }

        let buf = BufWriter::default();
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(buf.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(sub);

        let dir = tempfile::tempdir().unwrap();
        let mut p = MockSecretPrompter {
            has_tty: true,
            ..Default::default()
        };
        create_phrase_with_data_dir(
            Some(dir.path().join("a/user.key")),
            Some(dir.path().join("a")),
            &mut p,
        )
        .await
        .unwrap();
        let phrase = p.secret_sink[0].clone();
        let mut rp = MockSecretPrompter {
            recover_phrase: Some(phrase.clone()),
            ..Default::default()
        };
        create_recover_with_data_dir(
            Some(dir.path().join("b/user.key")),
            Some(dir.path().join("b")),
            &mut rp,
        )
        .await
        .unwrap();

        let captured = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(!captured.contains(&phrase));
        let words: Vec<&str> = phrase.split_whitespace().collect();
        for pair in words.windows(2) {
            let two = format!("{} {}", pair[0], pair[1]);
            assert!(!captured.contains(&two), "captured tracing leaked {two:?}");
        }
    }

    #[tokio::test]
    async fn recovery_key_source_preserve_and_reset_on_create_adopt_rotate() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("user.key");
        let owner_path = OwnerProfile::path_for_key(&key_path);

        // Random create -> key_source = "random".
        create(Some(key_path.clone()), None, false).await.unwrap();
        let op = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();
        assert_eq!(op.key_source.as_deref(), Some("random"));

        // Rotate with seed -> key_source = "seed".
        create(Some(key_path.clone()), Some(SEED_A), true)
            .await
            .unwrap();
        let op = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();
        assert_eq!(op.key_source.as_deref(), Some("seed"));

        // Same-id rewrite preserves existing key_source ("phrase-v1" stays "phrase-v1").
        let mut op_phrase = op.clone();
        op_phrase.key_source = Some(KEY_SOURCE_PHRASE_V1.to_string());
        op_phrase.save_to(&owner_path).await.unwrap();
        create(Some(key_path.clone()), Some(SEED_A), false)
            .await
            .unwrap();
        let preserved = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();
        assert_eq!(preserved.key_source.as_deref(), Some(KEY_SOURCE_PHRASE_V1));

        // Adopt a DIFFERENT key -> resets key_source to None ("unknown").
        let other_key = dir.path().join("other/user.key");
        create(Some(other_key.clone()), Some(SEED_B), false)
            .await
            .unwrap();
        adopt_with(
            key_path.clone(),
            dir.path().join("data"),
            Some(&other_key),
            None,
            true,
            |_| None,
            |_, _| Ok(true),
        )
        .await
        .unwrap();
        let adopted = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();
        assert_eq!(adopted.key_source, None);
    }

    #[tokio::test]
    async fn user_id_inspect_recoverable_yes_no_unknown_and_verify_phrase() {
        let dir = tempfile::tempdir().unwrap();

        // Unknown (owner.json missing key_source).
        let legacy_key = dir.path().join("legacy/user.key");
        create(Some(legacy_key.clone()), None, false).await.unwrap();
        let owner_path = OwnerProfile::path_for_key(&legacy_key);
        let mut op = OwnerProfile::load_from(&owner_path).await.unwrap().unwrap();
        op.key_source = None;
        op.save_to(&owner_path).await.unwrap();
        assert_eq!(
            inspect(Some(legacy_key))
                .await
                .unwrap()
                .recoverable_from_phrase,
            "unknown"
        );

        // No (random).
        let rnd_key = dir.path().join("rnd/user.key");
        create(Some(rnd_key.clone()), None, false).await.unwrap();
        assert_eq!(
            inspect(Some(rnd_key))
                .await
                .unwrap()
                .recoverable_from_phrase,
            "no"
        );

        // Yes (phrase-v1) + --verify-phrase match and mismatch.
        let phrase_key = dir.path().join("phrase/user.key");
        let mut p = MockSecretPrompter {
            has_tty: true,
            ..Default::default()
        };
        create_phrase_with_data_dir(
            Some(phrase_key.clone()),
            Some(dir.path().join("phrase")),
            &mut p,
        )
        .await
        .unwrap();
        let phrase = p.secret_sink[0].clone();

        let mut verify_ok = MockSecretPrompter {
            recover_phrase: Some(phrase.clone()),
            ..Default::default()
        };
        let rep_ok = inspect_with_verify(Some(phrase_key.clone()), true, &mut verify_ok)
            .await
            .unwrap();
        assert_eq!(rep_ok.recoverable_from_phrase, "yes");
        assert_eq!(rep_ok.phrase_matches, Some(true));
        let json_str = serde_json::to_string(&rep_ok).unwrap();
        assert!(!json_str.contains(&phrase));

        let wrong_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let mut verify_no = MockSecretPrompter {
            recover_phrase: Some(wrong_phrase.to_string()),
            ..Default::default()
        };
        let rep_no = inspect_with_verify(Some(phrase_key), true, &mut verify_no)
            .await
            .unwrap();
        assert_eq!(rep_no.phrase_matches, Some(false));
    }

    #[tokio::test]
    async fn recovery_piped_stdin_bounded_reader_and_from_seed_stdin() {
        let ok_bytes = b"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\n";
        let mut cursor = std::io::Cursor::new(&ok_bytes[..]);
        let read = crate::cli::commands::recovery_io::read_bounded_secret(
            &mut cursor,
            crate::cli::commands::recovery_io::MAX_STDIN_SECRET_BYTES,
        )
        .unwrap();
        assert_eq!(read.trim(), SEED_A);

        let too_big = vec![b'a'; crate::cli::commands::recovery_io::MAX_STDIN_SECRET_BYTES + 1];
        let mut big_cursor = std::io::Cursor::new(&too_big[..]);
        assert!(crate::cli::commands::recovery_io::read_bounded_secret(
            &mut big_cursor,
            crate::cli::commands::recovery_io::MAX_STDIN_SECRET_BYTES,
        )
        .is_err());

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("user.key");
        let mut p = MockSecretPrompter {
            seed_hex: Some(SEED_A.to_string()),
            ..Default::default()
        };
        create_from_seed_stdin_with_data_dir(
            Some(key_path.clone()),
            Some(dir.path().to_path_buf()),
            false,
            false,
            &mut p,
        )
        .await
        .unwrap();
        let rep = inspect(Some(key_path)).await.unwrap();
        assert_eq!(rep.recoverable_from_phrase, "no");
    }

    #[test]
    fn recovery_process_hardening_disables_core_dumps() {
        harden_process_memory();
        #[cfg(unix)]
        unsafe {
            let mut limit: libc::rlimit = std::mem::zeroed();
            assert_eq!(libc::getrlimit(libc::RLIMIT_CORE, &mut limit), 0);
            assert_eq!(limit.rlim_cur, 0);
        }
        #[cfg(target_os = "linux")]
        unsafe {
            assert_eq!(libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0), 0);
        }
    }

    #[test]
    fn data_dir_override_controls_sync_dir_and_liveness_probe() {
        let dir = tempfile::tempdir().unwrap();
        let custom_dir = dir.path().join("custom-data");
        let default_base = dir.path().join("default-base");
        std::fs::create_dir_all(&custom_dir).unwrap();
        std::fs::create_dir_all(default_base.join("x0x")).unwrap();

        let resolved = resolve_sync_data_dir_in_with(
            Some(&custom_dir),
            None,
            None,
            None,
            None,
            None,
            Some(&default_base),
        );
        assert_eq!(resolved, Some(custom_dir.clone()));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::fs::write(custom_dir.join("api.port"), format!("{addr}\n")).unwrap();
        assert!(daemon_running_with_data_dir(Some(&custom_dir), None));

        drop(listener);
        let empty_dir = dir.path().join("empty-data");
        std::fs::create_dir_all(&empty_dir).unwrap();
        assert!(!daemon_running_with_data_dir(Some(&empty_dir), None));
    }
}
