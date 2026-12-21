//! Key serialization, private-file persistence, and data-directory resolution.

use crate::error::{KeyError, Result};
use crate::identity::{AgentCertificate, AgentKeypair, MachineKeypair, UserKeypair};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::fs;
use tokio::io::AsyncWriteExt;

#[derive(Serialize, Deserialize)]
struct SerializedKeypair {
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct SerializedKeypairV2 {
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
    not_after: u64,
}

pub const KEYFILE_V2_MAGIC: &[u8; 4] = b"X0K2";

fn encode_keypair_bytes(
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
    not_after: Option<u64>,
) -> Result<Vec<u8>> {
    match not_after {
        None => {
            let data = SerializedKeypair {
                public_key,
                secret_key,
            };
            bincode::serialize(&data).map_err(|e| KeyError::Serialization(e.to_string()))
        }
        Some(not_after) => {
            let data = SerializedKeypairV2 {
                public_key,
                secret_key,
                not_after,
            };
            let body =
                bincode::serialize(&data).map_err(|e| KeyError::Serialization(e.to_string()))?;
            let mut out = Vec::with_capacity(KEYFILE_V2_MAGIC.len() + body.len());
            out.extend_from_slice(KEYFILE_V2_MAGIC);
            out.extend_from_slice(&body);
            Ok(out)
        }
    }
}

fn decode_keypair_bytes(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Option<u64>)> {
    if bytes.len() >= KEYFILE_V2_MAGIC.len() && &bytes[..KEYFILE_V2_MAGIC.len()] == KEYFILE_V2_MAGIC
    {
        let data: SerializedKeypairV2 = bincode::deserialize(&bytes[KEYFILE_V2_MAGIC.len()..])
            .map_err(|e| KeyError::Serialization(e.to_string()))?;
        Ok((data.public_key, data.secret_key, Some(data.not_after)))
    } else {
        let data: SerializedKeypair =
            bincode::deserialize(bytes).map_err(|e| KeyError::Serialization(e.to_string()))?;
        Ok((data.public_key, data.secret_key, None))
    }
}

/// Serialize a MachineKeypair to bytes for storage.
pub fn serialize_machine_keypair(kp: &MachineKeypair) -> Result<Vec<u8>> {
    encode_keypair_bytes(
        kp.public_key().as_bytes().to_vec(),
        kp.secret_key().as_bytes().to_vec(),
        None,
    )
}

/// Deserialize a MachineKeypair from bytes.
pub fn deserialize_machine_keypair(bytes: &[u8]) -> Result<MachineKeypair> {
    let (public_key, secret_key, _not_after) = decode_keypair_bytes(bytes)?;
    MachineKeypair::from_bytes(&public_key, &secret_key)
}

/// Deserialize a MachineKeypair along with its optional local expiry.
pub fn deserialize_machine_keypair_with_expiry(
    bytes: &[u8],
) -> Result<(MachineKeypair, Option<u64>)> {
    let (public_key, secret_key, not_after) = decode_keypair_bytes(bytes)?;
    Ok((
        MachineKeypair::from_bytes(&public_key, &secret_key)?,
        not_after,
    ))
}

/// Serialize a MachineKeypair recording an optional local expiry.
pub fn serialize_machine_keypair_with_expiry(
    kp: &MachineKeypair,
    not_after: Option<u64>,
) -> Result<Vec<u8>> {
    encode_keypair_bytes(
        kp.public_key().as_bytes().to_vec(),
        kp.secret_key().as_bytes().to_vec(),
        not_after,
    )
}

/// Serialize an AgentKeypair to bytes for storage.
pub fn serialize_agent_keypair(kp: &AgentKeypair) -> Result<Vec<u8>> {
    encode_keypair_bytes(
        kp.public_key().as_bytes().to_vec(),
        kp.secret_key().as_bytes().to_vec(),
        None,
    )
}

/// Serialize an AgentKeypair recording an optional local expiry.
pub fn serialize_agent_keypair_with_expiry(
    kp: &AgentKeypair,
    not_after: Option<u64>,
) -> Result<Vec<u8>> {
    encode_keypair_bytes(
        kp.public_key().as_bytes().to_vec(),
        kp.secret_key().as_bytes().to_vec(),
        not_after,
    )
}

/// Deserialize an AgentKeypair from bytes.
pub fn deserialize_agent_keypair(bytes: &[u8]) -> Result<AgentKeypair> {
    let (public_key, secret_key, _not_after) = decode_keypair_bytes(bytes)?;
    AgentKeypair::from_bytes(&public_key, &secret_key)
}

/// Deserialize an AgentKeypair along with its optional local expiry.
pub fn deserialize_agent_keypair_with_expiry(bytes: &[u8]) -> Result<(AgentKeypair, Option<u64>)> {
    let (public_key, secret_key, not_after) = decode_keypair_bytes(bytes)?;
    Ok((
        AgentKeypair::from_bytes(&public_key, &secret_key)?,
        not_after,
    ))
}

/// Serialize a UserKeypair to bytes for storage.
pub fn serialize_user_keypair(kp: &UserKeypair) -> Result<Vec<u8>> {
    encode_keypair_bytes(
        kp.public_key().as_bytes().to_vec(),
        kp.secret_key().as_bytes().to_vec(),
        None,
    )
}

/// Deserialize a UserKeypair from bytes.
pub fn deserialize_user_keypair(bytes: &[u8]) -> Result<UserKeypair> {
    let (public_key, secret_key, _not_after) = decode_keypair_bytes(bytes)?;
    UserKeypair::from_bytes(&public_key, &secret_key)
}

/// x0x configuration directory name.
pub const X0X_DIR: &str = ".x0x";

/// Machine keypair file name.
pub const MACHINE_KEY_FILE: &str = "machine.key";

/// Agent keypair file name.
pub const AGENT_KEY_FILE: &str = "agent.key";

/// User keypair file name.
pub const USER_KEY_FILE: &str = "user.key";

/// Agent certificate file name.
pub const AGENT_CERT_FILE: &str = "agent.cert";

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Create a fresh temp file beside `path`, private from the moment it exists.
///
/// A temp file left by a crashed process with the same PID is skipped, not
/// reused: PIDs repeat across restarts, always so in a container.
async fn create_private_temp(parent: &Path, file_name: &OsStr) -> Result<(fs::File, PathBuf)> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    loop {
        let unique = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(
            ".{}.{}.{}.tmp",
            file_name.to_string_lossy(),
            std::process::id(),
            unique
        ));
        match options.open(&tmp_path).await {
            Ok(file) => return Ok((file, tmp_path)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(KeyError::from(err)),
        }
    }
}

/// Atomically write `bytes` to `path` with mode `0o600` on Unix.
///
/// The temp file is created `0o600` and fsynced before the rename, so the
/// secret is never readable by others and `path` never holds partial bytes.
pub async fn write_private_file(path: &Path, bytes: Vec<u8>) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).await.map_err(KeyError::from)?;

    let file_name = path.file_name().ok_or_else(|| {
        KeyError::from(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid path: missing file name",
        ))
    })?;
    let (mut file, tmp_path) = create_private_temp(parent, file_name).await?;

    let written = match file.write_all(&bytes).await {
        Ok(()) => file.sync_all().await,
        Err(err) => Err(err),
    };
    drop(file);
    let published = match written {
        Ok(()) => fs::rename(&tmp_path, path).await,
        Err(err) => Err(err),
    };
    if let Err(err) = published {
        let _ = fs::remove_file(&tmp_path).await;
        return Err(KeyError::from(err));
    }

    Ok(())
}

/// Pure resolution core for the default x0x identity directory:
/// `$X0X_HOME` when set and non-empty, else `<home>/.x0x`.
#[must_use]
pub fn resolve_x0x_home(env_override: Option<&str>, home: Option<PathBuf>) -> Option<PathBuf> {
    let overridden = env_override.filter(|s| !s.is_empty()).map(PathBuf::from);
    overridden.or_else(|| home.map(|h| h.join(X0X_DIR)))
}

/// Unguarded default x0x home directory resolver for CLI and permissive callers.
#[must_use]
pub fn default_home_dir() -> Option<PathBuf> {
    let env_override = std::env::var("X0X_HOME").ok();
    resolve_x0x_home(env_override.as_deref(), dirs::home_dir())
}

/// Pure resolution core for a named daemon instance identity directory:
/// `.x0x-<name>` beside `home`.
#[must_use]
pub fn resolve_x0x_instance_dir(home: Option<PathBuf>, name: &str) -> Option<PathBuf> {
    let home = home?;
    let parent = home.parent().map(Path::to_path_buf)?;
    Some(parent.join(format!(".x0x-{name}")))
}

/// Unguarded named-instance directory resolver for CLI and permissive callers.
#[must_use]
pub fn default_instance_dir(name: &str) -> Option<PathBuf> {
    resolve_x0x_instance_dir(default_home_dir(), name)
}

/// Convert a resolved home directory into `Result<PathBuf>`.
pub fn require_x0x_dir(home: Option<PathBuf>) -> Result<PathBuf> {
    home.ok_or_else(|| {
        KeyError::from(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no home directory and no X0X_HOME override",
        ))
    })
}

/// Resolve the default x0x directory via [`default_home_dir`].
pub async fn x0x_dir() -> Result<PathBuf> {
    require_x0x_dir(default_home_dir())
}

/// Save a MachineKeypair to the specified file path.
pub async fn save_machine_keypair_to<P: AsRef<Path> + Clone>(
    kp: &MachineKeypair,
    path: P,
) -> Result<()> {
    let bytes = serialize_machine_keypair(kp)?;
    write_private_file(path.as_ref(), bytes).await
}

/// Load a MachineKeypair from the specified file path.
pub async fn load_machine_keypair_from<P: AsRef<Path>>(path: P) -> Result<MachineKeypair> {
    let bytes = fs::read(path).await.map_err(KeyError::from)?;
    deserialize_machine_keypair(&bytes)
}

/// Save a MachineKeypair into `dir/machine.key`.
pub async fn save_machine_keypair_in(dir: &Path, kp: &MachineKeypair) -> Result<()> {
    save_machine_keypair_to(kp, dir.join(MACHINE_KEY_FILE)).await
}

/// Load a MachineKeypair from `dir/machine.key`.
pub async fn load_machine_keypair_in(dir: &Path) -> Result<MachineKeypair> {
    load_machine_keypair_from(dir.join(MACHINE_KEY_FILE)).await
}

/// Save an AgentKeypair to the specified file path.
pub async fn save_agent_keypair_to<P: AsRef<Path> + Clone>(
    kp: &AgentKeypair,
    path: P,
) -> Result<()> {
    let bytes = serialize_agent_keypair(kp)?;
    write_private_file(path.as_ref(), bytes).await
}

/// Load an AgentKeypair from the specified file path.
pub async fn load_agent_keypair_from<P: AsRef<Path>>(path: P) -> Result<AgentKeypair> {
    let bytes = fs::read(path).await.map_err(KeyError::from)?;
    deserialize_agent_keypair(&bytes)
}

/// Save an AgentKeypair into `dir/agent.key`.
pub async fn save_agent_keypair_in(dir: &Path, kp: &AgentKeypair) -> Result<()> {
    save_agent_keypair_to(kp, dir.join(AGENT_KEY_FILE)).await
}

/// Load an AgentKeypair from `dir/agent.key`.
pub async fn load_agent_keypair_in(dir: &Path) -> Result<AgentKeypair> {
    load_agent_keypair_from(dir.join(AGENT_KEY_FILE)).await
}

/// Save a UserKeypair to the specified file path.
pub async fn save_user_keypair_to<P: AsRef<Path> + Clone>(kp: &UserKeypair, path: P) -> Result<()> {
    let bytes = serialize_user_keypair(kp)?;
    write_private_file(path.as_ref(), bytes).await
}

/// Load a UserKeypair from the specified file path.
pub async fn load_user_keypair_from<P: AsRef<Path>>(path: P) -> Result<UserKeypair> {
    let bytes = fs::read(path).await.map_err(KeyError::from)?;
    deserialize_user_keypair(&bytes)
}

/// Save a UserKeypair into `dir/user.key`.
pub async fn save_user_keypair_in(dir: &Path, kp: &UserKeypair) -> Result<()> {
    save_user_keypair_to(kp, dir.join(USER_KEY_FILE)).await
}

/// Load a UserKeypair from `dir/user.key`.
pub async fn load_user_keypair_in(dir: &Path) -> Result<UserKeypair> {
    load_user_keypair_from(dir.join(USER_KEY_FILE)).await
}

/// Save an AgentCertificate to the specified file path.
pub async fn save_agent_certificate_to<P: AsRef<Path> + Clone>(
    cert: &AgentCertificate,
    path: P,
) -> Result<()> {
    let bytes = cert.to_storage_bytes()?;
    write_private_file(path.as_ref(), bytes).await
}

/// Load an AgentCertificate from the specified file path.
pub async fn load_agent_certificate_from<P: AsRef<Path>>(path: P) -> Result<AgentCertificate> {
    let bytes = fs::read(path).await.map_err(KeyError::from)?;
    AgentCertificate::from_storage_bytes(&bytes)
}

/// Save an AgentCertificate into `dir/agent.cert`.
pub async fn save_agent_certificate_in(dir: &Path, cert: &AgentCertificate) -> Result<()> {
    save_agent_certificate_to(cert, dir.join(AGENT_CERT_FILE)).await
}

/// Load an AgentCertificate from `dir/agent.cert`.
pub async fn load_agent_certificate_in(dir: &Path) -> Result<AgentCertificate> {
    load_agent_certificate_from(dir.join(AGENT_CERT_FILE)).await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn private_temp_is_0600_before_any_byte_is_written() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (_file, tmp) = create_private_temp(dir.path(), OsStr::new("agent.key"))
            .await
            .unwrap();
        let meta = std::fs::metadata(&tmp).unwrap();
        assert_eq!(meta.len(), 0);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn write_private_file_replaces_atomically_and_leaves_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("agent.key");
        write_private_file(&path, vec![1; 64]).await.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // A replaced file must not inherit loose permissions.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        write_private_file(&path, vec![2; 8]).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), vec![2; 8]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(names(path.parent().unwrap()), ["agent.key"]);
    }

    #[tokio::test]
    async fn write_private_file_failure_removes_the_temp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        std::fs::create_dir(&path).unwrap();
        write_private_file(&path, vec![1]).await.unwrap_err();
        assert_eq!(names(dir.path()), ["agent.key"]);
    }

    #[tokio::test]
    async fn write_private_file_survives_stale_temps_from_a_reused_pid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        let next = TEMP_FILE_COUNTER.load(Ordering::Relaxed);
        for n in next..next + 16 {
            let stale = format!(".agent.key.{}.{n}.tmp", std::process::id());
            std::fs::write(dir.path().join(stale), b"stale").unwrap();
        }
        write_private_file(&path, vec![7]).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), vec![7]);
    }
}
