//! Async and SQLite/staging wrappers around [`x0x_identity::secret_file`].
//!
//! When the W3-H inline test shim is active (`W3H_SHIM_ACTIVE=1`), filesystem
//! work stays on the calling task so paused virtual-clock runs do not stall on
//! the blocking pool. Otherwise it runs via `tokio::task::spawn_blocking`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

pub(crate) async fn write_secret_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let path = path.to_path_buf();
    let bytes = bytes.to_vec();
    run_blocking(move || {
        x0x_identity::secret_file::write_secret_file(&path, &bytes)?;
        #[cfg(test)]
        crate::profile::crash_sim::note_durable(&path);
        Ok(())
    })
    .await
}

/// Create a new `0600` file at `path` (no rename, no parent creation), write
/// `bytes`, and fsync it.
///
/// Callers that stage temporary files before an explicit rename or publish
/// barrier use this so temporary files are owner-only from creation.
pub(crate) fn write_staged_secret_file_sync(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let write_res = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

/// Async variant of [`write_staged_secret_file_sync`] honouring the W3-H shim.
pub(crate) async fn write_staged_secret_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let path = path.to_path_buf();
    let bytes = bytes.to_vec();
    run_blocking(move || write_staged_secret_file_sync(&path, &bytes)).await
}

pub(crate) fn ensure_secret_dir(dir: &Path) -> io::Result<()> {
    x0x_identity::secret_file::ensure_secret_dir(dir)
}

/// Ensure missing parent directories (`0700`) and pre-create `path` as an empty
/// `0600` file when it does not yet exist, without touching an existing file.
pub(crate) fn prepare_sqlite_secret_file(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        return Ok(());
    }
    match x0x_identity::secret_file::write_new_secret_file(path, b"") {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

/// Restrict an existing non-symlink file to `0600` on Unix if group/other bits
/// are set. Missing paths and symlinks are ignored.
pub(crate) fn tighten_secret_file(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Ok(());
                }
                if meta.permissions().mode() & 0o077 == 0 {
                    return Ok(());
                }
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Best-effort tighten a SQLite database file and its `-wal` / `-shm` sidecars.
pub(crate) fn tighten_sqlite_sidecars(path: &Path) {
    let _ = tighten_secret_file(path);
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        let _ = tighten_secret_file(Path::new(&sidecar));
    }
}

async fn run_blocking<T, F>(work: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    if crate::w3h_inline::shim_active() {
        work()
    } else {
        tokio::task::spawn_blocking(work)
            .await
            .map_err(io::Error::other)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn unix_mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    struct W3hShimGuard;
    impl W3hShimGuard {
        fn arm() -> Self {
            std::env::set_var("W3H_SHIM_ACTIVE", "1");
            Self
        }
    }
    impl Drop for W3hShimGuard {
        fn drop(&mut self) {
            std::env::remove_var("W3H_SHIM_ACTIVE");
        }
    }

    #[test]
    fn async_wrapper_runs_inline_under_w3h_shim() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("current-thread runtime");

        rt.block_on(async {
            let _guard = W3hShimGuard::arm();
            let (locked_tx, locked_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = locked_tx.send(());
                let _ = release_rx.recv();
            });
            locked_rx.recv().expect("blocking worker occupied");

            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("nested").join("secret.bin");
            let timed = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                write_secret_file(&path, b"inline-secret"),
            )
            .await;
            let _ = release_tx.send(());
            let _ = blocker.await;

            timed
                .expect("write_secret_file must not stall on occupied blocking pool under W3H shim")
                .expect("inline write");
            assert_eq!(fs::read(&path).expect("read"), b"inline-secret");
            #[cfg(unix)]
            {
                assert_eq!(unix_mode(&dir.path().join("nested")), 0o700);
                assert_eq!(unix_mode(&path), 0o600);
            }
        });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn converted_profiles_kem_and_delegation_floors_are_0600() {
        let dir = tempfile::tempdir().expect("tempdir");

        let owner_path = dir.path().join("owner_dir").join("owner.json");
        let owner = crate::profile::OwnerProfile {
            user_id: "aa".repeat(32),
            human_name: Some("Test Owner".to_string()),
        };
        owner.save_to(&owner_path).await.expect("save owner");
        assert_eq!(unix_mode(&dir.path().join("owner_dir")), 0o700);
        assert_eq!(unix_mode(&owner_path), 0o600);

        let self_path = dir.path().join("self_dir").join("profile.json");
        let self_profile = crate::profile::SelfProfile {
            human_name: Some("Test".to_string()),
            display_name: Some("Agent".to_string()),
            machine_name: Some("Host".to_string()),
        };
        self_profile
            .save_to(&self_path)
            .await
            .expect("save self profile");
        assert_eq!(unix_mode(&dir.path().join("self_dir")), 0o700);
        assert_eq!(unix_mode(&self_path), 0o600);

        let kem_path = dir.path().join("kem_dir").join("agent_kem.key");
        let _kp = crate::groups::kem_envelope::AgentKemKeypair::load_or_generate(&kem_path)
            .await
            .expect("generate kem");
        assert_eq!(unix_mode(&dir.path().join("kem_dir")), 0o700);
        assert_eq!(unix_mode(&kem_path), 0o600);

        let floors_path = dir.path().join("floors_dir").join("delegation-floors.json");
        let register = crate::groups::directory::DelegationFloorRegister::default();
        register
            .save_to(&floors_path)
            .await
            .expect("save delegation floors");
        assert_eq!(unix_mode(&dir.path().join("floors_dir")), 0o700);
        assert_eq!(unix_mode(&floors_path), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn converted_sqlite_stores_are_0600() {
        let dir = tempfile::tempdir().expect("tempdir");

        let dm_path = dir.path().join("dm").join("dm_requests.db");
        let _dm = crate::dm_requests::DmRequestsStore::open(&dm_path).expect("open dm_requests");
        assert_eq!(unix_mode(&dir.path().join("dm")), 0o700);
        assert_eq!(unix_mode(&dm_path), 0o600);

        let history_path = dir.path().join("hist").join("history.db");
        let _hist = crate::history::Store::open(&history_path).expect("open history");
        assert_eq!(unix_mode(&dir.path().join("hist")), 0o700);
        assert_eq!(unix_mode(&history_path), 0o600);
    }
}
