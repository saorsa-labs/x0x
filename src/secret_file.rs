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
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            // Predictable temp names can collide with a leftover regular file
            // from an earlier crash; replace only a regular file, never a symlink.
            match fs::symlink_metadata(path) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                    match fs::remove_file(path) {
                        Ok(()) => {}
                        Err(rm_err) if rm_err.kind() == io::ErrorKind::NotFound => {}
                        Err(rm_err) => return Err(rm_err),
                    }
                    options.open(path)?
                }
                Ok(_) => return Err(err),
                Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {
                    options.open(path)?
                }
                Err(meta_err) => return Err(meta_err),
            }
        }
        Err(err) => return Err(err),
    };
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
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_secret_dir(dir)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(file) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                    drop(file);
                    let _ = fs::remove_file(path);
                    return Err(err);
                }
            }
            Ok(())
        }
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

pub(crate) async fn run_blocking<T, F>(work: F) -> io::Result<T>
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

    #[test]
    fn async_wrapper_runs_inline_under_w3h_shim() {
        let _guard = crate::w3h_inline::W3hShimEnvGuard::arm();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("current-thread runtime");

        rt.block_on(async {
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
            key_source: None,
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

    #[test]
    fn write_staged_secret_file_replaces_stale_regular_temp_with_0600() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = dir.path().join(".state.bin.0.journal.tmp");
        fs::write(&tmp, b"stale").expect("seed stale temp");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        }

        write_staged_secret_file_sync(&tmp, b"fresh-secret").expect("stage over stale temp");
        assert_eq!(fs::read(&tmp).expect("read"), b"fresh-secret");
        #[cfg(unix)]
        assert_eq!(unix_mode(&tmp), 0o600);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = dir.path().join("symlink-target.txt");
            fs::write(&target, b"keep-target").expect("seed target");
            let link_tmp = dir.path().join(".state.bin.1.journal.tmp");
            symlink(&target, &link_tmp).expect("create symlink");

            let err = write_staged_secret_file_sync(&link_tmp, b"nope")
                .expect_err("must refuse symlinked temp path");
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
            assert!(fs::symlink_metadata(&link_tmp)
                .expect("lstat")
                .file_type()
                .is_symlink());
            assert_eq!(fs::read(&target).expect("target intact"), b"keep-target");
        }
    }

    #[cfg(unix)]
    #[test]
    fn converted_sqlite_stores_and_wal_sidecars_are_0600_under_permissive_umask() {
        const CHILD_ENV: &str = "X0X_SQLITE_SECRET_UMASK_CHILD";
        const SENTINEL: &str = "X0X_SQLITE_UMASK_CHILD_RAN";

        if std::env::var_os(CHILD_ENV).is_some() {
            println!("{SENTINEL}");
            let dir = tempfile::tempdir().expect("tempdir");

            let control = dir.path().join("control.txt");
            fs::File::create(&control).expect("create control");
            let control_mode = unix_mode(&control);
            assert_ne!(
                control_mode & 0o077,
                0,
                "expected umask 000 in child, control mode was {control_mode:o}"
            );

            let dm_path = dir.path().join("dm").join("dm_requests.db");
            let _dm =
                crate::dm_requests::DmRequestsStore::open(&dm_path).expect("open dm_requests");
            assert_eq!(unix_mode(&dir.path().join("dm")), 0o700);
            assert_eq!(unix_mode(&dm_path), 0o600);
            let dm_wal = dm_path.with_file_name("dm_requests.db-wal");
            assert!(
                dm_wal.exists(),
                "dm_requests.db-wal should exist after open"
            );
            assert_eq!(unix_mode(&dm_wal), 0o600);
            let dm_shm = dm_path.with_file_name("dm_requests.db-shm");
            if dm_shm.exists() {
                assert_eq!(unix_mode(&dm_shm), 0o600);
            }

            let history_path = dir.path().join("hist").join("history.db");
            let _hist = crate::history::Store::open(&history_path).expect("open history");
            assert_eq!(unix_mode(&dir.path().join("hist")), 0o700);
            assert_eq!(unix_mode(&history_path), 0o600);
            let hist_wal = history_path.with_file_name("history.db-wal");
            assert!(hist_wal.exists(), "history.db-wal should exist after open");
            assert_eq!(unix_mode(&hist_wal), 0o600);
            let hist_shm = history_path.with_file_name("history.db-shm");
            if hist_shm.exists() {
                assert_eq!(unix_mode(&hist_shm), 0o600);
            }
            return;
        }

        let exe = std::env::current_exe().expect("current_exe");
        let output = std::process::Command::new("/bin/sh")
            .env(CHILD_ENV, "1")
            .arg("-c")
            .arg(
                "umask 000 && exec \"$1\" secret_file::tests::converted_sqlite_stores_and_wal_sidecars_are_0600_under_permissive_umask --exact --test-threads=1 --nocapture",
            )
            .arg("sh")
            .arg(exe)
            .output()
            .expect("spawn umask child");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains(SENTINEL),
            "umask child failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}
