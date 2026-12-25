//! Atomic owner-only file writes for secret and sensitive state.
//!
//! Files are staged in a unique same-directory temporary file created with
//! mode `0600` (on Unix) before any bytes are written, flushed with `sync_all`,
//! and moved into place via `rename` (or `hard_link` for exclusive creation).
//! Newly created parent directories receive mode `0700`; pre-existing
//! directories are never re-permissioned here. On non-Unix platforms the same
//! atomic staging and flush protocol runs without Unix permission bits.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const MAX_TEMP_ATTEMPTS: usize = 64;

/// Atomically write `bytes` to `path` with owner-only (`0600`) permissions on Unix.
///
/// Missing parent directories are created with mode `0700` on Unix; pre-existing
/// parent directories keep their current permissions. A symlink at `path` is
/// replaced by the new regular file rather than followed.
///
/// # Errors
///
/// Returns an `io::Error` if `path` has no file name, directory creation fails,
/// temporary staging fails, or renaming/syncing fails. On any error before
/// `rename`, the temporary file is removed and any existing `path` is left
/// untouched.
pub fn write_secret_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let file_name = require_file_name(path)?;
    let dir = parent_dir(path);
    ensure_secret_dir(dir)?;
    let tmp = stage_temp_file(dir, file_name, bytes)?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    sync_parent(dir)
}

/// Atomically create `path` with owner-only (`0600`) permissions only if it does
/// not already exist.
///
/// Missing parent directories are created with mode `0700` on Unix. If `path`
/// already exists (including as a symlink), this returns
/// [`io::ErrorKind::AlreadyExists`] without modifying it. Falls back to an
/// exclusive `create_new` write when the filesystem does not support hard links.
///
/// # Errors
///
/// Returns [`io::ErrorKind::AlreadyExists`] if `path` exists, or any underlying
/// IO error encountered while staging or linking the file.
pub fn write_new_secret_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let file_name = require_file_name(path)?;
    let dir = parent_dir(path);
    ensure_secret_dir(dir)?;
    if fs::symlink_metadata(path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("secret file already exists: {}", path.display()),
        ));
    }
    let tmp = stage_temp_file(dir, file_name, bytes)?;
    let link_result = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    match link_result {
        Ok(()) => sync_parent(dir),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Err(err),
        Err(_) => write_new_secret_file_direct(path, dir, bytes),
    }
}

fn write_new_secret_file_direct(path: &Path, dir: &Path, bytes: &[u8]) -> io::Result<()> {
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
    sync_parent(dir)
}

/// Ensure `dir` and any missing ancestor directories exist, creating only
/// newly created directories with mode `0700` on Unix.
///
/// Pre-existing directories are never modified.
///
/// # Errors
///
/// Returns an `io::Error` if `dir` exists as a non-directory or if creating
/// a missing directory component fails.
pub fn ensure_secret_dir(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() || dir == Path::new(".") || dir == Path::new("/") {
        return Ok(());
    }
    match fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("path exists and is not a directory: {}", dir.display()),
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if fs::symlink_metadata(dir).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("path exists and is a dangling symlink: {}", dir.display()),
                ));
            }
        }
        Err(err) => return Err(err),
    }

    let mut missing = Vec::new();
    let mut cursor = dir;
    loop {
        if cursor.as_os_str().is_empty()
            || cursor == Path::new(".")
            || cursor == Path::new("/")
            || fs::symlink_metadata(cursor).is_ok()
        {
            break;
        }
        missing.push(cursor.to_path_buf());
        match cursor.parent() {
            Some(parent) if parent != cursor && !parent.as_os_str().is_empty() => {
                cursor = parent;
            }
            _ => break,
        }
    }

    for component in missing.iter().rev() {
        create_single_secret_dir(component)?;
    }
    Ok(())
}

fn create_single_secret_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    let res = {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)
    };
    #[cfg(not(unix))]
    let res = fs::create_dir(dir);

    match res {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        Err(err) => Err(err),
    }
}

fn require_file_name(path: &Path) -> io::Result<&std::ffi::OsStr> {
    path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("secret path has no file name: {}", path.display()),
        )
    })
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn stage_temp_file(dir: &Path, file_name: &std::ffi::OsStr, bytes: &[u8]) -> io::Result<PathBuf> {
    let (tmp, mut file) = create_unique_temp(dir, file_name)?;
    let write_res = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Enforce 0600 on the open descriptor to neutralize any process umask.
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(tmp)
}

fn create_unique_temp(dir: &Path, file_name: &std::ffi::OsStr) -> io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    let name_lossy = file_name.to_string_lossy();
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".{name_lossy}.{pid}.{seq}.tmp"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "exhausted unique temp file names",
    ))
}

fn sync_parent(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn unix_mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .expect("symlink_metadata")
            .permissions()
            .mode()
            & 0o777
    }

    fn temp_files_in(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .expect("read_dir")
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".tmp"))
            })
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn files_and_dirs_are_owner_only_under_permissive_umask() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD_ENV: &str = "X0X_SECRET_FILE_UMASK_CHILD";
        const SENTINEL: &str = "X0X_UMASK_CHILD_RAN";

        if std::env::var_os(CHILD_ENV).is_some() {
            println!("{SENTINEL}");
            let dir = tempfile::tempdir().expect("tempdir");

            // Confirm the child process really has a permissive umask.
            let control = dir.path().join("control.txt");
            File::create(&control).expect("create control");
            let control_mode = unix_mode(&control);
            assert_ne!(
                control_mode & 0o077,
                0,
                "expected umask 000 in child, control mode was {control_mode:o}"
            );

            let nested_dir = dir.path().join("a").join("b");
            let overwrite_path = nested_dir.join("secret.bin");
            write_secret_file(&overwrite_path, b"first-secret").expect("write_secret_file");
            assert_eq!(unix_mode(&dir.path().join("a")), 0o700);
            assert_eq!(unix_mode(&nested_dir), 0o700);
            assert_eq!(unix_mode(&overwrite_path), 0o600);
            assert_eq!(fs::read(&overwrite_path).expect("read"), b"first-secret");

            let new_path = dir.path().join("fresh_dir").join("new_secret.bin");
            write_new_secret_file(&new_path, b"exclusive-secret").expect("write_new_secret_file");
            assert_eq!(unix_mode(&dir.path().join("fresh_dir")), 0o700);
            assert_eq!(unix_mode(&new_path), 0o600);
            assert_eq!(fs::read(&new_path).expect("read"), b"exclusive-secret");

            // Pre-existing 0644 destination must become 0600 after overwrite.
            let loose = dir.path().join("loose.bin");
            fs::write(&loose, b"old").expect("seed loose");
            fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
            write_secret_file(&loose, b"tight").expect("overwrite loose");
            assert_eq!(unix_mode(&loose), 0o600);
            assert_eq!(fs::read(&loose).expect("read loose"), b"tight");
            return;
        }

        let exe = std::env::current_exe().expect("current_exe");
        let output = std::process::Command::new("/bin/sh")
            .env(CHILD_ENV, "1")
            .arg("-c")
            .arg(
                "umask 000 && exec \"$1\" secret_file::tests::files_and_dirs_are_owner_only_under_permissive_umask --exact --test-threads=1 --nocapture",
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

    #[test]
    fn overwrite_replaces_existing_file_and_tightens_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("secret.bin");
        fs::write(&path, b"old-secret").expect("seed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        }

        write_secret_file(&path, b"new-secret").expect("overwrite");
        assert_eq!(fs::read(&path).expect("read"), b"new-secret");
        assert!(temp_files_in(dir.path()).is_empty());
        #[cfg(unix)]
        assert_eq!(unix_mode(&path), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn created_dirs_are_0700_and_existing_parent_is_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let existing = dir.path().join("existing");
        fs::create_dir(&existing).expect("create existing");
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).expect("chmod 0755");

        let nested_a = existing.join("level1");
        let nested_b = nested_a.join("level2");
        let path = nested_b.join("secret.bin");

        write_secret_file(&path, b"nested-payload").expect("write");
        assert_eq!(unix_mode(&existing), 0o755);
        assert_eq!(unix_mode(&nested_a), 0o700);
        assert_eq!(unix_mode(&nested_b), 0o700);
        assert_eq!(unix_mode(&path), 0o600);
        assert_eq!(fs::read(&path).expect("read"), b"nested-payload");
        assert!(temp_files_in(&nested_b).is_empty());
    }

    #[test]
    fn failed_writes_leave_original_intact_and_no_temp_files() {
        let dir = tempfile::tempdir().expect("tempdir");

        // (i) Destination is a non-empty directory: rename fails, directory intact, no .tmp.
        let dest_dir = dir.path().join("dir-dest");
        fs::create_dir(&dest_dir).expect("mkdir");
        fs::write(dest_dir.join("keep.txt"), b"keep").expect("seed child");
        let err = write_secret_file(&dest_dir, b"overwrite").expect_err("dir dest must fail");
        assert!(dest_dir.is_dir());
        assert_eq!(fs::read(dest_dir.join("keep.txt")).expect("read"), b"keep");
        assert!(temp_files_in(dir.path()).is_empty(), "err={err}");

        // (ii) Parent path is a regular file: fails without disturbing parent or leaving .tmp.
        let file_parent = dir.path().join("file-parent");
        fs::write(&file_parent, b"original-parent").expect("seed parent");
        let err = write_secret_file(&file_parent.join("child.bin"), b"nope")
            .expect_err("file parent must fail");
        assert_ne!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read(&file_parent).expect("read"), b"original-parent");
        assert!(temp_files_in(dir.path()).is_empty());

        // (iii) Read-only parent dir prevents temp creation; existing file stays intact.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = dir.path().join("locked");
            fs::create_dir(&locked).expect("mkdir locked");
            let existing = locked.join("secret.bin");
            fs::write(&existing, b"keep-me").expect("seed existing");
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).expect("chmod 0500");

            let res = write_secret_file(&existing, b"replacement");
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).expect("restore 0700");

            let err = res.expect_err("read-only dir must fail");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(fs::read(&existing).expect("read"), b"keep-me");
            assert!(temp_files_in(&locked).is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlink_destination_is_replaced_and_target_untouched() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target.txt");
        fs::write(&target, b"target-original").expect("seed target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod target");

        let link = dir.path().join("secret.link");
        symlink(&target, &link).expect("create symlink");

        write_secret_file(&link, b"secret-content").expect("write over symlink");

        let link_meta = fs::symlink_metadata(&link).expect("lstat link");
        assert!(
            !link_meta.file_type().is_symlink(),
            "destination symlink must be replaced by a regular file"
        );
        assert!(link_meta.is_file());
        assert_eq!(link_meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&link).expect("read new file"), b"secret-content");

        assert_eq!(fs::read(&target).expect("read target"), b"target-original");
        assert_eq!(unix_mode(&target), 0o644);
        assert!(temp_files_in(dir.path()).is_empty());
    }

    #[test]
    fn exclusive_write_fails_when_destination_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let existing = dir.path().join("existing.key");
        fs::write(&existing, b"original-key").expect("seed existing");

        let err = write_new_secret_file(&existing, b"new-key").expect_err("must refuse overwrite");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&existing).expect("read"), b"original-key");
        assert!(temp_files_in(dir.path()).is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = dir.path().join("link-target.txt");
            fs::write(&target, b"keep-target").expect("seed target");
            let link = dir.path().join("existing.link");
            symlink(&target, &link).expect("create symlink");
            let err =
                write_new_secret_file(&link, b"new-key").expect_err("must refuse existing symlink");
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
            assert!(fs::symlink_metadata(&link)
                .expect("lstat")
                .file_type()
                .is_symlink());
            assert_eq!(fs::read(&target).expect("read"), b"keep-target");
            assert!(temp_files_in(dir.path()).is_empty());
        }

        let fresh = dir.path().join("keys").join("fresh.key");
        write_new_secret_file(&fresh, b"fresh-key").expect("create fresh");
        assert_eq!(fs::read(&fresh).expect("read fresh"), b"fresh-key");
        assert!(temp_files_in(&dir.path().join("keys")).is_empty());
        #[cfg(unix)]
        {
            assert_eq!(unix_mode(&fresh), 0o600);
            assert_eq!(unix_mode(&dir.path().join("keys")), 0o700);
        }
    }

    #[cfg(unix)]
    #[test]
    fn ensure_secret_dir_rejects_dangling_symlink() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        let missing_target = dir.path().join("missing_target");
        let link = dir.path().join("dangling_dir");
        symlink(&missing_target, &link).expect("create dangling symlink");

        let err = ensure_secret_dir(&link).expect_err("dangling symlink must fail");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        let child_err =
            ensure_secret_dir(&link.join("child")).expect_err("child under dangling symlink");
        assert!(
            matches!(
                child_err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::AlreadyExists
            ),
            "unexpected error kind: {child_err:?}"
        );

        let meta = fs::symlink_metadata(&link).expect("lstat dangling");
        assert!(meta.file_type().is_symlink());
        assert!(!missing_target.exists());
    }

    #[test]
    fn write_new_secret_file_direct_creates_exclusive_0600_and_refuses_existing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fresh = dir.path().join("direct.key");
        write_new_secret_file_direct(&fresh, dir.path(), b"direct-secret")
            .expect("direct exclusive create");
        assert_eq!(fs::read(&fresh).expect("read"), b"direct-secret");
        #[cfg(unix)]
        assert_eq!(unix_mode(&fresh), 0o600);

        let err = write_new_secret_file_direct(&fresh, dir.path(), b"overwrite")
            .expect_err("must refuse existing file");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&fresh).expect("read intact"), b"direct-secret");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = dir.path().join("direct-target.txt");
            fs::write(&target, b"target-data").expect("seed target");
            let link = dir.path().join("direct.link");
            symlink(&target, &link).expect("create symlink");
            let err = write_new_secret_file_direct(&link, dir.path(), b"overwrite")
                .expect_err("must refuse existing symlink");
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
            assert!(fs::symlink_metadata(&link)
                .expect("lstat")
                .file_type()
                .is_symlink());
            assert_eq!(fs::read(&target).expect("target intact"), b"target-data");
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_temp_is_0600_before_any_byte_is_written() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (tmp, _file) =
            create_unique_temp(dir.path(), std::ffi::OsStr::new("agent.key")).unwrap();
        let meta = fs::metadata(&tmp).unwrap();
        assert_eq!(meta.len(), 0);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn write_secret_file_survives_stale_temps_from_a_reused_pid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        let next = TEMP_COUNTER.load(Ordering::Relaxed);
        for n in next..next + 16 {
            let stale = format!(".agent.key.{}.{n}.tmp", std::process::id());
            fs::write(dir.path().join(stale), b"stale").unwrap();
        }
        write_secret_file(&path, &[7]).unwrap();
        assert_eq!(fs::read(&path).unwrap(), vec![7]);
    }
}
