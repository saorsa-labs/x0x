//! Private filesystem mode helpers (`0700` directories, `0600` files) on Unix.
//!
//! On non-Unix platforms (including Windows), tightening operations are no-ops
//! because data directories live under the per-user profile directory and
//! rely on the operating system's per-user profile ACLs.

use std::path::Path;

/// Create `path` (and any missing parents) and ensure `path` is `0700` on Unix.
///
/// Missing-parent creation uses `0o700` for newly created directories on Unix.
/// If `path` already exists as a real directory owned by the current effective
/// UID and has group/other permission bits set (`mode & 0o077 != 0`), it is
/// tightened to `0o700`. Symlinks, paths owned by another user, and permission
/// change errors are logged and never cause startup to fail.
pub(crate) fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        tighten_path(path, true, 0o700);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

/// Tighten an existing regular file at `path` to `0600` on Unix.
///
/// Missing files, symlinks, non-regular files, files owned by another UID, and
/// permission change errors are handled gracefully without returning an error.
pub(crate) fn ensure_private_file(path: &Path) {
    #[cfg(unix)]
    tighten_path(path, false, 0o600);
    #[cfg(not(unix))]
    let _ = path;
}

/// Pre-create `path` with mode `0600` on Unix if it does not yet exist.
///
/// Existing files and symlinks are left untouched (`create_new(true)`). Errors
/// are ignored so the caller's subsequent open reports the canonical I/O error.
pub(crate) fn create_private_file_if_missing(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path);
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Open `path` for appending, creating it with mode `0600` on Unix if missing.
pub(crate) async fn open_private_append_async(path: &Path) -> std::io::Result<tokio::fs::File> {
    let mut options = tokio::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).await
}

/// Write `data` to `path` (creating or truncating), using mode `0600` on Unix
/// and tightening any pre-existing regular file at `path`.
pub(crate) async fn write_private_file_async(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path).await?;
    ensure_private_file(path);
    file.write_all(data).await?;
    file.flush().await?;
    Ok(())
}

#[cfg(unix)]
fn tighten_path(path: &Path, expect_dir: bool, target_mode: u32) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    // Strip trailing separators so symlink_metadata inspects a symlink itself
    // rather than following it to its target directory.
    let normalized: PathBuf = path.components().collect();
    let path = normalized.as_path();

    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "failed to stat path while tightening permissions"
            );
            return;
        }
    };

    let ft = meta.file_type();
    if ft.is_symlink() {
        tracing::warn!(path = %path.display(), "leaving symlink permissions unchanged");
        return;
    }
    if (expect_dir && !ft.is_dir()) || (!expect_dir && !ft.is_file()) {
        return;
    }

    // SAFETY: geteuid takes no arguments and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        tracing::warn!(
            path = %path.display(),
            owner_uid = meta.uid(),
            euid,
            "skipping permission tightening on path owned by another user"
        );
        return;
    }

    let current_mode = meta.permissions().mode() & 0o777;
    if current_mode & 0o077 == 0 {
        return;
    }

    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(target_mode)) {
        tracing::warn!(
            path = %path.display(),
            from_mode = format_args!("{current_mode:04o}"),
            to_mode = format_args!("{target_mode:04o}"),
            error = %e,
            "failed to tighten permissions"
        );
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn ensure_private_dir_creates_new_dir_0700() {
        let root = tempfile::tempdir().expect("tempdir");
        let target = root.path().join("nested").join("data");
        ensure_private_dir(&target).expect("create private dir");
        assert!(target.is_dir());
        assert_eq!(mode(&target), 0o700);
    }

    #[test]
    fn ensure_private_dir_tightens_existing_0755_dir() {
        let root = tempfile::tempdir().expect("tempdir");
        let target = root.path().join("existing");
        std::fs::create_dir(&target).expect("create dir");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755))
            .expect("set 0755");
        assert_eq!(mode(&target), 0o755);

        ensure_private_dir(&target).expect("tighten existing dir");
        assert_eq!(mode(&target), 0o700);
    }

    #[test]
    fn ensure_private_dir_leaves_symlink_alone() {
        let root = tempfile::tempdir().expect("tempdir");
        let real_dir = root.path().join("real");
        std::fs::create_dir(&real_dir).expect("create real dir");
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o755))
            .expect("set 0755");

        let link = root.path().join("link");
        symlink(&real_dir, &link).expect("create symlink");

        ensure_private_dir(&link).expect("symlink dir should not error");
        assert_eq!(mode(&real_dir), 0o755);
    }

    #[test]
    fn ensure_private_file_tightens_0644_to_0600_and_ignores_missing_or_symlink() {
        let root = tempfile::tempdir().expect("tempdir");
        let missing = root.path().join("does-not-exist");
        ensure_private_file(&missing);
        assert!(!missing.exists());

        let file = root.path().join("data.db");
        std::fs::write(&file, b"hello").expect("write file");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("set 0644");
        assert_eq!(mode(&file), 0o644);

        ensure_private_file(&file);
        assert_eq!(mode(&file), 0o600);

        let target = root.path().join("target.txt");
        std::fs::write(&target, b"target").expect("write target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))
            .expect("set target 0644");
        let link = root.path().join("link.txt");
        symlink(&target, &link).expect("create symlink");

        ensure_private_file(&link);
        assert_eq!(mode(&target), 0o644);
    }

    #[test]
    fn ensure_private_dir_leaves_symlink_with_trailing_slash_alone() {
        let root = tempfile::tempdir().expect("tempdir");
        let real_dir = root.path().join("real");
        std::fs::create_dir(&real_dir).expect("create real dir");
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o755))
            .expect("set 0755");

        let link = root.path().join("link");
        symlink(&real_dir, &link).expect("create symlink");
        let link_with_slash = link.join("");
        assert!(link_with_slash.to_string_lossy().ends_with('/'));

        ensure_private_dir(&link_with_slash).expect("symlink dir with trailing slash");
        assert!(std::fs::symlink_metadata(&link)
            .expect("link meta")
            .file_type()
            .is_symlink());
        assert_eq!(mode(&real_dir), 0o755);
    }

    #[tokio::test]
    async fn write_private_file_async_tightens_existing_0644_file() {
        let root = tempfile::tempdir().expect("tempdir");
        let file = root.path().join("secret.txt");
        std::fs::write(&file, b"old").expect("write existing file");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("set 0644");
        assert_eq!(mode(&file), 0o644);

        write_private_file_async(&file, b"new secret")
            .await
            .expect("write private file");
        assert_eq!(mode(&file), 0o600);
        assert_eq!(std::fs::read(&file).expect("read file"), b"new secret");
    }
}
