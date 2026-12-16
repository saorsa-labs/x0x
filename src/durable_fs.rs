//! Cross-platform fsync helpers for existing files and parent directories.
//!
//! On Windows, `File::sync_all` calls `FlushFileBuffers`, which requires
//! `GENERIC_WRITE` on the handle and fails with `ERROR_ACCESS_DENIED`
//! (`os error 5`) on a read-only `File::open` handle. Reopening an existing
//! file with `OpenOptions::new().write(true)` (without `truncate` or
//! `create`) grants write access without modifying file contents.

use std::io;
use std::path::Path;

/// Fsync an existing regular file at `path` without creating or truncating it.
///
/// On Windows, opens with write access (`GENERIC_WRITE`) so
/// `FlushFileBuffers` succeeds; on Unix, keeps a read-only `File::open`.
pub(crate) fn sync_existing_file(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .sync_all()
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(path)?.sync_all()
    }
}

/// Fsync the parent directory of `path` on Unix so directory entry updates
/// survive a crash.
///
/// On Windows, returns `Ok(())` because NTFS metadata is journaled and
/// directory handles cannot be flushed via plain `std::fs::File::open`.
pub(crate) fn sync_parent_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Async variant of [`sync_existing_file`] executed on the blocking pool.
pub(crate) async fn sync_existing_file_async(path: &Path) -> io::Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || sync_existing_file(&path))
        .await
        .map_err(io::Error::other)?
}

/// Async variant of [`sync_parent_dir`] executed on the blocking pool on Unix
/// and returning `Ok(())` immediately on non-Unix targets.
pub(crate) async fn sync_parent_dir_async(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || sync_parent_dir(&path))
            .await
            .map_err(io::Error::other)?
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// W3-H-aware variant of [`sync_existing_file`]: runs inline when the W3-H
/// shim is active so paused-clock tests do not race the blocking pool.
pub(crate) async fn sync_existing_file_w3h(path: &Path) -> io::Result<()> {
    if crate::w3h_inline::shim_active() {
        sync_existing_file(path)
    } else {
        sync_existing_file_async(path).await
    }
}

/// W3-H-aware variant of [`sync_parent_dir`]: runs inline when the W3-H
/// shim is active so paused-clock tests do not race the blocking pool.
pub(crate) async fn sync_parent_dir_w3h(path: &Path) -> io::Result<()> {
    if crate::w3h_inline::shim_active() {
        sync_parent_dir(path)
    } else {
        sync_parent_dir_async(path).await
    }
}

#[cfg(test)]
mod windows_durable_storage {
    use super::*;

    #[tokio::test]
    async fn windows_durable_storage_durable_fs_helpers_sync_existing_and_parent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        let payload = br#"{"seq":1}"#;
        std::fs::write(&path, payload).expect("seed file");

        sync_existing_file(&path).expect("first sync_existing_file");
        sync_existing_file(&path).expect("second sync_existing_file");
        assert_eq!(
            std::fs::read(&path).expect("read after sync_existing_file"),
            payload,
            "sync_existing_file must not truncate or alter existing bytes"
        );

        let missing = dir.path().join("missing.json");
        let err = sync_existing_file(&missing).expect_err("missing file must error");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(
            !missing.exists(),
            "sync_existing_file must not create missing files"
        );

        sync_parent_dir(&path).expect("sync_parent_dir");

        sync_existing_file_async(&path)
            .await
            .expect("sync_existing_file_async");
        sync_parent_dir_async(&path)
            .await
            .expect("sync_parent_dir_async");
        sync_existing_file_w3h(&path)
            .await
            .expect("sync_existing_file_w3h");
        sync_parent_dir_w3h(&path)
            .await
            .expect("sync_parent_dir_w3h");

        assert_eq!(
            std::fs::read(&path).expect("read after async/w3h syncs"),
            payload,
            "async and w3h helpers must preserve existing bytes"
        );
    }
}
