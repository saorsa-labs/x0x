//! Reply extraction and safe reply-file reading for harness wakes.

use std::io::Read;
use std::path::Path;

use thiserror::Error;

/// Maximum captured reply bytes from stdout or a reply file (256 KiB).
pub(crate) const MAX_CAPTURED_REPLY_BYTES: usize = 256 * 1024;

/// How the child CLI emits its reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReplySource {
    /// Trimmed UTF-8 from stdout.
    Stdout,
    /// RFC 6901 JSON pointer into a JSON object on stdout (custom profiles only).
    StdoutJson {
        /// RFC 6901 pointer (e.g. `"/result"`).
        pointer: String,
    },
    /// Trimmed UTF-8 from `<scratch>/reply.txt` passed via `<flag> <path>`.
    File {
        /// CLI flag specifying the output reply file path.
        flag: String,
    },
}

/// Errors produced when reading or extracting a child CLI's reply.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum ReplyError {
    /// Reply was empty (or whitespace-only) after extraction and trimming.
    #[error("harness produced empty output")]
    EmptyOutput,
    /// Reply stdout was not valid JSON for `StdoutJson`.
    #[error("harness stdout was not valid JSON: {0}")]
    InvalidJson(String),
    /// JSON pointer did not resolve to a JSON string value.
    #[error("JSON pointer {pointer:?} did not resolve to a string")]
    InvalidJsonPointerTarget {
        /// Configured RFC 6901 pointer.
        pointer: String,
    },
    /// Reply file could not be safely opened, verified, or read.
    #[error("reply file error: {0}")]
    FileError(String),
}

/// Safely reads a reply file up to [`MAX_CAPTURED_REPLY_BYTES`].
///
/// On Unix, opens with `O_NOFOLLOW | O_NONBLOCK`, `fstat`s the open descriptor to
/// verify a regular file owned by the daemon UID with `nlink == 1`, and reads at
/// most `MAX_CAPTURED_REPLY_BYTES`.
pub(crate) fn read_reply_file(path: &Path) -> Result<Vec<u8>, ReplyError> {
    read_reply_file_with_limit(path, MAX_CAPTURED_REPLY_BYTES)
}

/// Safely reads a reply file up to `max_bytes`.
pub(crate) fn read_reply_file_with_limit(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, ReplyError> {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let daemon_uid = unsafe { libc::geteuid() };
        read_reply_file_unix(path, max_bytes, daemon_uid)
    }
    #[cfg(not(unix))]
    {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| ReplyError::FileError(format!("cannot stat {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(ReplyError::FileError(format!(
                "{} is not a regular non-symlink file",
                path.display()
            )));
        }
        let file = std::fs::File::open(path)
            .map_err(|e| ReplyError::FileError(format!("cannot open {}: {e}", path.display())))?;
        read_bounded(file, path, max_bytes)
    }
}

#[cfg(unix)]
pub(crate) fn read_reply_file_unix(
    path: &Path,
    max_bytes: usize,
    daemon_uid: u32,
) -> Result<Vec<u8>, ReplyError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            ReplyError::FileError(format!("cannot safely open {}: {e}", path.display()))
        })?;

    let meta = file
        .metadata()
        .map_err(|e| ReplyError::FileError(format!("cannot fstat {}: {e}", path.display())))?;

    if !meta.file_type().is_file() {
        return Err(ReplyError::FileError(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.uid() != daemon_uid {
        return Err(ReplyError::FileError(format!(
            "{} owner uid {} does not match daemon uid {}",
            path.display(),
            meta.uid(),
            daemon_uid
        )));
    }
    if meta.nlink() != 1 {
        return Err(ReplyError::FileError(format!(
            "{} has link count {} (expected 1)",
            path.display(),
            meta.nlink()
        )));
    }

    read_bounded(file, path, max_bytes)
}

fn read_bounded(file: std::fs::File, path: &Path, max_bytes: usize) -> Result<Vec<u8>, ReplyError> {
    let mut buf = Vec::new();
    file.take(max_bytes as u64)
        .read_to_end(&mut buf)
        .map_err(|e| ReplyError::FileError(format!("cannot read {}: {e}", path.display())))?;
    Ok(buf)
}

/// Extracts and trims the reply text from `stdout` or `file` according to `source`.
pub(crate) fn extract_reply(
    source: &ReplySource,
    stdout: &[u8],
    file: Option<&[u8]>,
) -> Result<String, ReplyError> {
    match source {
        ReplySource::Stdout => {
            let capped = &stdout[..stdout.len().min(MAX_CAPTURED_REPLY_BYTES)];
            let text = String::from_utf8_lossy(capped).trim().to_string();
            if text.is_empty() {
                Err(ReplyError::EmptyOutput)
            } else {
                Ok(text)
            }
        }
        ReplySource::StdoutJson { pointer } => {
            let capped = &stdout[..stdout.len().min(MAX_CAPTURED_REPLY_BYTES)];
            let value: serde_json::Value = serde_json::from_slice(capped)
                .map_err(|e| ReplyError::InvalidJson(e.to_string()))?;
            let Some(serde_json::Value::String(raw)) = value.pointer(pointer) else {
                return Err(ReplyError::InvalidJsonPointerTarget {
                    pointer: pointer.clone(),
                });
            };
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                Err(ReplyError::EmptyOutput)
            } else {
                Ok(trimmed)
            }
        }
        ReplySource::File { .. } => {
            let raw = file.ok_or_else(|| {
                ReplyError::FileError("reply file bytes were not provided".to_string())
            })?;
            let capped = &raw[..raw.len().min(MAX_CAPTURED_REPLY_BYTES)];
            let text = String::from_utf8_lossy(capped).trim().to_string();
            if text.is_empty() {
                Err(ReplyError::EmptyOutput)
            } else {
                Ok(text)
            }
        }
    }
}
