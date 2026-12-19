//! CLI-side custom TOML harness profile loader and validator.
//!
//! Reads and validates `<data_dir>/harness-profiles/<name>.toml` using only
//! `x0x_api::harness` metadata and standard/crate-boundary types so `src/cli/**`
//! stays decoupled from core `crate::harness_adapter`.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;
use x0x_api::harness::{
    is_builtin_adapter_name, is_builtin_bin, is_executable_file, CUSTOM_PROFILES_DIR,
};

const MAX_CUSTOM_PROFILE_BYTES: u64 = 16 * 1024;
const MAX_CUSTOM_ARGV_TOKENS: usize = 64;
const MAX_CUSTOM_TOKEN_BYTES: usize = 1024;

const DENIED_EXACT_BINS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "csh",
    "tcsh",
    "ksh",
    "env",
    "sudo",
    "doas",
    "su",
    "xargs",
    "eval",
    "cmd",
    "powershell",
    "pwsh",
    "osascript",
    "bun",
    "deno",
    "busybox",
];

const DENIED_BIN_PREFIXES: &[&str] = &["python", "node", "ruby", "perl", "lua"];

const DENIED_BYPASS_FLAGS: &[&str] = &[
    "--dangerously-skip-permissions",
    "--allow-dangerously-skip-permissions",
    "--yolo",
    "-y",
    "--skip-permissions-unsafe",
    "--dangerously-bypass-approvals-and-sandbox",
    "--always-approve",
    "--auto-approve",
    "--dangerously-bypass-hook-trust",
    "--dangerously-allow-all",
    "--auto",
];

const DENIED_FLAG_VALUE_PAIRS: &[(&str, &str)] = &[
    ("--approval-mode", "yolo"),
    ("--permission-mode", "bypassPermissions"),
    ("--sandbox", "danger-full-access"),
];

const PROTECTED_SESSION_MARKER_VARS: &[&str] = &[
    "PATH",
    "X0X_HARNESS_WAKE",
    "HOME",
    "USER",
    "XDG_CONFIG_HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CONFIG_DIR",
];

/// Validated summary of a custom TOML profile for CLI enrolment and status display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CliCustomProfile {
    pub name: String,
    pub bin: String,
    pub bin_path: PathBuf,
}

/// Errors produced when loading or validating a custom TOML profile from the CLI.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(super) enum CliCustomProfileError {
    #[error("custom profile not found at {}", .0.display())]
    NotFound(PathBuf),
    #[error("I/O error reading custom profile {}: {detail}", path.display())]
    Io { path: PathBuf, detail: String },
    #[error("unsafe custom profile permissions or type at {}: {reason}", path.display())]
    UnsafePermissions { path: PathBuf, reason: String },
    #[error("custom profile {} exceeds {limit} byte limit ({size} bytes)", path.display())]
    TooLarge {
        path: PathBuf,
        size: u64,
        limit: u64,
    },
    #[error("invalid TOML in custom profile {}: {detail}", path.display())]
    ParseError { path: PathBuf, detail: String },
    #[error("invalid custom profile field `{field}`: {detail}")]
    Validation { field: &'static str, detail: String },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCustomProfile {
    schema_version: u32,
    name: String,
    bin: String,
    bin_path: String,
    #[serde(default)]
    pre_args: Vec<String>,
    #[serde(default)]
    same_owner_args: Vec<String>,
    #[serde(default)]
    session_marker_env: Vec<String>,
    prompt: RawPromptConfig,
    reply: RawReplyConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPromptConfig {
    kind: String,
    flag: Option<String>,
    trailing: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReplyConfig {
    kind: String,
    pointer: Option<String>,
    flag: Option<String>,
}

enum PromptSummary {
    Argv { flag: String },
    Stdin { trailing: Option<String> },
    File { flag: String },
}

enum ReplySummary {
    Stdout,
    StdoutJson,
    File { flag: String },
}

/// Loads and validates `<data_dir>/harness-profiles/<name>.toml`.
pub(super) fn load_custom_profile(
    data_dir: &Path,
    name: &str,
) -> Result<CliCustomProfile, CliCustomProfileError> {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let daemon_uid = unsafe { libc::geteuid() };
        load_custom_profile_with_uid(data_dir, name, daemon_uid)
    }
    #[cfg(not(unix))]
    {
        load_custom_profile_non_unix(data_dir, name)
    }
}

#[cfg(unix)]
fn load_custom_profile_with_uid(
    data_dir: &Path,
    name: &str,
    daemon_uid: u32,
) -> Result<CliCustomProfile, CliCustomProfileError> {
    use std::ffi::CString;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::{AsRawFd, FromRawFd};

    validate_profile_name_syntax(name)?;

    let dir_path = data_dir.join(CUSTOM_PROFILES_DIR);
    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&dir_path)
        .map_err(|e| map_open_error(&dir_path, e, "profile directory"))?;

    let dir_meta = dir_file.metadata().map_err(|e| CliCustomProfileError::Io {
        path: dir_path.clone(),
        detail: e.to_string(),
    })?;
    if !dir_meta.is_dir() {
        return Err(CliCustomProfileError::UnsafePermissions {
            path: dir_path,
            reason: "harness-profiles is not a directory".to_string(),
        });
    }
    if !is_allowed_owner_uid(dir_meta.uid(), daemon_uid) {
        return Err(CliCustomProfileError::UnsafePermissions {
            path: dir_path,
            reason: format!(
                "directory owner uid {} does not match daemon uid {} or root",
                dir_meta.uid(),
                daemon_uid
            ),
        });
    }
    let dir_mode = dir_meta.permissions().mode();
    if dir_mode & 0o077 != 0 {
        return Err(CliCustomProfileError::UnsafePermissions {
            path: dir_path,
            reason: format!(
                "directory permissions {:04o} must not allow group or world access (mode & 0o077 != 0)",
                dir_mode & 0o777
            ),
        });
    }

    let file_name = format!("{name}.toml");
    let file_path = dir_path.join(&file_name);
    let c_name =
        CString::new(file_name.as_str()).map_err(|e| CliCustomProfileError::Validation {
            field: "name",
            detail: format!("profile file name contains interior NUL: {e}"),
        })?;
    // SAFETY: `dir_file` is an open directory fd, `c_name` is a valid NUL-terminated
    // C string, and `fd < 0` is checked before wrapping in `File::from_raw_fd`.
    let fd = unsafe {
        libc::openat(
            dir_file.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(map_open_error(&file_path, err, "profile file"));
    }
    // SAFETY: `fd` is a valid, newly opened owned file descriptor from `openat`.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };

    let file_meta = file.metadata().map_err(|e| CliCustomProfileError::Io {
        path: file_path.clone(),
        detail: e.to_string(),
    })?;
    if !file_meta.file_type().is_file() {
        return Err(CliCustomProfileError::UnsafePermissions {
            path: file_path,
            reason: "profile is not a regular file".to_string(),
        });
    }
    if !is_allowed_owner_uid(file_meta.uid(), daemon_uid) {
        return Err(CliCustomProfileError::UnsafePermissions {
            path: file_path,
            reason: format!(
                "file owner uid {} does not match daemon uid {} or root",
                file_meta.uid(),
                daemon_uid
            ),
        });
    }
    let file_mode = file_meta.permissions().mode();
    if file_mode & 0o022 != 0 {
        return Err(CliCustomProfileError::UnsafePermissions {
            path: file_path,
            reason: format!(
                "file permissions {:04o} must not be group- or world-writable (mode & 0o022 != 0)",
                file_mode & 0o777
            ),
        });
    }
    if file_meta.len() > MAX_CUSTOM_PROFILE_BYTES {
        return Err(CliCustomProfileError::TooLarge {
            path: file_path,
            size: file_meta.len(),
            limit: MAX_CUSTOM_PROFILE_BYTES,
        });
    }

    let mut bytes = Vec::new();
    file.take(MAX_CUSTOM_PROFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| CliCustomProfileError::Io {
            path: file_path.clone(),
            detail: e.to_string(),
        })?;
    if bytes.len() as u64 > MAX_CUSTOM_PROFILE_BYTES {
        return Err(CliCustomProfileError::TooLarge {
            path: file_path,
            size: bytes.len() as u64,
            limit: MAX_CUSTOM_PROFILE_BYTES,
        });
    }

    parse_and_validate_profile(&file_path, &bytes, name, Some(daemon_uid))
}

#[cfg(not(unix))]
fn load_custom_profile_non_unix(
    data_dir: &Path,
    name: &str,
) -> Result<CliCustomProfile, CliCustomProfileError> {
    validate_profile_name_syntax(name)?;

    let dir_path = data_dir.join(CUSTOM_PROFILES_DIR);
    let dir_meta = std::fs::symlink_metadata(&dir_path)
        .map_err(|e| map_open_error(&dir_path, e, "profile directory"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(CliCustomProfileError::UnsafePermissions {
            path: dir_path,
            reason: "harness-profiles must be a real directory".to_string(),
        });
    }

    let file_path = dir_path.join(format!("{name}.toml"));
    let file_meta = std::fs::symlink_metadata(&file_path)
        .map_err(|e| map_open_error(&file_path, e, "profile file"))?;
    if file_meta.file_type().is_symlink() || !file_meta.file_type().is_file() {
        return Err(CliCustomProfileError::UnsafePermissions {
            path: file_path,
            reason: "profile must be a regular non-symlink file".to_string(),
        });
    }
    if file_meta.len() > MAX_CUSTOM_PROFILE_BYTES {
        return Err(CliCustomProfileError::TooLarge {
            path: file_path,
            size: file_meta.len(),
            limit: MAX_CUSTOM_PROFILE_BYTES,
        });
    }

    let file = std::fs::File::open(&file_path)
        .map_err(|e| map_open_error(&file_path, e, "profile file"))?;
    let mut bytes = Vec::new();
    file.take(MAX_CUSTOM_PROFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| CliCustomProfileError::Io {
            path: file_path.clone(),
            detail: e.to_string(),
        })?;
    if bytes.len() as u64 > MAX_CUSTOM_PROFILE_BYTES {
        return Err(CliCustomProfileError::TooLarge {
            path: file_path,
            size: bytes.len() as u64,
            limit: MAX_CUSTOM_PROFILE_BYTES,
        });
    }

    parse_and_validate_profile(&file_path, &bytes, name, None)
}

fn map_open_error(path: &Path, err: std::io::Error, kind: &str) -> CliCustomProfileError {
    if err.kind() == std::io::ErrorKind::NotFound {
        return CliCustomProfileError::NotFound(path.to_path_buf());
    }
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(code) if code == libc::ELOOP || code == libc::ENOTDIR) {
        return CliCustomProfileError::UnsafePermissions {
            path: path.to_path_buf(),
            reason: format!("{kind} failed O_NOFOLLOW/O_DIRECTORY check: {err}"),
        };
    }
    CliCustomProfileError::Io {
        path: path.to_path_buf(),
        detail: err.to_string(),
    }
}

#[cfg(unix)]
fn is_allowed_owner_uid(file_uid: u32, daemon_uid: u32) -> bool {
    file_uid == daemon_uid || file_uid == 0
}

fn parse_and_validate_profile(
    file_path: &Path,
    bytes: &[u8],
    expected_stem: &str,
    daemon_uid: Option<u32>,
) -> Result<CliCustomProfile, CliCustomProfileError> {
    let text = std::str::from_utf8(bytes).map_err(|e| CliCustomProfileError::ParseError {
        path: file_path.to_path_buf(),
        detail: format!("file is not valid UTF-8: {e}"),
    })?;
    let raw: RawCustomProfile =
        toml::from_str(text).map_err(|e| CliCustomProfileError::ParseError {
            path: file_path.to_path_buf(),
            detail: e.to_string(),
        })?;

    if raw.schema_version != 1 {
        return Err(CliCustomProfileError::Validation {
            field: "schema_version",
            detail: format!("expected 1, got {}", raw.schema_version),
        });
    }

    validate_profile_name_syntax(&raw.name)?;
    if raw.name != expected_stem {
        return Err(CliCustomProfileError::Validation {
            field: "name",
            detail: format!(
                "profile name {:?} must match file stem {:?}",
                raw.name, expected_stem
            ),
        });
    }

    validate_bin_name(&raw.bin)?;
    let bin_path = validate_custom_bin_path(&raw.bin, &raw.bin_path, daemon_uid)?;

    validate_argv_tokens(&raw.pre_args, &raw.same_owner_args)?;

    let prompt = validate_prompt_config(raw.prompt)?;
    let reply = validate_reply_config(raw.reply)?;

    validate_final_token_pairs(&raw.pre_args, &raw.same_owner_args, &reply, &prompt)?;

    for marker in &raw.session_marker_env {
        validate_session_marker(marker)?;
    }

    Ok(CliCustomProfile {
        name: raw.name,
        bin: raw.bin,
        bin_path,
    })
}

fn validate_profile_name_syntax(name: &str) -> Result<(), CliCustomProfileError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(CliCustomProfileError::Validation {
            field: "name",
            detail: "must be 1..=32 bytes matching ^[a-z0-9][a-z0-9_-]{0,31}$".to_string(),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(CliCustomProfileError::Validation {
            field: "name",
            detail: format!("must start with [a-z0-9]: {name:?}"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(CliCustomProfileError::Validation {
            field: "name",
            detail: format!("must match ^[a-z0-9][a-z0-9_-]{{0,31}}$: {name:?}"),
        });
    }
    if is_builtin_adapter_name(name) || matches!(name, "legacy" | "custom" | "all") {
        return Err(CliCustomProfileError::Validation {
            field: "name",
            detail: format!("reserved or built-in profile name {name:?}"),
        });
    }
    Ok(())
}

fn validate_bin_name(bin: &str) -> Result<(), CliCustomProfileError> {
    let bytes = bin.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(CliCustomProfileError::Validation {
            field: "bin",
            detail: "must be 1..=64 bytes matching ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$".to_string(),
        });
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(CliCustomProfileError::Validation {
            field: "bin",
            detail: format!("must start with [A-Za-z0-9]: {bin:?}"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CliCustomProfileError::Validation {
            field: "bin",
            detail: format!("must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$: {bin:?}"),
        });
    }
    if is_builtin_bin(bin) {
        return Err(CliCustomProfileError::Validation {
            field: "bin",
            detail: format!("cannot shadow built-in binary {bin:?}"),
        });
    }
    if is_denied_shell_or_interpreter(bin) {
        return Err(CliCustomProfileError::Validation {
            field: "bin",
            detail: format!("shell or interpreter binary {bin:?} is not allowed"),
        });
    }
    Ok(())
}

fn is_denied_shell_or_interpreter(bin: &str) -> bool {
    let lower = bin.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    DENIED_EXACT_BINS.contains(&stem)
        || DENIED_BIN_PREFIXES
            .iter()
            .any(|prefix| stem.starts_with(prefix))
}

fn custom_bin_name_matches(path: &Path, expected_bin: &str) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if cfg!(windows) {
        if file_name.eq_ignore_ascii_case(expected_bin) {
            return true;
        }
        if let Some((stem, ext)) = file_name.rsplit_once('.') {
            return ext.eq_ignore_ascii_case("exe") && stem.eq_ignore_ascii_case(expected_bin);
        }
        false
    } else {
        file_name == expected_bin
    }
}

fn validate_custom_bin_path(
    bin: &str,
    raw_path: &str,
    daemon_uid: Option<u32>,
) -> Result<PathBuf, CliCustomProfileError> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err(CliCustomProfileError::Validation {
            field: "bin_path",
            detail: "must be a non-empty path without NUL bytes".to_string(),
        });
    }
    let path = Path::new(raw_path);
    if !path.is_absolute() {
        return Err(CliCustomProfileError::Validation {
            field: "bin_path",
            detail: format!("must be an absolute path: {raw_path:?}"),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CliCustomProfileError::Validation {
            field: "bin_path",
            detail: format!("must not contain '..' components: {raw_path:?}"),
        });
    }
    if !custom_bin_name_matches(path, bin) {
        return Err(CliCustomProfileError::Validation {
            field: "bin_path",
            detail: format!("file name must match bin {bin:?}: {raw_path:?}"),
        });
    }
    if !is_executable_file(path) {
        return Err(CliCustomProfileError::Validation {
            field: "bin_path",
            detail: format!("must be an existing executable regular file: {raw_path:?}"),
        });
    }

    #[cfg(unix)]
    validate_unix_safe_bin_target(path, daemon_uid)?;
    #[cfg(not(unix))]
    let _ = daemon_uid;

    Ok(path.to_path_buf())
}

#[cfg(unix)]
fn validate_unix_safe_bin_target(
    bin_path: &Path,
    daemon_uid: Option<u32>,
) -> Result<(), CliCustomProfileError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let uid = daemon_uid.unwrap_or_else(|| {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    });

    let canonical =
        std::fs::canonicalize(bin_path).map_err(|e| CliCustomProfileError::Validation {
            field: "bin_path",
            detail: format!("cannot canonicalize {}: {e}", bin_path.display()),
        })?;
    if let Some(target_name) = canonical.file_name().and_then(|n| n.to_str()) {
        if is_denied_shell_or_interpreter(target_name) {
            return Err(CliCustomProfileError::Validation {
                field: "bin_path",
                detail: format!(
                    "resolved target {} is a disallowed shell or interpreter",
                    canonical.display()
                ),
            });
        }
    }

    let meta = std::fs::metadata(&canonical).map_err(|e| CliCustomProfileError::Validation {
        field: "bin_path",
        detail: format!("cannot stat {}: {e}", canonical.display()),
    })?;
    let mode = meta.permissions().mode();
    if !meta.is_file() || mode & 0o111 == 0 {
        return Err(CliCustomProfileError::Validation {
            field: "bin_path",
            detail: format!("target {} is not an executable file", canonical.display()),
        });
    }
    if mode & 0o002 != 0 {
        return Err(CliCustomProfileError::Validation {
            field: "bin_path",
            detail: format!("target {} must not be world-writable", canonical.display()),
        });
    }
    if !is_allowed_owner_uid(meta.uid(), uid) {
        return Err(CliCustomProfileError::Validation {
            field: "bin_path",
            detail: format!(
                "target {} owner uid {} does not match daemon uid {} or root",
                canonical.display(),
                meta.uid(),
                uid
            ),
        });
    }

    let Some(canonical_parent) = canonical.parent() else {
        return Err(CliCustomProfileError::Validation {
            field: "bin_path",
            detail: format!("target {} has no parent directory", canonical.display()),
        });
    };
    let canonical_parent_meta =
        std::fs::metadata(canonical_parent).map_err(|e| CliCustomProfileError::Validation {
            field: "bin_path",
            detail: format!("cannot stat parent {}: {e}", canonical_parent.display()),
        })?;
    if canonical_parent_meta.permissions().mode() & 0o002 != 0 {
        return Err(CliCustomProfileError::Validation {
            field: "bin_path",
            detail: format!(
                "parent directory {} must not be world-writable",
                canonical_parent.display()
            ),
        });
    }

    if let Some(link_parent) = bin_path.parent() {
        if link_parent != canonical_parent {
            let link_parent_meta =
                std::fs::metadata(link_parent).map_err(|e| CliCustomProfileError::Validation {
                    field: "bin_path",
                    detail: format!("cannot stat parent {}: {e}", link_parent.display()),
                })?;
            if link_parent_meta.permissions().mode() & 0o002 != 0 {
                return Err(CliCustomProfileError::Validation {
                    field: "bin_path",
                    detail: format!(
                        "parent directory {} must not be world-writable",
                        link_parent.display()
                    ),
                });
            }
        }
    }

    Ok(())
}

fn validate_argv_tokens(
    pre_args: &[String],
    same_owner_args: &[String],
) -> Result<(), CliCustomProfileError> {
    let total = pre_args.len() + same_owner_args.len();
    if total > MAX_CUSTOM_ARGV_TOKENS {
        return Err(CliCustomProfileError::Validation {
            field: "same_owner_args",
            detail: format!(
                "combined pre_args + same_owner_args has {total} tokens (limit {MAX_CUSTOM_ARGV_TOKENS})"
            ),
        });
    }

    for (field, slice) in [("pre_args", pre_args), ("same_owner_args", same_owner_args)] {
        for token in slice {
            validate_single_token(field, token)?;
        }
    }

    Ok(())
}

fn validate_final_token_pairs(
    pre_args: &[String],
    same_owner_args: &[String],
    reply: &ReplySummary,
    prompt: &PromptSummary,
) -> Result<(), CliCustomProfileError> {
    let mut tokens: Vec<&str> = Vec::with_capacity(pre_args.len() + same_owner_args.len() + 4);
    for arg in pre_args {
        tokens.push(arg.as_str());
    }
    for arg in same_owner_args {
        tokens.push(arg.as_str());
    }
    match reply {
        ReplySummary::File { flag } => {
            tokens.push(flag.as_str());
            tokens.push("<reply-path>");
        }
        ReplySummary::Stdout | ReplySummary::StdoutJson => {}
    }
    match prompt {
        PromptSummary::Argv { flag } => {
            tokens.push(flag.as_str());
            tokens.push("<prompt>");
        }
        PromptSummary::Stdin { trailing } => {
            if let Some(t) = trailing {
                tokens.push(t.as_str());
            }
        }
        PromptSummary::File { flag } => {
            tokens.push(flag.as_str());
            tokens.push("<prompt-path>");
        }
    }

    for pair in tokens.windows(2) {
        for &(flag, val) in DENIED_FLAG_VALUE_PAIRS {
            if pair[0].eq_ignore_ascii_case(flag) && pair[1].eq_ignore_ascii_case(val) {
                return Err(CliCustomProfileError::Validation {
                    field: "same_owner_args",
                    detail: format!("disallowed bypass flag pair {flag} {val}"),
                });
            }
        }
    }

    Ok(())
}

fn validate_single_token(field: &'static str, token: &str) -> Result<(), CliCustomProfileError> {
    if token.len() > MAX_CUSTOM_TOKEN_BYTES {
        return Err(CliCustomProfileError::Validation {
            field,
            detail: format!(
                "token exceeds {MAX_CUSTOM_TOKEN_BYTES} byte limit ({} bytes)",
                token.len()
            ),
        });
    }
    if token.contains('\0') {
        return Err(CliCustomProfileError::Validation {
            field,
            detail: "token must not contain NUL bytes".to_string(),
        });
    }

    if token.starts_with("--") {
        if let Some((head, val)) = token.split_once('=') {
            if DENIED_BYPASS_FLAGS
                .iter()
                .any(|d| d.starts_with("--") && head.eq_ignore_ascii_case(d))
            {
                return Err(CliCustomProfileError::Validation {
                    field,
                    detail: format!("disallowed bypass flag {token:?}"),
                });
            }
            for &(flag, denied_val) in DENIED_FLAG_VALUE_PAIRS {
                if head.eq_ignore_ascii_case(flag) && val.eq_ignore_ascii_case(denied_val) {
                    return Err(CliCustomProfileError::Validation {
                        field,
                        detail: format!("disallowed bypass flag {token:?}"),
                    });
                }
            }
        } else if DENIED_BYPASS_FLAGS
            .iter()
            .any(|d| d.starts_with("--") && token.eq_ignore_ascii_case(d))
        {
            return Err(CliCustomProfileError::Validation {
                field,
                detail: format!("disallowed bypass flag {token:?}"),
            });
        }
    } else if token == "-y" {
        return Err(CliCustomProfileError::Validation {
            field,
            detail: "disallowed bypass flag \"-y\"".to_string(),
        });
    }

    Ok(())
}

fn validate_flag_token(field: &'static str, flag: &str) -> Result<(), CliCustomProfileError> {
    validate_single_token(field, flag)?;
    if flag.len() < 2 || !flag.starts_with('-') || flag.contains('=') {
        return Err(CliCustomProfileError::Validation {
            field,
            detail: format!("flag {flag:?} must start with '-' and contain no '=' or NUL"),
        });
    }
    if DENIED_FLAG_VALUE_PAIRS
        .iter()
        .any(|(denied_flag, _)| flag.eq_ignore_ascii_case(denied_flag))
    {
        return Err(CliCustomProfileError::Validation {
            field,
            detail: format!("flag {flag:?} matches the flag half of a disallowed bypass pair"),
        });
    }
    Ok(())
}

fn validate_prompt_config(raw: RawPromptConfig) -> Result<PromptSummary, CliCustomProfileError> {
    match raw.kind.as_str() {
        "argv" => {
            if raw.trailing.is_some() {
                return Err(CliCustomProfileError::Validation {
                    field: "prompt.trailing",
                    detail: "trailing is only valid for prompt.kind = \"stdin\"".to_string(),
                });
            }
            let flag = raw.flag.ok_or_else(|| CliCustomProfileError::Validation {
                field: "prompt.flag",
                detail: "flag is required for prompt.kind = \"argv\"".to_string(),
            })?;
            validate_flag_token("prompt.flag", &flag)?;
            Ok(PromptSummary::Argv { flag })
        }
        "stdin" => {
            if raw.flag.is_some() {
                return Err(CliCustomProfileError::Validation {
                    field: "prompt.flag",
                    detail: "flag is not allowed for prompt.kind = \"stdin\"".to_string(),
                });
            }
            if let Some(ref trailing) = raw.trailing {
                validate_single_token("prompt.trailing", trailing)?;
            }
            Ok(PromptSummary::Stdin {
                trailing: raw.trailing,
            })
        }
        "file" => {
            if raw.trailing.is_some() {
                return Err(CliCustomProfileError::Validation {
                    field: "prompt.trailing",
                    detail: "trailing is only valid for prompt.kind = \"stdin\"".to_string(),
                });
            }
            let flag = raw.flag.ok_or_else(|| CliCustomProfileError::Validation {
                field: "prompt.flag",
                detail: "flag is required for prompt.kind = \"file\"".to_string(),
            })?;
            validate_flag_token("prompt.flag", &flag)?;
            Ok(PromptSummary::File { flag })
        }
        other => Err(CliCustomProfileError::Validation {
            field: "prompt.kind",
            detail: format!("expected \"argv\", \"stdin\", or \"file\", got {other:?}"),
        }),
    }
}

fn validate_reply_config(raw: RawReplyConfig) -> Result<ReplySummary, CliCustomProfileError> {
    match raw.kind.as_str() {
        "stdout" => {
            if raw.pointer.is_some() {
                return Err(CliCustomProfileError::Validation {
                    field: "reply.pointer",
                    detail: "pointer is only valid for reply.kind = \"stdout_json\"".to_string(),
                });
            }
            if raw.flag.is_some() {
                return Err(CliCustomProfileError::Validation {
                    field: "reply.flag",
                    detail: "flag is only valid for reply.kind = \"file\"".to_string(),
                });
            }
            Ok(ReplySummary::Stdout)
        }
        "stdout_json" => {
            if raw.flag.is_some() {
                return Err(CliCustomProfileError::Validation {
                    field: "reply.flag",
                    detail: "flag is only valid for reply.kind = \"file\"".to_string(),
                });
            }
            let pointer = raw
                .pointer
                .ok_or_else(|| CliCustomProfileError::Validation {
                    field: "reply.pointer",
                    detail: "pointer is required for reply.kind = \"stdout_json\"".to_string(),
                })?;
            if pointer.len() > MAX_CUSTOM_TOKEN_BYTES || pointer.contains('\0') {
                return Err(CliCustomProfileError::Validation {
                    field: "reply.pointer",
                    detail: "JSON pointer exceeds limit or contains NUL".to_string(),
                });
            }
            if !is_valid_json_pointer(&pointer) {
                return Err(CliCustomProfileError::Validation {
                    field: "reply.pointer",
                    detail: format!("invalid RFC 6901 JSON pointer: {pointer:?}"),
                });
            }
            Ok(ReplySummary::StdoutJson)
        }
        "file" => {
            if raw.pointer.is_some() {
                return Err(CliCustomProfileError::Validation {
                    field: "reply.pointer",
                    detail: "pointer is only valid for reply.kind = \"stdout_json\"".to_string(),
                });
            }
            let flag = raw.flag.ok_or_else(|| CliCustomProfileError::Validation {
                field: "reply.flag",
                detail: "flag is required for reply.kind = \"file\"".to_string(),
            })?;
            validate_flag_token("reply.flag", &flag)?;
            Ok(ReplySummary::File { flag })
        }
        other => Err(CliCustomProfileError::Validation {
            field: "reply.kind",
            detail: format!("expected \"stdout\", \"stdout_json\", or \"file\", got {other:?}"),
        }),
    }
}

fn is_valid_json_pointer(pointer: &str) -> bool {
    if pointer.is_empty() {
        return true;
    }
    if !pointer.starts_with('/') {
        return false;
    }
    let mut chars = pointer.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' && !matches!(chars.next(), Some('0' | '1')) {
            return false;
        }
    }
    true
}

fn validate_session_marker(marker: &str) -> Result<(), CliCustomProfileError> {
    let bytes = marker.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(CliCustomProfileError::Validation {
            field: "session_marker_env",
            detail: format!("must match ^[A-Z][A-Z0-9_]{{0,63}}$: {marker:?}"),
        });
    }
    if !bytes[0].is_ascii_uppercase()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(CliCustomProfileError::Validation {
            field: "session_marker_env",
            detail: format!("must match ^[A-Z][A-Z0-9_]{{0,63}}$: {marker:?}"),
        });
    }
    if PROTECTED_SESSION_MARKER_VARS
        .iter()
        .any(|v| v.eq_ignore_ascii_case(marker))
    {
        return Err(CliCustomProfileError::Validation {
            field: "session_marker_env",
            detail: format!("cannot strip protected base or auth environment variable {marker:?}"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn make_exec(dir: &Path, name: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        p
    }

    fn write_profile(data_dir: &Path, file_stem: &str, toml_body: &str) -> PathBuf {
        let dir = data_dir.join(CUSTOM_PROFILES_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join(format!("{file_stem}.toml"));
        std::fs::write(&path, toml_body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    #[test]
    fn loads_valid_custom_profile() {
        let data_dir = tempfile::tempdir().unwrap();
        let bin_dir = tempfile::tempdir().unwrap();
        let exe = make_exec(bin_dir.path(), "mycli");
        write_profile(
            data_dir.path(),
            "mycli",
            &format!(
                "schema_version = 1\nname = \"mycli\"\nbin = \"mycli\"\nbin_path = {:?}\nsame_owner_args = [\"--read-only\"]\n[prompt]\nkind = \"argv\"\nflag = \"--prompt\"\n[reply]\nkind = \"stdout\"\n",
                exe.to_string_lossy()
            ),
        );

        let loaded = load_custom_profile(data_dir.path(), "mycli").unwrap();
        assert_eq!(loaded.name, "mycli");
        assert_eq!(loaded.bin, "mycli");
        assert_eq!(loaded.bin_path, exe);
    }

    #[test]
    fn missing_profile_returns_not_found() {
        let data_dir = tempfile::tempdir().unwrap();
        let profiles_dir = data_dir.path().join(CUSTOM_PROFILES_DIR);
        std::fs::create_dir_all(&profiles_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&profiles_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let err = load_custom_profile(data_dir.path(), "absent").unwrap_err();
        assert!(matches!(err, CliCustomProfileError::NotFound(_)));
    }

    #[test]
    fn rejects_invalid_name_unknown_key_shell_and_bypass_flags() {
        let data_dir = tempfile::tempdir().unwrap();
        let bin_dir = tempfile::tempdir().unwrap();
        let exe = make_exec(bin_dir.path(), "mycli");

        assert!(matches!(
            load_custom_profile(data_dir.path(), "BadName"),
            Err(CliCustomProfileError::Validation { field: "name", .. })
        ));
        assert!(matches!(
            load_custom_profile(data_dir.path(), "claude"),
            Err(CliCustomProfileError::Validation { field: "name", .. })
        ));

        // Unknown / cross_owner key
        write_profile(
            data_dir.path(),
            "badkey",
            &format!(
                "schema_version = 1\nname = \"badkey\"\nbin = \"mycli\"\nbin_path = {:?}\ncross_owner = true\n[prompt]\nkind = \"argv\"\nflag = \"-p\"\n[reply]\nkind = \"stdout\"\n",
                exe.to_string_lossy()
            ),
        );
        assert!(matches!(
            load_custom_profile(data_dir.path(), "badkey"),
            Err(CliCustomProfileError::ParseError { .. })
        ));

        // Shell bin
        let sh_exe = make_exec(bin_dir.path(), "bash");
        write_profile(
            data_dir.path(),
            "shellcli",
            &format!(
                "schema_version = 1\nname = \"shellcli\"\nbin = \"bash\"\nbin_path = {:?}\n[prompt]\nkind = \"argv\"\nflag = \"-c\"\n[reply]\nkind = \"stdout\"\n",
                sh_exe.to_string_lossy()
            ),
        );
        assert!(matches!(
            load_custom_profile(data_dir.path(), "shellcli"),
            Err(CliCustomProfileError::Validation { field: "bin", .. })
        ));

        // Denied flag half on prompt.flag
        write_profile(
            data_dir.path(),
            "badflag",
            &format!(
                "schema_version = 1\nname = \"badflag\"\nbin = \"mycli\"\nbin_path = {:?}\n[prompt]\nkind = \"argv\"\nflag = \"--approval-mode\"\n[reply]\nkind = \"stdout\"\n",
                exe.to_string_lossy()
            ),
        );
        assert!(matches!(
            load_custom_profile(data_dir.path(), "badflag"),
            Err(CliCustomProfileError::Validation {
                field: "prompt.flag",
                ..
            })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_writable_file_or_world_accessible_dir() {
        use std::os::unix::fs::PermissionsExt;

        let data_dir = tempfile::tempdir().unwrap();
        let bin_dir = tempfile::tempdir().unwrap();
        let exe = make_exec(bin_dir.path(), "mycli");
        let path = write_profile(
            data_dir.path(),
            "permtest",
            &format!(
                "schema_version = 1\nname = \"permtest\"\nbin = \"mycli\"\nbin_path = {:?}\n[prompt]\nkind = \"argv\"\nflag = \"-p\"\n[reply]\nkind = \"stdout\"\n",
                exe.to_string_lossy()
            ),
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert!(matches!(
            load_custom_profile(data_dir.path(), "permtest"),
            Err(CliCustomProfileError::UnsafePermissions { .. })
        ));

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let dir = data_dir.path().join(CUSTOM_PROFILES_DIR);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            load_custom_profile(data_dir.path(), "permtest"),
            Err(CliCustomProfileError::UnsafePermissions { .. })
        ));
    }
}
