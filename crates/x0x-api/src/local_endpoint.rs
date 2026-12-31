//! Local API endpoint derivation (`api.sock` on Unix, named pipe on Windows),
//! directory permission/ownership checks, and peer identity verification.

use std::fmt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Socket filename inside an instance's canonical data directory on Unix.
pub const LOCAL_API_SOCKET_NAME: &str = "api.sock";

/// Windows named-pipe prefix for the local HTTP API (distinct from the upgrade-flush pipe).
pub const LOCAL_API_PIPE_PREFIX: &str = r"\\.\pipe\x0x-api-";

/// Win32 `SECURITY_ANONYMOUS` QoS flag for named-pipe clients so the server
/// cannot impersonate the client beyond anonymous identity.
#[cfg(windows)]
#[doc(hidden)]
pub const WINDOWS_PIPE_SECURITY_ANONYMOUS: u32 =
    windows_sys::Win32::Storage::FileSystem::SECURITY_ANONYMOUS;

/// Derived local transport endpoint for an `x0xd` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalEndpoint {
    /// Per-instance Unix domain socket (`<canonical_data_dir>/api.sock`, mode `0600`).
    Unix(PathBuf),
    /// Per-instance Windows named pipe (`\\.\pipe\x0x-api-<32 hex>`).
    Pipe(String),
}

impl LocalEndpoint {
    /// Render the endpoint as a human-readable path or pipe name.
    pub fn as_display_string(&self) -> String {
        match self {
            Self::Unix(path) => path.display().to_string(),
            Self::Pipe(name) => name.clone(),
        }
    }
}

impl fmt::Display for LocalEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unix(path) => write!(f, "{}", path.display()),
            Self::Pipe(name) => f.write_str(name),
        }
    }
}

/// Typed error for local Unix-socket / Windows-named-pipe API transport checks.
///
/// Display messages are guaranteed not to contain `"not running"`, `"connection"`,
/// `"reset"`, or `"closed"`, so CLI exit-code classification and shutdown heuristics
/// never misclassify a local socket error.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LocalSocketError {
    /// The socket file or named pipe does not exist.
    Missing {
        /// Display string of the expected socket path or pipe name.
        endpoint: String,
        /// Instance data directory (used to direct the user to `x0xd.log`).
        data_dir: PathBuf,
    },
    /// The canonical Unix socket path exceeds the OS `sun_path` limit.
    PathTooLong {
        /// Canonical socket path that could not be bound or connected.
        path: PathBuf,
    },
    /// The OS denied access to the socket or pipe.
    PermissionDenied {
        /// Display string of the socket path or pipe name.
        endpoint: String,
    },
    /// A safety check refused the directory, path, or connected peer.
    Refused {
        /// Directory, socket path, or pipe name that failed validation.
        path: PathBuf,
        /// Human-readable reason for the refusal.
        reason: String,
    },
}

impl LocalSocketError {
    /// Returns `true` when retrying later may succeed (for example while `x0xd` restarts).
    ///
    /// Permanent path, permission, and security refusals return `false`.
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Missing { .. })
    }

    /// Format a CLI-facing error message with an instance-appropriate hint.
    ///
    /// When `older_x0xd_version` is `Some`, the installed `x0xd` binary is older
    /// than this CLI, so restarting would launch the old daemon again; the hint
    /// tells the user to install a matching `x0xd` instead of running `x0x restart`.
    pub fn format_for_cli(
        &self,
        instance_name: Option<&str>,
        used_data_dir_flag: bool,
        older_x0xd_version: Option<&str>,
    ) -> String {
        match self {
            Self::Missing { endpoint, data_dir } => {
                let action = if let Some(old_ver) = older_x0xd_version {
                    format!("Install a matching x0xd (found x0xd {old_ver}) and restart it")
                } else if used_data_dir_flag {
                    "Restart that x0xd".to_string()
                } else if let Some(name) = instance_name {
                    format!("Restart x0xd with: x0x --name {name} restart")
                } else {
                    "Restart x0xd with: x0x restart".to_string()
                };
                format!(
                    "no local API at {endpoint}. {action}. If this stays, x0xd could not create it: see x0xd.log in {}",
                    data_dir.display()
                )
            }
            _ => self.to_string(),
        }
    }
}

impl fmt::Display for LocalSocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing { endpoint, data_dir } => write!(
                f,
                "no local API at {endpoint}. Restart x0xd with: x0x restart. If this stays, x0xd could not create it: see x0xd.log in {}",
                data_dir.display()
            ),
            Self::PathTooLong { path } => write!(
                f,
                "{} is too long for a Unix socket. Use a shorter data directory or instance name, or --api with X0X_API_TOKEN",
                path.display()
            ),
            Self::PermissionDenied { endpoint } => write!(
                f,
                "cannot open {endpoint}: permission denied. x0xd runs as another user; use --api with X0X_API_TOKEN"
            ),
            Self::Refused { path, reason } => write!(f, "refusing {}: {reason}", path.display()),
        }
    }
}

impl std::error::Error for LocalSocketError {}

/// Derive the Windows named pipe name for a canonical instance data directory.
///
/// Windows paths are case-insensitive, so the canonical path is lowercased
/// before hashing, matching `upgrade_flush::pipe_name` with a distinct prefix.
#[doc(hidden)]
pub fn windows_api_pipe_name(canonical_root: &Path) -> String {
    let digest = Sha256::digest(canonical_root.to_string_lossy().to_lowercase().as_bytes());
    let hex = hex::encode(&digest[..16]);
    format!("{LOCAL_API_PIPE_PREFIX}{hex}")
}

/// Derive the local API endpoint from an instance's data directory.
///
/// Canonicalizes `instance_dir` first. On Unix, validates that
/// `<canonical>/api.sock` fits in the platform's `sockaddr_un.sun_path` using
/// `std::os::unix::net::SocketAddr::from_pathname`.
pub fn local_api_endpoint(instance_dir: &Path) -> Result<LocalEndpoint, LocalSocketError> {
    let canonical = std::fs::canonicalize(instance_dir).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => LocalSocketError::Missing {
            endpoint: if cfg!(windows) {
                windows_api_pipe_name(instance_dir)
            } else {
                instance_dir
                    .join(LOCAL_API_SOCKET_NAME)
                    .display()
                    .to_string()
            },
            data_dir: instance_dir.to_path_buf(),
        },
        std::io::ErrorKind::PermissionDenied => LocalSocketError::PermissionDenied {
            endpoint: instance_dir.display().to_string(),
        },
        _ => LocalSocketError::Refused {
            path: instance_dir.to_path_buf(),
            reason: format!("cannot resolve directory: {err}"),
        },
    })?;

    #[cfg(unix)]
    {
        let socket_path = canonical.join(LOCAL_API_SOCKET_NAME);
        if std::os::unix::net::SocketAddr::from_pathname(&socket_path).is_err() {
            return Err(LocalSocketError::PathTooLong { path: socket_path });
        }
        Ok(LocalEndpoint::Unix(socket_path))
    }

    #[cfg(windows)]
    {
        Ok(LocalEndpoint::Pipe(windows_api_pipe_name(&canonical)))
    }

    #[cfg(not(any(unix, windows)))]
    {
        Err(LocalSocketError::Refused {
            path: canonical,
            reason: "local API endpoint unsupported on this platform".to_string(),
        })
    }
}

/// Return the current process's effective UID.
#[cfg(unix)]
#[doc(hidden)]
pub fn current_euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// Check socket directory owner and mode for a client connecting to `dir`.
#[cfg(unix)]
#[doc(hidden)]
pub fn check_client_socket_dir(
    dir: &Path,
    dir_uid: u32,
    mode: u32,
    euid: u32,
) -> Result<(), LocalSocketError> {
    if euid != 0 && dir_uid != euid && dir_uid != 0 {
        return Err(LocalSocketError::Refused {
            path: dir.to_path_buf(),
            reason: format!("owned by uid {dir_uid}"),
        });
    }
    if mode & 0o022 != 0 {
        return Err(LocalSocketError::Refused {
            path: dir.to_path_buf(),
            reason: "other users can write to it".to_string(),
        });
    }
    Ok(())
}

/// Check socket directory owner and mode for the daemon before binding in `dir`.
///
/// The daemon requires the canonical directory to be owned by its own effective UID
/// and not writable by group or others (`mode & 0o022 == 0`).
#[cfg(unix)]
#[doc(hidden)]
pub fn check_daemon_socket_dir(
    dir: &Path,
    dir_uid: u32,
    mode: u32,
    euid: u32,
) -> Result<(), LocalSocketError> {
    if dir_uid != euid {
        return Err(LocalSocketError::Refused {
            path: dir.to_path_buf(),
            reason: format!("owned by uid {dir_uid}"),
        });
    }
    if mode & 0o022 != 0 {
        return Err(LocalSocketError::Refused {
            path: dir.to_path_buf(),
            reason: "other users can write to it".to_string(),
        });
    }
    Ok(())
}

/// Inspect a canonical directory on disk using the daemon's socket-directory policy.
#[cfg(unix)]
#[doc(hidden)]
pub fn verify_daemon_socket_dir(canonical_dir: &Path) -> Result<u32, LocalSocketError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::metadata(canonical_dir).map_err(|err| LocalSocketError::Refused {
        path: canonical_dir.to_path_buf(),
        reason: format!("cannot inspect directory: {err}"),
    })?;
    if !meta.is_dir() {
        return Err(LocalSocketError::Refused {
            path: canonical_dir.to_path_buf(),
            reason: "not a directory".to_string(),
        });
    }
    let dir_uid = meta.uid();
    let mode = meta.permissions().mode();
    check_daemon_socket_dir(canonical_dir, dir_uid, mode, current_euid())?;
    Ok(dir_uid)
}

/// Inspect a canonical directory on disk using the client's socket-directory policy.
///
/// Returns the directory's owning UID on success so the caller can pass it to
/// [`peer_is_trusted`] after connecting.
#[cfg(unix)]
#[doc(hidden)]
pub fn verify_client_socket_dir(canonical_dir: &Path) -> Result<u32, LocalSocketError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::metadata(canonical_dir).map_err(|err| {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            LocalSocketError::PermissionDenied {
                endpoint: canonical_dir.display().to_string(),
            }
        } else {
            LocalSocketError::Refused {
                path: canonical_dir.to_path_buf(),
                reason: format!("cannot inspect directory: {err}"),
            }
        }
    })?;
    if !meta.is_dir() {
        return Err(LocalSocketError::Refused {
            path: canonical_dir.to_path_buf(),
            reason: "not a directory".to_string(),
        });
    }
    let dir_uid = meta.uid();
    let mode = meta.permissions().mode();
    check_client_socket_dir(canonical_dir, dir_uid, mode, current_euid())?;
    Ok(dir_uid)
}

/// Return whether a connected Unix-socket peer UID is trusted.
///
/// - Same effective UID or root (`0`) is always trusted.
/// - When the caller itself is root (`euid == 0`), the directory owner (`dir_uid`)
///   is also trusted.
/// - For the daemon, `dir_uid == euid`, so this trusts only the daemon's own
///   effective UID or root (`0`).
#[cfg(unix)]
#[doc(hidden)]
pub fn peer_is_trusted(peer_uid: u32, euid: u32, dir_uid: u32) -> bool {
    peer_uid == euid || peer_uid == 0 || (euid == 0 && peer_uid == dir_uid)
}

#[cfg(windows)]
mod windows_sid {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::{AsRawHandle, BorrowedHandle};

    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        CopySid, EqualSid, GetLengthSid, GetTokenInformation, TokenUser,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Owned binary Windows SID copied from `TokenUser` (4-byte aligned for Win32 `SID`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UserSid {
        words: Vec<u32>,
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned Win32 token handle opened by `OpenProcessToken`.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    struct LocalAllocGuard(HLOCAL);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by Win32 (`ConvertSidToStringSidW` / `GetSecurityInfo`).
                unsafe { LocalFree(self.0) };
            }
        }
    }

    impl UserSid {
        /// Convert this SID to its canonical SDDL string form (for example `"S-1-5-21-..."`).
        pub fn to_sddl_string(&self) -> io::Result<String> {
            let mut wide_ptr: *mut u16 = std::ptr::null_mut();
            // SAFETY: `self.words` holds a valid 4-byte-aligned copied SID; `ConvertSidToStringSidW`
            // writes a LocalAlloc-owned NUL-terminated UTF-16 string to `wide_ptr`.
            let ok = unsafe { ConvertSidToStringSidW(self.as_psid(), &mut wide_ptr) };
            if ok == 0 || wide_ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            let _guard = LocalAllocGuard(wide_ptr.cast());
            let mut len = 0usize;
            // SAFETY: `wide_ptr` is NUL-terminated by `ConvertSidToStringSidW`.
            unsafe {
                while *wide_ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(wide_ptr, len);
                Ok(String::from_utf16_lossy(slice))
            }
        }

        fn as_psid(&self) -> PSID {
            self.words.as_ptr() as PSID
        }
    }

    /// Return the current process's `TokenUser` SID (never `TokenOwner`, so
    /// elevated processes still identify the user rather than `BUILTIN\Administrators`).
    pub fn current_user_sid() -> io::Result<UserSid> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `token` receives
        // an owned handle closed by `HandleGuard`.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        // SAFETY: probing required buffer size with null output pointer.
        let first =
            unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
        if first != 0 || needed == 0 {
            return Err(io::Error::other(
                "unexpected GetTokenInformation size probe result",
            ));
        }
        let last = io::Error::last_os_error();
        if last.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(last);
        }
        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(io::Error::other(
                "GetTokenInformation returned buffer smaller than TOKEN_USER",
            ));
        }

        // 8-byte aligned buffer for `TOKEN_USER`.
        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        // SAFETY: `buf` is 8-byte aligned and at least `needed` bytes long.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(io::Error::other(
                "GetTokenInformation wrote fewer bytes than TOKEN_USER",
            ));
        }

        // SAFETY: `GetTokenInformation(TokenUser)` populated at least `size_of::<TOKEN_USER>()` bytes at `buf`.
        let psid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        if psid.is_null() {
            return Err(io::Error::other("TokenUser returned null SID"));
        }

        // SAFETY: `psid` points to a valid SID inside `buf`.
        let sid_len = unsafe { GetLengthSid(psid) };
        if sid_len == 0 {
            return Err(io::Error::last_os_error());
        }
        let word_count = (sid_len as usize).div_ceil(std::mem::size_of::<u32>());
        let mut sid_words = vec![0u32; word_count];
        let dest_len = (word_count * std::mem::size_of::<u32>()) as u32;
        // SAFETY: `sid_words` is 4-byte aligned and at least `sid_len` bytes long.
        let copied = unsafe { CopySid(dest_len, sid_words.as_mut_ptr().cast(), psid) };
        if copied == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(UserSid { words: sid_words })
    }

    /// Verify that the kernel object behind `handle` (an open named pipe handle)
    /// is owned by `sid`.
    pub fn pipe_owner_is(handle: BorrowedHandle<'_>, sid: &UserSid) -> io::Result<bool> {
        let mut owner_psid: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `handle` is borrowed alive for this call; on ERROR_SUCCESS,
        // `GetSecurityInfo` allocates `sd` via LocalAlloc which `_sd_guard` frees.
        let status = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle() as HANDLE,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_psid,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let _sd_guard = LocalAllocGuard(sd);
        if owner_psid.is_null() {
            return Ok(false);
        }
        // SAFETY: `owner_psid` points inside `sd` (alive until `_sd_guard` drops),
        // and `sid.as_psid()` is a valid copied SID.
        Ok(unsafe { EqualSid(owner_psid, sid.as_psid()) } != 0)
    }

    /// Build the SDDL string for the Windows local API named pipe:
    /// explicit `TokenUser` owner + protected DACL granting full access to owner only.
    pub fn api_pipe_sddl(sid: &UserSid) -> io::Result<String> {
        Ok(format!("O:{}D:P(A;;GA;;;OW)", sid.to_sddl_string()?))
    }

    /// Invoke `f` with a `SECURITY_ATTRIBUTES` pointer configured with the
    /// current user's `TokenUser` owner SDDL (`api_pipe_sddl`), freeing the
    /// descriptor after `f` returns.
    pub fn with_api_pipe_security_attributes<T>(
        f: impl FnOnce(*mut c_void) -> io::Result<T>,
    ) -> io::Result<T> {
        use std::os::windows::ffi::OsStrExt;

        #[repr(C)]
        struct SecurityAttributes {
            length: u32,
            descriptor: PSECURITY_DESCRIPTOR,
            inherit: i32,
        }

        let sid = current_user_sid()?;
        let sddl = api_pipe_sddl(&sid)?;
        let sddl_wide: Vec<u16> = std::ffi::OsStr::new(&sddl)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl_wide` is NUL-terminated UTF-16; on non-zero return `sd`
        // is allocated via LocalAlloc and freed by `_sd_guard`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let _sd_guard = LocalAllocGuard(sd);
        let mut sa = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: sd,
            inherit: 0,
        };
        f((&mut sa as *mut SecurityAttributes).cast())
    }
}

#[cfg(windows)]
#[doc(hidden)]
pub use windows_sid::{
    api_pipe_sddl, current_user_sid, pipe_owner_is, with_api_pipe_security_attributes, UserSid,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_pipe_name_is_stable_case_insensitive_and_distinct_from_flush() {
        let upper = Path::new(r"C:\Users\Alice\AppData\Roaming\x0x");
        let lower = Path::new(r"c:\users\alice\appdata\roaming\x0x");
        let a = windows_api_pipe_name(upper);
        let b = windows_api_pipe_name(lower);
        assert_eq!(a, b);
        assert!(a.starts_with(LOCAL_API_PIPE_PREFIX));
        assert_eq!(a.len(), LOCAL_API_PIPE_PREFIX.len() + 32);
        assert!(!a.contains("upgrade-flush"));
    }

    #[test]
    fn error_texts_avoid_reserved_substrings_and_format_hints() {
        let forbidden = ["not running", "connection", "reset", "closed"];
        let cases = [
            LocalSocketError::Missing {
                endpoint: "/tmp/x0x/api.sock".to_string(),
                data_dir: PathBuf::from("/tmp/x0x"),
            },
            LocalSocketError::PathTooLong {
                path: PathBuf::from("/tmp/very/long/api.sock"),
            },
            LocalSocketError::PermissionDenied {
                endpoint: "/tmp/x0x/api.sock".to_string(),
            },
            LocalSocketError::Refused {
                path: PathBuf::from("/tmp/x0x/api.sock"),
                reason: "not a socket".to_string(),
            },
            LocalSocketError::Refused {
                path: PathBuf::from("/tmp/x0x"),
                reason: "other users can write to it".to_string(),
            },
            LocalSocketError::Refused {
                path: PathBuf::from("/tmp/x0x"),
                reason: "owned by uid 1001".to_string(),
            },
            LocalSocketError::Refused {
                path: PathBuf::from("/tmp/x0x/api.sock"),
                reason: "it belongs to another user".to_string(),
            },
        ];

        for err in &cases {
            let texts = [
                err.to_string(),
                err.format_for_cli(None, false, None),
                err.format_for_cli(Some("alice"), false, None),
                err.format_for_cli(None, true, None),
                err.format_for_cli(None, false, Some("0.72.0")),
            ];
            for text in &texts {
                let lower = text.to_ascii_lowercase();
                for word in forbidden {
                    assert!(
                        !lower.contains(word),
                        "error text {text:?} must not contain {word:?}"
                    );
                }
            }
        }

        let missing = &cases[0];
        assert!(missing
            .format_for_cli(None, false, None)
            .contains("x0x restart"));
        assert!(missing
            .format_for_cli(Some("alice"), false, None)
            .contains("x0x --name alice restart"));
        let data_dir_msg = missing.format_for_cli(None, true, None);
        assert!(data_dir_msg.contains("Restart that x0xd"));
        assert!(!data_dir_msg.contains("x0x restart"));
        let older_msg = missing.format_for_cli(None, false, Some("0.72.0"));
        assert!(older_msg.contains("Install a matching x0xd"));
        assert!(!older_msg.contains("x0x restart"));
    }

    #[cfg(unix)]
    #[test]
    fn dir_policy() {
        let dir = Path::new("/tmp/d");
        // Client policy: own, root, foreign; modes 0700, 0755, 0775, 0777; client as root.
        assert!(check_client_socket_dir(dir, 1000, 0o700, 1000).is_ok());
        assert!(check_client_socket_dir(dir, 1000, 0o755, 1000).is_ok());
        assert!(check_client_socket_dir(dir, 0, 0o755, 1000).is_ok());
        assert!(check_client_socket_dir(dir, 1001, 0o700, 1000).is_err());
        assert!(check_client_socket_dir(dir, 1000, 0o775, 1000).is_err());
        assert!(check_client_socket_dir(dir, 1000, 0o777, 1000).is_err());
        // Client as root accepts any owner if mode is safe, still rejects group/world writable.
        assert!(check_client_socket_dir(dir, 1001, 0o700, 0).is_ok());
        assert!(check_client_socket_dir(dir, 1001, 0o755, 0).is_ok());
        assert!(check_client_socket_dir(dir, 1001, 0o775, 0).is_err());

        // Daemon policy: must be own euid and mode & 0o022 == 0.
        assert!(check_daemon_socket_dir(dir, 1000, 0o700, 1000).is_ok());
        assert!(check_daemon_socket_dir(dir, 1000, 0o755, 1000).is_ok());
        assert!(check_daemon_socket_dir(dir, 0, 0o755, 1000).is_err());
        assert!(check_daemon_socket_dir(dir, 1001, 0o700, 1000).is_err());
        assert!(check_daemon_socket_dir(dir, 1000, 0o775, 1000).is_err());
        assert!(check_daemon_socket_dir(dir, 1000, 0o777, 1000).is_err());
        assert!(check_daemon_socket_dir(dir, 1001, 0o700, 0).is_err());
        assert!(check_daemon_socket_dir(dir, 0, 0o700, 0).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn peer_uid_policy() {
        // Non-root daemon/client: own uid and root are trusted; other uids rejected.
        assert!(peer_is_trusted(1000, 1000, 1000));
        assert!(peer_is_trusted(0, 1000, 1000));
        assert!(!peer_is_trusted(1001, 1000, 1000));
        assert!(!peer_is_trusted(1001, 1000, 1001));
        // Root client: trusts root and directory owner, rejects third uid.
        assert!(peer_is_trusted(0, 0, 1000));
        assert!(peer_is_trusted(1000, 0, 1000));
        assert!(!peer_is_trusted(1001, 0, 1000));
        // Root daemon (dir_uid == euid == 0): trusts only root.
        assert!(peer_is_trusted(0, 0, 0));
        assert!(!peer_is_trusted(1000, 0, 0));
    }
}
