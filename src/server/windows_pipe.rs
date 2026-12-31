//! Shared Windows named-pipe listener used by both the upgrade-flush control
//! plane (`upgrade_flush.rs`, SDDL `D:P(A;;GA;;;OW)`) and the local HTTP API
//! (`local_api.rs`, SDDL `O:<TokenUser SID>D:P(A;;GA;;;OW)`).

use std::{ffi::c_void, io, os::windows::ffi::OsStrExt};

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn GetCurrentProcess() -> isize;
    fn GetProcessTimes(
        process: isize,
        creation: *mut u64,
        exit: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
}

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: i32,
}

/// A self-relative security descriptor owned by `LocalFree`.
struct Descriptor(*mut c_void);

// SAFETY: the descriptor is immutable after creation and only read by
// CreateNamedPipeW; LocalFree runs once, in Drop.
unsafe impl Send for Descriptor {}
unsafe impl Sync for Descriptor {}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the pointer came from the SDDL conversion and is freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// Error from [`PipeListener::accept`], distinguishing peer-connect failures
/// (where a fresh pending instance is already installed) from replacement
/// instance creation failures (which must be backed off and bounded).
#[derive(Debug)]
pub(crate) enum PipeAcceptError {
    /// Waiting for a client failed after a fresh replacement instance was
    /// installed.
    Connect(io::Error),
    /// Creating the next instance failed. The prior instance was disconnected
    /// and retired as a pipe-name anchor so it is never reused.
    Create(io::Error),
}

impl std::fmt::Display for PipeAcceptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(err) => write!(f, "named pipe connect failed: {err}"),
            Self::Create(err) => write!(f, "named pipe instance creation failed: {err}"),
        }
    }
}

impl std::error::Error for PipeAcceptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(err) | Self::Create(err) => Some(err),
        }
    }
}

pub(crate) struct PipeListener {
    name: String,
    descriptor: Descriptor,
    server: NamedPipeServer,
    /// Keeps a completed/failed instance alive only to retain pipe-name
    /// ownership and its DACL while next-instance creation is retrying; never
    /// passed to `connect()` or handed out again.
    server_retired: bool,
}

impl PipeListener {
    /// Bind the first named-pipe instance for `name` with the supplied `sddl`
    /// security descriptor.
    ///
    /// Preserves `first_pipe_instance(true)` on the initial instance so a
    /// squatter holding the same name causes bind to fail instead of attaching
    /// to the squatter's pipe, and `reject_remote_clients(true)` so remote SMB
    /// clients are never admitted.
    pub(crate) fn bind(name: &str, sddl: &str) -> io::Result<Self> {
        let sddl_wide: Vec<u16> = std::ffi::OsStr::new(sddl)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: `sddl_wide` is a nul-terminated UTF-16 buffer that outlives
        // the call; the output pointer is owned by `Descriptor` on success.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let descriptor = Descriptor(descriptor);
        // The first instance refuses a name another process already holds,
        // so a squatter cannot receive the owner's requests.
        let server = create(name, &descriptor, true)?;
        Ok(Self {
            name: name.to_owned(),
            descriptor,
            server,
            server_retired: false,
        })
    }

    /// Wait for one client. The next instance is created before the connected
    /// one is handed out, so the name is never unowned. A failed connect also
    /// replaces its instance, which may be broken (for example a client that
    /// closed first), so the accept loop can retry on a fresh pending instance.
    ///
    /// If creating the next instance fails, the prior instance is disconnected
    /// and retired instead of reused or dropped, preserving the pipe name and
    /// owner-only DACL until a later `accept` creates a fresh instance.
    pub(crate) async fn accept(&mut self) -> Result<NamedPipeServer, PipeAcceptError> {
        self.accept_with(create).await
    }

    async fn accept_with<F>(
        &mut self,
        mut create_next: F,
    ) -> Result<NamedPipeServer, PipeAcceptError>
    where
        F: FnMut(&str, &Descriptor, bool) -> io::Result<NamedPipeServer>,
    {
        if self.server_retired {
            let next = create_next(&self.name, &self.descriptor, false)
                .map_err(PipeAcceptError::Create)?;
            // `next` already holds the pipe name before the retired handle drops.
            self.server = next;
            self.server_retired = false;
        }

        let connected = self.server.connect().await;
        match create_next(&self.name, &self.descriptor, false) {
            Ok(next) => {
                let current = std::mem::replace(&mut self.server, next);
                connected
                    .map(|()| current)
                    .map_err(PipeAcceptError::Connect)
            }
            Err(err) => {
                // Dropping the last handle would release the pipe name to other
                // users; disconnect any client and retain the handle as an
                // unused anchor until a fresh replacement can be created.
                let _ = self.server.disconnect();
                self.server_retired = true;
                Err(PipeAcceptError::Create(err))
            }
        }
    }
}

fn create(name: &str, descriptor: &Descriptor, first: bool) -> io::Result<NamedPipeServer> {
    let mut attributes = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: descriptor.0,
        inherit: 0,
    };
    // SAFETY: `attributes` is a valid SECURITY_ATTRIBUTES whose descriptor
    // stays alive in the listener for every instance it creates.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                name,
                (&mut attributes as *mut SecurityAttributes).cast(),
            )
    }
}

pub(crate) fn process_creation_time() -> io::Result<u64> {
    let (mut creation, mut exit, mut kernel, mut user) = (0_u64, 0_u64, 0_u64, 0_u64);
    // SAFETY: the pseudo-handle needs no close; each output is an owned,
    // 8-byte FILETIME-sized buffer.
    if unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(creation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ClientOptions;

    #[tokio::test]
    async fn failed_create_retires_instance_preserves_pipe_ownership_and_recovers() {
        let name = format!(
            r"\\.\pipe\x0x-test-pipe-retire-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        );
        let sddl = "D:P(A;;GA;;;OW)";
        let mut listener = PipeListener::bind(&name, sddl).expect("bind");

        let mut client1 = ClientOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .expect("open client1");

        let err1 = listener
            .accept_with(|_, _, _| Err(io::Error::from_raw_os_error(232)))
            .await
            .expect_err("injected create failure");
        assert!(matches!(err1, PipeAcceptError::Create(_)));
        assert!(
            client1.write_all(b"stale").await.is_err(),
            "retired instance must disconnect its prior client"
        );
        drop(client1);
        assert!(
            PipeListener::bind(&name, sddl).is_err(),
            "pipe name must stay owned while server is retired even after client closes"
        );

        let err2 = listener
            .accept_with(|_, _, _| Err(io::Error::other("still failing")))
            .await
            .expect_err("second injected create failure");
        assert!(matches!(err2, PipeAcceptError::Create(_)));
        assert!(
            PipeListener::bind(&name, sddl).is_err(),
            "pipe name must still stay owned after repeated create failure"
        );

        let accept_task = tokio::spawn(async move {
            let server = listener.accept().await.expect("recover on fresh instance");
            (listener, server)
        });
        tokio::task::yield_now().await;

        let mut client2 = ClientOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .expect("open client2");
        let (_listener, mut server2) =
            tokio::time::timeout(std::time::Duration::from_secs(5), accept_task)
                .await
                .expect("accept in time")
                .expect("accept task join");

        client2.write_all(b"fresh").await.expect("write client2");
        let mut buf = [0_u8; 5];
        server2.read_exact(&mut buf).await.expect("read server2");
        assert_eq!(&buf, b"fresh");
    }
}
