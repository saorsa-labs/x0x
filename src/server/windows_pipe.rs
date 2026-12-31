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

pub(crate) struct PipeListener {
    name: String,
    descriptor: Descriptor,
    server: NamedPipeServer,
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
        })
    }

    /// Wait for one client. The next instance is created before the connected
    /// one is handed out, so the name is never unowned. A failed connect also
    /// replaces its instance, which may be broken (for example a client that
    /// closed first), so the accept loop can retry on a fresh pending instance.
    pub(crate) async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        let connected = self.server.connect().await;
        let next = create(&self.name, &self.descriptor, false)?;
        let current = std::mem::replace(&mut self.server, next);
        connected.map(|()| current)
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
