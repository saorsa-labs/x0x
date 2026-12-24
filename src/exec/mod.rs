//! Secure Tier-1 remote exec over signed/encrypted gossip DM.
//!
//! This module deliberately implements a constrained, non-interactive exec
//! primitive.  It is not an SSH replacement: commands are matched against a
//! restart-loaded argv allowlist, no shell is ever invoked, and requesters are
//! gated by the signed x0x `(AgentId, MachineId)` identity pair.

pub mod acl;
pub mod audit;
pub mod diagnostics;
pub mod jobs;
pub mod protocol;
pub mod service;

#[cfg(test)]
mod cold_restart_tests;
#[cfg(test)]
mod dm_cold_restart_tests;
#[cfg(test)]
mod enrollment_sync_tests;

pub use acl::{
    compose_exec_policy, default_exec_acl_path, exec_reload_compatible, load_exec_policy,
    validate_exec_entry_spec, AclReloadStatus, ExecAcl, ExecAclCommandSpec, ExecAclEntrySpec,
    ExecPolicy, LoadMode,
};
pub use diagnostics::{ExecDiagnostics, ExecDiagnosticsSnapshot};
pub use jobs::{ExecJob, ExecJobState, ExecStartError};
pub use protocol::{
    decode_frame_payload, decode_frame_payload_quiet, encode_frame_payload, DenialReason,
    ExecFrame, ExecRequestId, ExecRunResult, StreamKind, WarningKind, EXEC_DM_PREFIX,
};
pub use service::{ExecRunOptions, ExecService};
