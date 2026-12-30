//! Connection ACL (default-closed connectivity policy).
//!
//! Fail-closed policy engine, loopback-only target validation, and a pure
//! gate function. The forwarder (shipped in v0.29.0, #183) calls
//! [`gate::evaluate_connect_gate`] at its inbound-accept seam after the peer
//! is verified + trusted and before `TcpStream::connect`.
//!
//! See ADR-0019 (`docs/adr/0019-connect-acl-default-closed.md`) and the
//! operator guide (`docs/connect-acl.md`).
//!
//! # Security model
//! - Default = [`acl::ConnectPolicy::Disabled`] (default-deny for embedders).
//! - Targets are **loopback only** (`127.0.0.0/8`, `::1`) and **numeric IP
//!   only** (no `localhost`); enforced at load time as a hard error.
//! - Matching is **exact** `(agent, machine, SocketAddr)` for pair/grant entries.
//!   `principal = "owner"` may list loopback port ranges (ADR-0074 Q4). No CIDR.
//!   `127.0.0.1:22` does not grant `\[::1\]:22`.
//! - [`LoadMode`] is **reused** from `exec::acl` so the
//!   missing-at-default-vs-explicit semantics stay bit-identical forever.

pub mod acl;
pub(crate) mod backoff;
pub mod diagnostics;
pub mod gate;
pub mod reconnector;
pub mod resume;

pub use crate::exec::acl::LoadMode;
pub use acl::{
    compose_connect_policy, connect_reload_compatible, default_connect_acl_path,
    default_connect_acl_path_for, is_loopback, load_connect_policy, parse_connect_policy,
    parse_owner_target, parse_target, validate_connect_entry_spec, ConnectAcl, ConnectAclEntrySpec,
    ConnectAclError, ConnectAclSummary, ConnectAllowEntry, ConnectOwnerEntry, ConnectPolicy,
    OwnerTarget,
};
pub use diagnostics::{ConnectDiagnostics, ConnectDiagnosticsSnapshot};
pub use gate::{
    evaluate_connect_gate, evaluate_connect_gate_for_principal,
    evaluate_connect_gate_for_principals, ConnectDenialReason,
};
pub use reconnector::{
    BoundedRedialCounts, OnlineReconnector, ReconnectAttemptPaths, ReconnectDiagnostics,
    ReconnectDiagnosticsSnapshot, ReconnectEstablishedPaths, ReconnectPathCounts,
    ReconnectorConfig,
};
pub use resume::{
    NetworkResumeConfig, NetworkResumeDetector, NetworkResumeEvent, NetworkResumeReason,
    NetworkResumeReport, NetworkResumeTrigger, ResumeClock, ResumeClockReading, ResumePeerVerdict,
    ResumeProbeOutcome, ResumeReannounceGate, SystemResumeClock,
};
