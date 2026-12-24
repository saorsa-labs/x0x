//! Connect diagnostics — counter surface for connect allow/deny decisions.
//!
//! Minimal-scope mirror of `exec/diagnostics.rs`. The forwarder (shipped in
//! #183) calls [`ConnectDiagnostics::record_allowed`] /
//! [`record_denied`](ConnectDiagnostics::record_denied) on each authorized or
//! denied forward when connect is enabled, so the counters reflect live
//! traffic; they read `0` when connect is disabled (the default). Connect
//! diagnostics is counters, the ACL summary and advisory ACL warnings only;
//! there is no session machinery.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::Serialize;

use crate::connect::acl::warnings::abbreviate_home;
use crate::connect::acl::ConnectAclSummary;
use crate::connect::gate::ConnectDenialReason;
use crate::connect::reconnector::{ReconnectDiagnostics, ReconnectDiagnosticsSnapshot};
use crate::exec::acl::AclReloadStatus;

/// Atomic allow/deny counters + per-reason denial breakdown.
#[derive(Debug)]
pub struct ConnectDiagnostics {
    streams_allowed: std::sync::atomic::AtomicU64,
    streams_denied: std::sync::atomic::AtomicU64,
    denial_breakdown: Mutex<HashMap<ConnectDenialReason, u64>>,
    acl_summary: Mutex<ConnectAclSummary>,
    acl_warnings: Mutex<Vec<String>>,
    acl_reload: Mutex<AclReloadStatus>,
    reconnector: Mutex<Option<Arc<ReconnectDiagnostics>>>,
}

impl ConnectDiagnostics {
    /// Construct from the loaded policy's summary.
    #[must_use]
    pub fn new(summary: ConnectAclSummary) -> Self {
        Self {
            streams_allowed: std::sync::atomic::AtomicU64::new(0),
            streams_denied: std::sync::atomic::AtomicU64::new(0),
            denial_breakdown: Mutex::new(HashMap::new()),
            acl_summary: Mutex::new(summary),
            acl_warnings: Mutex::new(Vec::new()),
            acl_reload: Mutex::new(AclReloadStatus::default()),
            reconnector: Mutex::new(None),
        }
    }

    /// Attach live background-reconnector counters to `/diagnostics/connect`.
    pub fn attach_reconnector(&self, reconnector: Arc<ReconnectDiagnostics>) {
        *self
            .reconnector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reconnector);
    }

    /// Replace the policy summary after an ADR-0070 hot reload or API edit.
    pub fn set_acl_summary(&self, summary: ConnectAclSummary) {
        *self
            .acl_summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = summary;
    }

    /// Log and replace the advisory findings for the policy in force.
    pub(crate) fn set_acl_warnings(&self, warnings: Vec<String>) {
        for warning in &warnings {
            tracing::warn!("connect ACL: {warning}");
        }
        *self
            .acl_warnings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = warnings;
    }

    /// Replace the ADR-0070 reload bookkeeping.
    pub fn set_acl_reload_status(&self, status: AclReloadStatus) {
        *self
            .acl_reload
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = status;
    }

    /// Record an allowed connect stream.
    pub fn record_allowed(&self) {
        self.streams_allowed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Record a denied connect stream, bucketed by reason.
    pub fn record_denied(&self, reason: ConnectDenialReason) {
        self.streams_denied
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut map) = self.denial_breakdown.lock() {
            *map.entry(reason).or_insert(0) += 1;
        }
    }

    /// Snapshot for the `/diagnostics/connect` endpoint.
    #[must_use]
    pub fn snapshot(&self) -> ConnectDiagnosticsSnapshot {
        let allowed = self
            .streams_allowed
            .load(std::sync::atomic::Ordering::Relaxed);
        let denied = self
            .streams_denied
            .load(std::sync::atomic::Ordering::Relaxed);
        let breakdown = self
            .denial_breakdown
            .lock()
            .map(|m| m.iter().map(|(k, v)| (*k, *v)).collect())
            .unwrap_or_default();
        let reconnect = self
            .reconnector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or_else(ReconnectDiagnosticsSnapshot::default, |r| r.snapshot());
        let mut acl_summary = self
            .acl_summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        acl_summary.loaded_from = abbreviate_home(Path::new(&acl_summary.loaded_from));
        ConnectDiagnosticsSnapshot {
            streams_allowed: allowed,
            streams_denied: denied,
            denial_breakdown: breakdown,
            acl_summary,
            acl_warnings: self
                .acl_warnings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            acl_reload: self
                .acl_reload
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            reconnect,
        }
    }
}

/// Serializable diagnostics snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectDiagnosticsSnapshot {
    pub streams_allowed: u64,
    pub streams_denied: u64,
    pub denial_breakdown: HashMap<ConnectDenialReason, u64>,
    /// Policy summary; `loaded_from` shows the home directory as `~`.
    pub acl_summary: ConnectAclSummary,
    /// Advisory findings about the ACL in force. Empty when there are none.
    pub acl_warnings: Vec<String>,
    /// ADR-0070 §3 hot-reload status (last error, counters).
    pub acl_reload: AclReloadStatus,
    pub reconnect: ReconnectDiagnosticsSnapshot,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_allowed_and_denied_updates_counters_and_breakdown() {
        let diag = ConnectDiagnostics::new(ConnectAclSummary {
            enabled: true,
            loaded_from: "/tmp/x.toml".to_string(),
            loaded_at_unix_ms: 0,
            allow_entry_count: 1,
            target_entry_count: 1,
            disabled_reason: None,
        });
        diag.record_allowed();
        diag.record_allowed();
        diag.record_denied(ConnectDenialReason::ConnectDisabled);
        diag.record_denied(ConnectDenialReason::TargetNotAllowed);

        let snap = diag.snapshot();
        assert_eq!(snap.streams_allowed, 2);
        assert_eq!(snap.streams_denied, 2);
        assert_eq!(
            snap.denial_breakdown
                .get(&ConnectDenialReason::ConnectDisabled),
            Some(&1)
        );
        assert_eq!(
            snap.denial_breakdown
                .get(&ConnectDenialReason::TargetNotAllowed),
            Some(&1)
        );
        assert!(snap.acl_summary.enabled);
        assert_eq!(snap.reconnect.attempts, 0);

        let reconnector = Arc::new(ReconnectDiagnostics::new());
        reconnector.record_attempt(crate::connect::reconnector::DialPath::Coordinated);
        reconnector.record_success(crate::connect::reconnector::EstablishedPath::HolePunch);
        reconnector.set_peers_tracked(2);
        diag.attach_reconnector(reconnector);

        let updated = diag.snapshot();
        assert_eq!(updated.reconnect.attempts, 1);
        assert_eq!(updated.reconnect.successes, 1);
        assert_eq!(updated.reconnect.path_used.attempted.coordinated, 1);
        assert_eq!(updated.reconnect.path_used.established.hole_punch, 1);
        assert_eq!(updated.reconnect.peers_tracked, 2);
    }

    #[test]
    fn snapshot_carries_latest_warnings_and_abbreviates_home() {
        let home = dirs::home_dir().expect("home dir");
        let diag = ConnectDiagnostics::new(ConnectAclSummary {
            enabled: true,
            loaded_from: home.join("connect-acl.toml").display().to_string(),
            loaded_at_unix_ms: 0,
            allow_entry_count: 1,
            target_entry_count: 1,
            disabled_reason: None,
        });
        let snap = diag.snapshot();
        assert_eq!(
            Path::new(&snap.acl_summary.loaded_from),
            Path::new("~").join("connect-acl.toml")
        );
        assert!(snap.acl_warnings.is_empty());

        diag.set_acl_warnings(vec!["wide".to_string()]);
        assert_eq!(diag.snapshot().acl_warnings, ["wide"]);
        diag.set_acl_warnings(Vec::new());
        assert!(diag.snapshot().acl_warnings.is_empty(), "replaced");
    }

    #[test]
    fn bounded_redial_counters_serialize_independently_of_online_reconnector() {
        let diag = ConnectDiagnostics::new(ConnectAclSummary {
            enabled: false,
            loaded_from: String::new(),
            loaded_at_unix_ms: 0,
            allow_entry_count: 0,
            target_entry_count: 0,
            disabled_reason: Some("acl_missing".to_string()),
        });

        let initial_json = serde_json::to_value(diag.snapshot()).expect("serialize initial");
        assert_eq!(initial_json["reconnect"]["attempts"], 0);
        assert_eq!(initial_json["reconnect"]["successes"], 0);
        assert_eq!(initial_json["reconnect"]["bounded_redial"]["attempts"], 0);
        assert_eq!(initial_json["reconnect"]["bounded_redial"]["successes"], 0);
        assert_eq!(initial_json["reconnect"]["bounded_redial"]["superseded"], 0);

        let reconnector = Arc::new(ReconnectDiagnostics::new());
        reconnector.record_bounded_redial_attempt();
        reconnector.record_bounded_redial_attempt();
        reconnector.record_bounded_redial_success();
        reconnector.record_bounded_redial_superseded();
        diag.attach_reconnector(reconnector);

        let updated_json = serde_json::to_value(diag.snapshot()).expect("serialize updated");
        assert_eq!(updated_json["reconnect"]["bounded_redial"]["attempts"], 2);
        assert_eq!(updated_json["reconnect"]["bounded_redial"]["successes"], 1);
        assert_eq!(updated_json["reconnect"]["bounded_redial"]["superseded"], 1);
        assert_eq!(updated_json["reconnect"]["attempts"], 0);
        assert_eq!(updated_json["reconnect"]["successes"], 0);
        assert_eq!(
            updated_json["reconnect"]["path_used"]["attempted"]["direct"],
            0
        );
        assert_eq!(
            updated_json["reconnect"]["path_used"]["attempted"]["coordinated"],
            0
        );
    }
}
