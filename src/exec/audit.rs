//! Append-only JSONL audit for Tier-1 exec.

use super::acl::ExecPolicy;
use super::diagnostics::ExecDiagnostics;
use super::protocol::{DenialReason, ExecRequestId, WarningKind};
use crate::identity::{AgentId, MachineId};
use serde::Serialize;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;

/// Rotate before an append would take the live log past this size.
const MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;
/// Rotated files kept beside the live log, `<log>.1` (newest) to `<log>.4`.
const ROTATED_FILES: u32 = 4;
const DENIAL_ARGV_MAX_BYTES: usize = 256;
const DENIAL_ARGV_MAX_TOKENS: usize = 32;
const DENIAL_WINDOW: Duration = Duration::from_secs(60);
const DENIALS_PER_WINDOW: u32 = 5;

/// File-backed audit logger.  The optional CRDT TaskList mirror is kept as a
/// configuration field for v1.1; local JSONL is authoritative in v1.
#[derive(Clone)]
pub struct ExecAudit {
    path: Option<PathBuf>,
    diagnostics: Arc<ExecDiagnostics>,
    tasklist_id: Option<String>,
    max_bytes: u64,
    /// Serializes appends so that a rotation never races another write.
    writer: Arc<tokio::sync::Mutex<WriterState>>,
    denials: Arc<std::sync::Mutex<DenialLimiter>>,
}

/// Failures already reported, so a persistent one is logged once.
#[derive(Default)]
struct WriterState {
    rotate_failed: bool,
    tighten_failed: bool,
}

/// Whose denials share one rate-limit budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DenialKey {
    /// The sender is forgeable or a stranger, so a per-sender budget would let
    /// a flood of identities bypass the limit and grow the map.
    Untrusted(DenialReason),
    Agent(AgentId),
}

impl DenialKey {
    fn new(agent_id: AgentId, reason: DenialReason) -> Self {
        match reason {
            DenialReason::UnverifiedSender | DenialReason::TrustRejected => Self::Untrusted(reason),
            _ => Self::Agent(agent_id),
        }
    }
}

struct DenialBucket {
    window_start: Instant,
    written: u32,
    suppressed: u64,
}

#[derive(Default)]
struct DenialLimiter {
    buckets: HashMap<DenialKey, DenialBucket>,
}

impl DenialLimiter {
    /// Whether to write this denial; if not, it is counted as suppressed.
    fn admit(&mut self, key: DenialKey, now: Instant) -> bool {
        let bucket = self.buckets.entry(key).or_insert(DenialBucket {
            window_start: now,
            written: 0,
            suppressed: 0,
        });
        if now.duration_since(bucket.window_start) >= DENIAL_WINDOW {
            bucket.window_start = now;
            bucket.written = 0;
        }
        if bucket.written < DENIALS_PER_WINDOW {
            bucket.written += 1;
            true
        } else {
            bucket.suppressed = bucket.suppressed.saturating_add(1);
            false
        }
    }

    /// Take the suppressed counts and forget buckets whose window has ended.
    fn take_suppressed(&mut self, now: Instant) -> Vec<(DenialKey, u64)> {
        let taken = self
            .buckets
            .iter_mut()
            .filter(|(_, bucket)| bucket.suppressed > 0)
            .map(|(key, bucket)| (*key, std::mem::take(&mut bucket.suppressed)))
            .collect();
        self.buckets
            .retain(|_, bucket| now.duration_since(bucket.window_start) < DENIAL_WINDOW);
        taken
    }
}

impl ExecAudit {
    /// Create an audit sink for a loaded policy.
    #[must_use]
    pub fn new(policy: &ExecPolicy, diagnostics: Arc<ExecDiagnostics>) -> Self {
        let (path, tasklist_id) = match policy {
            ExecPolicy::Enabled(acl) => {
                crate::fs_private::ensure_private_file(&acl.audit_log_path);
                (
                    Some(acl.audit_log_path.clone()),
                    acl.audit_tasklist_id.clone(),
                )
            }
            ExecPolicy::Disabled { .. } => (None, None),
        };
        Self {
            path,
            diagnostics,
            tasklist_id,
            max_bytes: MAX_LOG_BYTES,
            writer: Arc::default(),
            denials: Arc::default(),
        }
    }

    /// Configured CRDT audit TaskList id, if any.
    #[must_use]
    pub fn tasklist_id(&self) -> Option<&str> {
        self.tasklist_id.as_deref()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn request(
        &self,
        request_id: ExecRequestId,
        agent_id: AgentId,
        machine_id: MachineId,
        argv: &[String],
        matched_acl: Option<&str>,
        stdin_bytes: usize,
        timeout_ms: u32,
    ) {
        self.write(&AuditEvent::Request {
            ts_unix_ms: now_unix_ms(),
            request_id: request_id.to_hex(),
            agent_id: hex::encode(agent_id.as_bytes()),
            machine_id: hex::encode(machine_id.as_bytes()),
            argv,
            matched_acl,
            stdin_bytes,
            timeout_ms,
        })
        .await;
    }

    pub async fn started(&self, request_id: ExecRequestId, pid: u32) {
        self.write(&AuditEvent::Started {
            ts_unix_ms: now_unix_ms(),
            request_id: request_id.to_hex(),
            pid,
        })
        .await;
    }

    pub async fn warning(&self, request_id: ExecRequestId, kind: WarningKind, bytes: Option<u64>) {
        self.write(&AuditEvent::Warning {
            ts_unix_ms: now_unix_ms(),
            request_id: request_id.to_hex(),
            kind: kind.as_str(),
            bytes,
        })
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn exit(
        &self,
        request_id: ExecRequestId,
        code: Option<i32>,
        signal: Option<i32>,
        duration_ms: u64,
        stdout_bytes: u64,
        stderr_bytes: u64,
        truncated: bool,
    ) {
        self.write(&AuditEvent::Exit {
            ts_unix_ms: now_unix_ms(),
            request_id: request_id.to_hex(),
            code,
            signal,
            duration_ms,
            stdout_bytes,
            stderr_bytes,
            truncated,
        })
        .await;
    }

    /// Record a refused request with a bounded argv, subject to the denial
    /// rate limit. `SpawnFailed` is exempt: it closes an audited request.
    pub async fn denial(
        &self,
        request_id: ExecRequestId,
        agent_id: AgentId,
        machine_id: MachineId,
        argv: &[String],
        reason: DenialReason,
    ) {
        if self.path.is_none() {
            return;
        }
        if reason != DenialReason::SpawnFailed {
            let admitted = self
                .denials
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .admit(DenialKey::new(agent_id, reason), Instant::now());
            if !admitted {
                self.diagnostics.record_audit_denial_suppressed();
                return;
            }
        }
        let (argv, argv_truncated) = bounded_argv(argv);
        self.write(&AuditEvent::Denial {
            ts_unix_ms: now_unix_ms(),
            request_id: request_id.to_hex(),
            agent_id: hex::encode(agent_id.as_bytes()),
            machine_id: hex::encode(machine_id.as_bytes()),
            argv,
            argv_truncated,
            reason: reason.as_str(),
        })
        .await;
    }

    /// Write one `denials_suppressed` event per sender or reason whose denials
    /// were rate-limited since the last call.
    pub async fn flush_suppressed_denials(&self) {
        let suppressed = self
            .denials
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take_suppressed(Instant::now());
        for (key, count) in suppressed {
            let (agent_id, reason) = match key {
                DenialKey::Untrusted(reason) => (None, Some(reason.as_str())),
                DenialKey::Agent(agent_id) => (Some(hex::encode(agent_id.as_bytes())), None),
            };
            self.write(&AuditEvent::DenialsSuppressed {
                ts_unix_ms: now_unix_ms(),
                agent_id,
                reason,
                count,
            })
            .await;
        }
    }

    async fn write<T: Serialize + ?Sized>(&self, event: &T) {
        let Some(path) = &self.path else {
            return;
        };
        let line = match serde_json::to_vec(event) {
            Ok(mut bytes) => {
                bytes.push(b'\n');
                bytes
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to encode exec audit event");
                self.diagnostics.record_audit_failure();
                return;
            }
        };
        let mut writer = self.writer.lock().await;
        if let Some(parent) = path.parent() {
            if let Err(e) = crate::secret_file::ensure_secret_dir(parent) {
                tracing::warn!(path = %parent.display(), error = %e, "failed to create exec audit directory");
                self.diagnostics.record_audit_failure();
                return;
            }
        }
        let mut file = match self.open_for_append(path, line.len(), &mut writer).await {
            Ok(file) => file,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "failed to open exec audit log");
                self.diagnostics.record_audit_failure();
                return;
            }
        };
        if let Err(e) = file.write_all(&line).await {
            tracing::warn!(path = %path.display(), error = %e, "failed to write exec audit log");
            self.diagnostics.record_audit_failure();
            return;
        }
        if let Err(e) = file.sync_data().await {
            tracing::warn!(path = %path.display(), error = %e, "failed to fsync exec audit log");
            self.diagnostics.record_audit_failure();
        }
    }

    /// Open the live log, tightening its mode and rotating it first if the
    /// append would exceed the size cap. Neither failure loses the event.
    async fn open_for_append(
        &self,
        path: &Path,
        incoming: usize,
        writer: &mut WriterState,
    ) -> io::Result<tokio::fs::File> {
        let file = crate::fs_private::open_private_append_async(path).await?;
        let metadata = file.metadata().await?;
        // The sink may be a device such as /dev/null: never chmod or rename it.
        if !metadata.is_file() {
            return Ok(file);
        }
        match tighten_mode(&file, &metadata).await {
            Ok(()) => writer.tighten_failed = false,
            Err(e) => {
                if !std::mem::replace(&mut writer.tighten_failed, true) {
                    tracing::warn!(path = %path.display(), error = %e, "failed to restrict exec audit log to mode 0600");
                }
            }
        }
        if metadata.len() == 0 || metadata.len().saturating_add(incoming as u64) <= self.max_bytes {
            return Ok(file);
        }
        // Windows cannot rename a file that is still open.
        drop(file);
        match rotate(path).await {
            Ok(()) => writer.rotate_failed = false,
            Err(e) => {
                if !std::mem::replace(&mut writer.rotate_failed, true) {
                    tracing::warn!(path = %path.display(), error = %e, "failed to rotate exec audit log; appending past the size cap");
                }
            }
        }
        crate::fs_private::open_private_append_async(path).await
    }
}

#[cfg(unix)]
async fn tighten_mode(file: &tokio::fs::File, metadata: &std::fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if metadata.permissions().mode() & 0o077 == 0 {
        return Ok(());
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .await
}

#[cfg(not(unix))]
async fn tighten_mode(_file: &tokio::fs::File, _metadata: &std::fs::Metadata) -> io::Result<()> {
    Ok(())
}

/// Shift `<log>.N` up by one, dropping the oldest, and move the live log to
/// `<log>.1`. A symlinked log rotates beside its target.
async fn rotate(path: &Path) -> io::Result<()> {
    let live = tokio::fs::canonicalize(path).await?;
    for n in (1..ROTATED_FILES).rev() {
        match tokio::fs::rename(rotated_path(&live, n), rotated_path(&live, n + 1)).await {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    tokio::fs::rename(&live, rotated_path(&live, 1)).await
}

fn rotated_path(live: &Path, n: u32) -> PathBuf {
    let mut name = live.as_os_str().to_os_string();
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

/// The leading part of `argv` that fits the denial limits, and whether
/// anything was cut.
fn bounded_argv(argv: &[String]) -> (Vec<&str>, bool) {
    let mut kept = Vec::new();
    let mut budget = DENIAL_ARGV_MAX_BYTES;
    for token in argv.iter().take(DENIAL_ARGV_MAX_TOKENS) {
        let cut = token.floor_char_boundary(budget);
        kept.push(&token[..cut]);
        if cut < token.len() {
            return (kept, true);
        }
        budget -= cut;
    }
    let truncated = kept.len() < argv.len();
    (kept, truncated)
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum AuditEvent<'a> {
    Request {
        ts_unix_ms: u64,
        request_id: String,
        agent_id: String,
        machine_id: String,
        argv: &'a [String],
        matched_acl: Option<&'a str>,
        stdin_bytes: usize,
        timeout_ms: u32,
    },
    Started {
        ts_unix_ms: u64,
        request_id: String,
        pid: u32,
    },
    Warning {
        ts_unix_ms: u64,
        request_id: String,
        kind: &'static str,
        bytes: Option<u64>,
    },
    Exit {
        ts_unix_ms: u64,
        request_id: String,
        code: Option<i32>,
        signal: Option<i32>,
        duration_ms: u64,
        stdout_bytes: u64,
        stderr_bytes: u64,
        truncated: bool,
    },
    Denial {
        ts_unix_ms: u64,
        request_id: String,
        agent_id: String,
        machine_id: String,
        argv: Vec<&'a str>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        argv_truncated: bool,
        reason: &'static str,
    },
    DenialsSuppressed {
        ts_unix_ms: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        agent_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<&'static str>,
        count: u64,
    },
}

fn now_unix_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis().min(u128::from(u64::MAX)) as u64,
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::exec::acl::{ExecAcl, ExecCaps};
    use crate::exec::protocol::ExecRequestId;
    use crate::identity::{AgentId, MachineId};

    fn test_agent_id() -> AgentId {
        AgentId([0xAA; 32])
    }

    fn test_machine_id() -> MachineId {
        MachineId([0xBB; 32])
    }

    fn test_request_id() -> ExecRequestId {
        ExecRequestId([1u8; 16])
    }

    fn disabled_policy(path: PathBuf) -> ExecPolicy {
        ExecPolicy::Disabled {
            path,
            reason: "test".to_string(),
            loaded_at_unix_ms: 1,
        }
    }

    fn enabled_policy(path: PathBuf) -> ExecPolicy {
        ExecPolicy::Enabled(ExecAcl {
            loaded_from: path.clone(),
            loaded_at_unix_ms: 1,
            caps: ExecCaps::default(),
            audit_log_path: path.join("audit.jsonl"),
            audit_tasklist_id: None,
            allow: vec![],
            owner_allow: Vec::new(),
            grant_allow: Vec::new(),
        })
    }

    #[tokio::test]
    async fn disabled_policy_does_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let policy = disabled_policy(dir.path().to_path_buf());
        let diagnostics = Arc::new(ExecDiagnostics::new(policy.summary()));
        let audit = ExecAudit::new(&policy, diagnostics);

        assert!(audit.tasklist_id().is_none());

        // These should not panic or create files
        audit
            .request(
                test_request_id(),
                test_agent_id(),
                test_machine_id(),
                &[],
                None,
                0,
                0,
            )
            .await;
        audit.started(test_request_id(), 12345).await;
        audit
            .exit(test_request_id(), Some(0), None, 100, 10, 5, false)
            .await;

        // No audit file should exist
        assert!(!dir.path().join("audit.jsonl").exists());
    }

    #[tokio::test]
    async fn enabled_policy_writes_request_event() {
        let dir = tempfile::tempdir().unwrap();
        let policy = enabled_policy(dir.path().to_path_buf());
        let diagnostics = Arc::new(ExecDiagnostics::new(policy.summary()));
        let audit = ExecAudit::new(&policy, diagnostics);

        audit
            .request(
                test_request_id(),
                test_agent_id(),
                test_machine_id(),
                &["ls".to_string(), "-la".to_string()],
                Some("default"),
                100,
                30000,
            )
            .await;

        let audit_path = dir.path().join("audit.jsonl");
        assert!(audit_path.exists(), "audit file should exist");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::symlink_metadata(&audit_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let content = tokio::fs::read_to_string(&audit_path).await.unwrap();
        assert!(content.contains("request"), "should contain request event");
        assert!(content.contains("ls"), "should contain argv");
    }

    #[tokio::test]
    async fn enabled_policy_writes_all_event_types() {
        let dir = tempfile::tempdir().unwrap();
        let policy = enabled_policy(dir.path().to_path_buf());
        let diagnostics = Arc::new(ExecDiagnostics::new(policy.summary()));
        let audit = ExecAudit::new(&policy, diagnostics);

        audit
            .request(
                test_request_id(),
                test_agent_id(),
                test_machine_id(),
                &["echo".to_string()],
                None,
                0,
                5000,
            )
            .await;
        audit.started(test_request_id(), 99999).await;
        audit
            .warning(test_request_id(), WarningKind::StdoutCapHit, Some(1024))
            .await;
        audit
            .exit(test_request_id(), Some(0), None, 200, 50, 10, false)
            .await;

        let audit_path = dir.path().join("audit.jsonl");
        let content = tokio::fs::read_to_string(&audit_path).await.unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 4, "should have 4 events: {content}");
        assert!(lines[0].contains("request"));
        assert!(lines[1].contains("started"));
        assert!(lines[2].contains("warning"));
        assert!(lines[3].contains("exit"));
    }

    #[tokio::test]
    async fn enabled_policy_writes_denial_event() {
        let dir = tempfile::tempdir().unwrap();
        let policy = enabled_policy(dir.path().to_path_buf());
        let diagnostics = Arc::new(ExecDiagnostics::new(policy.summary()));
        let audit = ExecAudit::new(&policy, diagnostics);

        audit
            .denial(
                test_request_id(),
                test_agent_id(),
                test_machine_id(),
                &["rm".to_string(), "-rf".to_string(), "/".to_string()],
                DenialReason::ArgvNotAllowed,
            )
            .await;

        let audit_path = dir.path().join("audit.jsonl");
        let content = tokio::fs::read_to_string(&audit_path).await.unwrap();
        assert!(content.contains("denial"));
        assert!(content.contains("argv_not_allowed"));
        assert!(content.contains("rm"));
    }

    #[tokio::test]
    async fn audit_creates_directory_automatically() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("nested").join("deep");
        let policy = enabled_policy(nested.clone());
        let diagnostics = Arc::new(ExecDiagnostics::new(policy.summary()));
        let audit = ExecAudit::new(&policy, diagnostics);

        audit
            .request(
                test_request_id(),
                test_agent_id(),
                test_machine_id(),
                &[],
                None,
                0,
                0,
            )
            .await;

        let audit_path = nested.join("audit.jsonl");
        assert!(audit_path.exists(), "nested audit file should exist");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::symlink_metadata(&nested)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::symlink_metadata(&audit_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[tokio::test]
    async fn multiple_events_append_to_same_file() {
        let dir = tempfile::tempdir().unwrap();
        let policy = enabled_policy(dir.path().to_path_buf());
        let diagnostics = Arc::new(ExecDiagnostics::new(policy.summary()));
        let audit = ExecAudit::new(&policy, diagnostics);

        for i in 0..5 {
            let rid = ExecRequestId([i as u8; 16]);
            audit
                .request(
                    rid,
                    test_agent_id(),
                    test_machine_id(),
                    &[format!("cmd-{i}")],
                    None,
                    0,
                    0,
                )
                .await;
        }

        let audit_path = dir.path().join("audit.jsonl");
        let content = tokio::fs::read_to_string(&audit_path).await.unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 5);
        for (i, line) in lines.iter().enumerate().take(5) {
            assert!(line.contains(&format!("cmd-{i}")));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn existing_audit_file_is_tightened_to_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        std::fs::write(&audit_path, b"").unwrap();
        std::fs::set_permissions(&audit_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let policy = enabled_policy(dir.path().to_path_buf());
        let diagnostics = Arc::new(ExecDiagnostics::new(policy.summary()));
        let audit = ExecAudit::new(&policy, diagnostics);

        audit
            .request(
                test_request_id(),
                test_agent_id(),
                test_machine_id(),
                &["echo".to_string()],
                None,
                0,
                1000,
            )
            .await;

        assert_eq!(
            std::fs::symlink_metadata(&audit_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::symlink_metadata(dir.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }

    #[cfg(unix)]
    #[test]
    fn new_tightens_existing_0644_audit_file_without_writing() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let existing = b"{\"event\":\"prior\"}\n";
        std::fs::write(&audit_path, existing).unwrap();
        std::fs::set_permissions(&audit_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let policy = enabled_policy(dir.path().to_path_buf());
        let diagnostics = Arc::new(ExecDiagnostics::new(policy.summary()));
        let _audit = ExecAudit::new(&policy, diagnostics);

        assert_eq!(
            std::fs::symlink_metadata(&audit_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::symlink_metadata(dir.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(std::fs::read(&audit_path).unwrap(), existing);
    }

    #[test]
    fn now_unix_ms_returns_reasonable_value() {
        let ts = now_unix_ms();
        // Should be a recent timestamp (after 2020)
        assert!(ts > 1_600_000_000_000, "ts={ts} seems too small");
        // Should not be absurdly large
        assert!(ts < 9_999_999_999_999, "ts={ts} seems too large");
    }

    fn audit_in(dir: &Path) -> (ExecAudit, Arc<ExecDiagnostics>) {
        let policy = enabled_policy(dir.to_path_buf());
        let diagnostics = Arc::new(ExecDiagnostics::new(policy.summary()));
        (
            ExecAudit::new(&policy, Arc::clone(&diagnostics)),
            diagnostics,
        )
    }

    async fn deny(audit: &ExecAudit, agent: u8, reason: DenialReason, argv: &[String]) {
        audit
            .denial(
                test_request_id(),
                AgentId([agent; 32]),
                test_machine_id(),
                argv,
                reason,
            )
            .await;
    }

    fn events(path: &Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn suppressed_total(diagnostics: &ExecDiagnostics) -> u64 {
        diagnostics
            .snapshot(true, 0, HashMap::new())
            .totals
            .audit_denials_suppressed
    }

    #[test]
    fn bounded_argv_keeps_short_argv_and_cuts_long_argv() {
        let short = ["ls".to_string(), String::new(), "-la".to_string()];
        assert_eq!(bounded_argv(&short), (vec!["ls", "", "-la"], false));

        let exact = ["x".repeat(DENIAL_ARGV_MAX_BYTES)];
        assert!(!bounded_argv(&exact).1);

        let long = ["ls".to_string(), "x".repeat(48 * 1024), "tail".to_string()];
        let (kept, truncated) = bounded_argv(&long);
        assert!(truncated);
        assert_eq!(kept.len(), 2);
        assert_eq!(
            kept.iter().map(|t| t.len()).sum::<usize>(),
            DENIAL_ARGV_MAX_BYTES
        );

        let many = vec![String::new(); 10_000];
        let (kept, truncated) = bounded_argv(&many);
        assert!(truncated);
        assert_eq!(kept.len(), DENIAL_ARGV_MAX_TOKENS);
    }

    #[test]
    fn bounded_argv_cuts_on_a_char_boundary() {
        let argv = ["€".repeat(DENIAL_ARGV_MAX_BYTES)];
        let (kept, truncated) = bounded_argv(&argv);
        assert!(truncated);
        assert_eq!(kept[0], "€".repeat(DENIAL_ARGV_MAX_BYTES / 3));
    }

    #[tokio::test]
    async fn oversized_denial_writes_one_short_line() {
        let dir = tempfile::tempdir().unwrap();
        let (audit, _) = audit_in(dir.path());
        // Control characters are the worst case for JSON escaping.
        let argv = ["\u{1}".repeat(40 * 1024)];
        deny(&audit, 1, DenialReason::ArgvNotAllowed, &argv).await;

        let path = dir.path().join("audit.jsonl");
        assert!(std::fs::metadata(&path).unwrap().len() < 2_048);
        let events = events(&path);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["argv_truncated"], true);
    }

    #[tokio::test]
    async fn untruncated_denial_keeps_its_original_shape() {
        let dir = tempfile::tempdir().unwrap();
        let (audit, _) = audit_in(dir.path());
        let argv = ["rm".to_string(), "/x".to_string()];
        deny(&audit, 1, DenialReason::ArgvNotAllowed, &argv).await;

        let events = events(&dir.path().join("audit.jsonl"));
        assert_eq!(events[0]["argv"], serde_json::json!(["rm", "/x"]));
        assert!(events[0].get("argv_truncated").is_none());
    }

    #[test]
    fn limiter_refills_after_the_window_and_keeps_the_count() {
        let mut limiter = DenialLimiter::default();
        let key = DenialKey::Agent(test_agent_id());
        let start = Instant::now();
        for _ in 0..DENIALS_PER_WINDOW {
            assert!(limiter.admit(key, start));
        }
        assert!(!limiter.admit(key, start));
        assert!(!limiter.admit(key, start + DENIAL_WINDOW - Duration::from_millis(1)));
        assert!(limiter.admit(key, start + DENIAL_WINDOW));

        assert_eq!(limiter.take_suppressed(start + DENIAL_WINDOW), [(key, 2)]);
        assert!(limiter.take_suppressed(start + DENIAL_WINDOW).is_empty());
    }

    #[test]
    fn limiter_flush_keeps_open_windows_and_forgets_ended_ones() {
        let mut limiter = DenialLimiter::default();
        let key = DenialKey::Agent(test_agent_id());
        let start = Instant::now();
        for _ in 0..DENIALS_PER_WINDOW {
            assert!(limiter.admit(key, start));
        }
        limiter.take_suppressed(start + DENIAL_WINDOW / 2);
        assert!(
            !limiter.admit(key, start + DENIAL_WINDOW / 2),
            "a flush must not refill an open window"
        );
        limiter.take_suppressed(start + DENIAL_WINDOW);
        assert!(limiter.buckets.is_empty());
    }

    #[tokio::test]
    async fn untrusted_denials_share_one_budget_across_senders() {
        for reason in [DenialReason::UnverifiedSender, DenialReason::TrustRejected] {
            let dir = tempfile::tempdir().unwrap();
            let (audit, diagnostics) = audit_in(dir.path());
            for sender in 0..100 {
                deny(&audit, sender, reason, &["x".to_string()]).await;
            }
            let path = dir.path().join("audit.jsonl");
            assert_eq!(events(&path).len(), DENIALS_PER_WINDOW as usize);
            let suppressed = 100 - u64::from(DENIALS_PER_WINDOW);
            assert_eq!(suppressed_total(&diagnostics), suppressed);

            audit.flush_suppressed_denials().await;
            audit.flush_suppressed_denials().await;
            let events = events(&path);
            assert_eq!(events.len(), DENIALS_PER_WINDOW as usize + 1);
            let summary = events.last().unwrap();
            assert_eq!(summary["event"], "denials_suppressed");
            assert_eq!(summary["reason"], reason.as_str());
            assert_eq!(summary["count"], suppressed);
            assert!(summary.get("agent_id").is_none());
        }
    }

    #[tokio::test]
    async fn trusted_sender_budgets_are_independent() {
        let dir = tempfile::tempdir().unwrap();
        let (audit, _) = audit_in(dir.path());
        for _ in 0..20 {
            deny(&audit, 1, DenialReason::ArgvNotAllowed, &[]).await;
        }
        deny(&audit, 2, DenialReason::ArgvNotAllowed, &[]).await;
        audit.flush_suppressed_denials().await;

        let events = events(&dir.path().join("audit.jsonl"));
        let quiet = hex::encode([2u8; 32]);
        assert!(events
            .iter()
            .any(|e| e["event"] == "denial" && e["agent_id"] == quiet));
        let summary = events.last().unwrap();
        assert_eq!(summary["agent_id"], hex::encode([1u8; 32]));
        assert_eq!(summary["count"], 15);
    }

    #[tokio::test]
    async fn spawn_failures_are_never_suppressed() {
        let dir = tempfile::tempdir().unwrap();
        let (audit, diagnostics) = audit_in(dir.path());
        for _ in 0..20 {
            deny(&audit, 1, DenialReason::SpawnFailed, &[]).await;
        }
        assert_eq!(events(&dir.path().join("audit.jsonl")).len(), 20);
        assert_eq!(suppressed_total(&diagnostics), 0);
    }

    #[tokio::test]
    async fn rotation_bounds_the_live_log_and_the_file_count() {
        let dir = tempfile::tempdir().unwrap();
        let (mut audit, diagnostics) = audit_in(dir.path());
        audit.max_bytes = 300;
        for pid in 0..60 {
            audit.started(test_request_id(), pid).await;
        }

        let live = dir.path().join("audit.jsonl");
        let mut newest_first = vec![live.clone()];
        newest_first.extend((1..=ROTATED_FILES).map(|n| rotated_path(&live, n)));
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            newest_first.len()
        );
        let mut pids = Vec::new();
        for path in newest_first.iter().rev() {
            assert!(std::fs::metadata(path).unwrap().len() <= 300);
            pids.extend(events(path).iter().map(|e| e["pid"].as_u64().unwrap()));
        }
        let first = pids[0];
        assert!(first > 0, "the oldest entries are dropped");
        assert_eq!(pids, (first..60).collect::<Vec<_>>());
        let snap = diagnostics.snapshot(true, 0, HashMap::new());
        assert_eq!(snap.totals.audit_write_failures, 0);
    }

    #[tokio::test]
    async fn concurrent_writes_survive_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let (mut audit, _) = audit_in(dir.path());
        audit.max_bytes = 1_000;
        futures::future::join_all((0..30).map(|pid| audit.started(test_request_id(), pid))).await;

        let live = dir.path().join("audit.jsonl");
        let total: usize = std::iter::once(live.clone())
            .chain((1..=ROTATED_FILES).map(|n| rotated_path(&live, n)))
            .filter(|path| path.exists())
            .map(|path| events(&path).len())
            .sum();
        assert_eq!(total, 30);
    }

    #[tokio::test]
    async fn failed_rotation_still_records_the_event() {
        let dir = tempfile::tempdir().unwrap();
        let (mut audit, _) = audit_in(dir.path());
        audit.max_bytes = 1;
        let live = dir.path().join("audit.jsonl");
        std::fs::create_dir_all(rotated_path(&live, 3).join("occupied")).unwrap();
        std::fs::create_dir_all(rotated_path(&live, 4).join("occupied")).unwrap();
        audit.started(test_request_id(), 1).await;
        audit.started(test_request_id(), 2).await;
        assert_eq!(events(&live).len(), 2);
        assert!(audit.writer.lock().await.rotate_failed);
    }

    #[cfg(unix)]
    mod unix_modes {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        fn mode(path: &Path) -> u32 {
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777
        }

        fn set_mode(path: &Path, mode: u32) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        #[tokio::test]
        async fn new_log_and_directories_are_private() {
            let dir = tempfile::tempdir().unwrap();
            let nested = dir.path().join("a").join("b");
            let (mut audit, _) = audit_in(&nested);
            audit.max_bytes = 1;
            audit.started(test_request_id(), 1).await;
            audit.started(test_request_id(), 2).await;

            let live = nested.join("audit.jsonl");
            assert_eq!(mode(&live), 0o600);
            assert_eq!(mode(&rotated_path(&live, 1)), 0o600);
            assert_eq!(mode(&nested), 0o700);
            assert_eq!(mode(&dir.path().join("a")), 0o700);
        }

        #[tokio::test]
        async fn existing_loose_log_is_tightened_but_its_directory_is_left_alone() {
            let dir = tempfile::tempdir().unwrap();
            let shared = dir.path().join("log");
            std::fs::create_dir(&shared).unwrap();
            set_mode(&shared, 0o755);
            let live = shared.join("audit.jsonl");
            std::fs::write(&live, "{}\n").unwrap();
            set_mode(&live, 0o644);

            let (audit, _) = audit_in(&shared);
            audit.started(test_request_id(), 1).await;
            assert_eq!(mode(&live), 0o600);
            assert_eq!(events(&live).len(), 2, "existing content is kept");
            assert_eq!(mode(&shared), 0o755);
        }

        #[tokio::test]
        async fn device_sink_is_neither_restricted_nor_rotated() {
            let before = mode(Path::new("/dev/null"));
            let dir = tempfile::tempdir().unwrap();
            let (mut audit, _) = audit_in(dir.path());
            audit.path = Some(PathBuf::from("/dev/null"));
            audit.max_bytes = 1;
            audit.started(test_request_id(), 1).await;
            assert_eq!(mode(Path::new("/dev/null")), before);
            let writer = audit.writer.lock().await;
            assert!(!writer.tighten_failed && !writer.rotate_failed);
        }

        #[tokio::test]
        async fn symlinked_log_rotates_beside_its_target() {
            let dir = tempfile::tempdir().unwrap();
            let target_dir = dir.path().join("disk");
            std::fs::create_dir(&target_dir).unwrap();
            let target = target_dir.join("real.jsonl");
            std::fs::write(&target, "{}\n").unwrap();
            let live = dir.path().join("audit.jsonl");
            std::os::unix::fs::symlink(&target, &live).unwrap();

            let (mut audit, _) = audit_in(dir.path());
            audit.max_bytes = 1;
            audit.started(test_request_id(), 1).await;
            assert!(std::fs::symlink_metadata(&live).unwrap().is_symlink());
            assert_eq!(events(&target)[0]["event"], "started");
            assert!(target_dir.join("real.jsonl.1").exists());
        }
    }
}
