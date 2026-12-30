//! MCP `2026-07-28` async Tasks extension (`io.modelcontextprotocol/tasks`),
//! OAuth 2.1 discovery/PKCE helpers (RFC 9728 + RFC 8707), OS-keychain-only
//! token storage contract, and owner-bound spend approval gating.
//!
//! No env vars or hand-edited TOML files are required for remote MCP services.

use std::fmt;
use std::path::Path;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub(crate) const EXTENSION_ID: &str = "io.modelcontextprotocol/tasks";
pub(crate) const TASK_STORE_FILENAME: &str = "mcp-tasks.sqlite";

/// Settings advertised under `capabilities.extensions["io.modelcontextprotocol/tasks"]`.
pub(crate) fn extension_settings() -> Value {
    json!({
        "polling": true,
        "cancel": true,
        "update": false,
    })
}

/// Finite MCP task lifecycle states (`2026-07-28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TaskState {
    Working,
    InputRequired,
    Completed,
    Failed,
    Cancelled,
}

impl TaskState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::InputRequired => "input_required",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "working" => Some(Self::Working),
            "input_required" => Some(Self::InputRequired),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    pub(crate) fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    /// Valid transitions: terminal states are immutable.
    pub(crate) fn can_transition_to(self, next: Self) -> bool {
        if self.is_terminal() {
            return false;
        }
        matches!(
            (self, next),
            (
                Self::Working,
                Self::InputRequired | Self::Completed | Self::Failed | Self::Cancelled
            ) | (
                Self::InputRequired,
                Self::Working | Self::Failed | Self::Cancelled
            )
        )
    }
}

/// Durable local record of a proxied remote MCP task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TaskRecord {
    pub task_id: String,
    pub origin_agent_id: String,
    pub rider_token_id: i64,
    pub service_url: String,
    pub upstream_task_id: Option<String>,
    pub args_sha256: String,
    pub idempotency_key: String,
    pub state: TaskState,
    /// True when submission timed out or crashed before receiving an upstream `taskId`.
    /// Must never be auto-retried because a paid job may already be running.
    pub outcome_unknown: bool,
    pub poll_interval_ms: u64,
    pub ttl_ms: u64,
    pub result_json: Option<String>,
    pub error_message: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Error)]
pub(crate) enum TaskStoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unknown task id: {0}")]
    NotFound(String),
    #[error("invalid state transition from {from} to {to}")]
    InvalidTransition { from: String, to: String },
    #[error("task state in storage is invalid: {0}")]
    CorruptState(String),
    #[error("task {0} has outcome_unknown=true; refusing automatic resubmit")]
    OutcomeUnknown(String),
    #[error("task {0} already has an upstream_task_id")]
    UpstreamAlreadyAttached(String),
    #[error("integer value out of range: {0}")]
    ValueOutOfRange(&'static str),
}

/// Crash-safe SQLite store backing proxied remote MCP tasks.
pub(crate) struct TaskStore {
    conn: Connection,
}

fn reject_symlink_or_non_file(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to use symlink path: {}", path.display()),
                ));
            }
            if !meta.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to use non-regular file path: {}", path.display()),
                ));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

fn reject_sqlite_sidecar_symlinks(path: &Path) -> std::io::Result<()> {
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        let _ = reject_symlink_or_non_file(Path::new(&sidecar))?;
    }
    Ok(())
}

fn prepare_sqlite_secret_file(path: &Path) -> std::io::Result<()> {
    let exists = reject_symlink_or_non_file(path)?;
    reject_sqlite_sidecar_symlinks(path)?;
    if exists {
        return Ok(());
    }
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        x0x_identity::secret_file::ensure_secret_dir(dir)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(file) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(err) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
                    drop(file);
                    let _ = std::fs::remove_file(path);
                    return Err(err);
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = reject_symlink_or_non_file(path)?;
            reject_sqlite_sidecar_symlinks(path)
        }
        Err(err) => Err(err),
    }
}

fn tighten_secret_file(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("refusing to tighten symlink path: {}", path.display()),
                    ));
                }
                if !meta.is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "refusing to tighten non-regular file path: {}",
                            path.display()
                        ),
                    ));
                }
                if meta.permissions().mode() & 0o077 == 0 {
                    return Ok(());
                }
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn tighten_sqlite_sidecars(path: &Path) -> std::io::Result<()> {
    tighten_secret_file(path)?;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        tighten_secret_file(Path::new(&sidecar))?;
    }
    Ok(())
}

impl TaskStore {
    pub(crate) fn open(path: &Path) -> Result<Self, TaskStoreError> {
        prepare_sqlite_secret_file(path)?;
        let conn = Connection::open(path)?;
        let init_result = Self::init(conn);
        let tighten_result = tighten_sqlite_sidecars(path);
        let store = init_result?;
        tighten_result?;
        Ok(store)
    }

    #[cfg(test)]
    pub(crate) fn open_in_memory() -> Result<Self, TaskStoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, TaskStoreError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS mcp_tasks (
                task_id TEXT PRIMARY KEY,
                origin_agent_id TEXT NOT NULL,
                rider_token_id INTEGER NOT NULL,
                service_url TEXT NOT NULL,
                upstream_task_id TEXT,
                args_sha256 TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                state TEXT NOT NULL,
                outcome_unknown INTEGER NOT NULL DEFAULT 0,
                poll_interval_ms INTEGER NOT NULL,
                ttl_ms INTEGER NOT NULL,
                result_json TEXT,
                error_message TEXT,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                UNIQUE(origin_agent_id, idempotency_key)
            );",
        )?;
        Ok(Self { conn })
    }

    pub(crate) fn insert(&self, record: &TaskRecord) -> Result<(), TaskStoreError> {
        let poll_ms = i64::try_from(record.poll_interval_ms)
            .map_err(|_| TaskStoreError::ValueOutOfRange("poll_interval_ms"))?;
        let ttl_ms =
            i64::try_from(record.ttl_ms).map_err(|_| TaskStoreError::ValueOutOfRange("ttl_ms"))?;
        self.conn.execute(
            "INSERT INTO mcp_tasks (
                task_id, origin_agent_id, rider_token_id, service_url, upstream_task_id,
                args_sha256, idempotency_key, state, outcome_unknown, poll_interval_ms,
                ttl_ms, result_json, error_message, created_at_ms, updated_at_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                record.task_id,
                record.origin_agent_id,
                record.rider_token_id,
                record.service_url,
                record.upstream_task_id,
                record.args_sha256,
                record.idempotency_key,
                record.state.as_str(),
                i64::from(record.outcome_unknown),
                poll_ms,
                ttl_ms,
                record.result_json,
                record.error_message,
                record.created_at_ms,
                record.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    pub(crate) fn get(&self, task_id: &str) -> Result<Option<TaskRecord>, TaskStoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT task_id, origin_agent_id, rider_token_id, service_url, upstream_task_id,
                    args_sha256, idempotency_key, state, outcome_unknown, poll_interval_ms,
                    ttl_ms, result_json, error_message, created_at_ms, updated_at_ms
             FROM mcp_tasks WHERE task_id = ?1",
        )?;
        stmt.query_row(params![task_id], row_to_task)
            .optional()
            .map_err(TaskStoreError::from)
    }

    pub(crate) fn list_for_owner(
        &self,
        origin_agent_id: &str,
    ) -> Result<Vec<TaskRecord>, TaskStoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT task_id, origin_agent_id, rider_token_id, service_url, upstream_task_id,
                    args_sha256, idempotency_key, state, outcome_unknown, poll_interval_ms,
                    ttl_ms, result_json, error_message, created_at_ms, updated_at_ms
             FROM mcp_tasks
             WHERE origin_agent_id = ?1
             ORDER BY created_at_ms DESC",
        )?;
        let rows = stmt.query_map(params![origin_agent_id], row_to_task)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(TaskStoreError::from)
    }

    /// Atomically cancel a non-terminal task owned by `origin_agent_id`.
    /// Returns `NotFound` for both unknown tasks and tasks owned by another agent.
    pub(crate) fn cancel_for_owner(
        &self,
        task_id: &str,
        origin_agent_id: &str,
        now_ms: i64,
    ) -> Result<TaskRecord, TaskStoreError> {
        let Some(mut current) = self.get(task_id)? else {
            return Err(TaskStoreError::NotFound(task_id.to_string()));
        };
        if current.origin_agent_id != origin_agent_id {
            return Err(TaskStoreError::NotFound(task_id.to_string()));
        }
        if !current.state.can_transition_to(TaskState::Cancelled) {
            return Err(TaskStoreError::InvalidTransition {
                from: current.state.as_str().to_string(),
                to: TaskState::Cancelled.as_str().to_string(),
            });
        }
        if current.upstream_task_id.is_none() {
            let changed = self.conn.execute(
                "UPDATE mcp_tasks
                 SET state = 'cancelled', updated_at_ms = ?2
                 WHERE task_id = ?1 AND origin_agent_id = ?3 AND state = ?4 AND upstream_task_id IS NULL",
                params![task_id, now_ms, origin_agent_id, current.state.as_str()],
            )?;
            if changed == 0 {
                return Err(TaskStoreError::InvalidTransition {
                    from: "concurrent_change".to_string(),
                    to: TaskState::Cancelled.as_str().to_string(),
                });
            }
            current.state = TaskState::Cancelled;
            current.updated_at_ms = now_ms;
        } else {
            let changed = self.conn.execute(
                "UPDATE mcp_tasks
                 SET error_message = 'cancel_requested', updated_at_ms = ?2
                 WHERE task_id = ?1 AND origin_agent_id = ?3 AND state = ?4 AND upstream_task_id IS NOT NULL",
                params![task_id, now_ms, origin_agent_id, current.state.as_str()],
            )?;
            if changed == 0 {
                return Err(TaskStoreError::InvalidTransition {
                    from: "concurrent_change".to_string(),
                    to: TaskState::Cancelled.as_str().to_string(),
                });
            }
            current.error_message = Some("cancel_requested".to_string());
            current.updated_at_ms = now_ms;
        }
        Ok(current)
    }

    pub(crate) fn attach_upstream_task_id(
        &self,
        task_id: &str,
        upstream_task_id: &str,
        now_ms: i64,
    ) -> Result<(), TaskStoreError> {
        let current = self
            .get(task_id)?
            .ok_or_else(|| TaskStoreError::NotFound(task_id.to_string()))?;
        if current.state.is_terminal() {
            return Err(TaskStoreError::InvalidTransition {
                from: current.state.as_str().to_string(),
                to: TaskState::Working.as_str().to_string(),
            });
        }
        if current.upstream_task_id.is_some() {
            return Err(TaskStoreError::UpstreamAlreadyAttached(task_id.to_string()));
        }
        let changed = self.conn.execute(
            "UPDATE mcp_tasks
             SET upstream_task_id = ?2, outcome_unknown = 0, state = 'working', updated_at_ms = ?3
             WHERE task_id = ?1 AND upstream_task_id IS NULL AND state IN ('working', 'input_required')",
            params![task_id, upstream_task_id, now_ms],
        )?;
        if changed == 0 {
            return Err(TaskStoreError::UpstreamAlreadyAttached(task_id.to_string()));
        }
        Ok(())
    }

    pub(crate) fn mark_outcome_unknown(
        &self,
        task_id: &str,
        error_message: &str,
        now_ms: i64,
    ) -> Result<(), TaskStoreError> {
        let current = self
            .get(task_id)?
            .ok_or_else(|| TaskStoreError::NotFound(task_id.to_string()))?;
        if current.state != TaskState::Working {
            return Err(TaskStoreError::InvalidTransition {
                from: current.state.as_str().to_string(),
                to: TaskState::InputRequired.as_str().to_string(),
            });
        }
        let changed = self.conn.execute(
            "UPDATE mcp_tasks SET outcome_unknown = 1, state = 'input_required',
                error_message = ?2, updated_at_ms = ?3
             WHERE task_id = ?1 AND state = 'working'",
            params![task_id, error_message, now_ms],
        )?;
        if changed == 0 {
            return Err(TaskStoreError::InvalidTransition {
                from: current.state.as_str().to_string(),
                to: TaskState::InputRequired.as_str().to_string(),
            });
        }
        Ok(())
    }

    pub(crate) fn ensure_safe_to_submit(&self, task_id: &str) -> Result<(), TaskStoreError> {
        let record = self
            .get(task_id)?
            .ok_or_else(|| TaskStoreError::NotFound(task_id.to_string()))?;
        if record.outcome_unknown {
            return Err(TaskStoreError::OutcomeUnknown(task_id.to_string()));
        }
        Ok(())
    }

    /// Atomic compare-and-swap transition guarded on the observed state.
    pub(crate) fn transition(
        &self,
        task_id: &str,
        next: TaskState,
        result_json: Option<&str>,
        error_message: Option<&str>,
        now_ms: i64,
    ) -> Result<(), TaskStoreError> {
        let current = self
            .get(task_id)?
            .ok_or_else(|| TaskStoreError::NotFound(task_id.to_string()))?;
        if !current.state.can_transition_to(next) {
            return Err(TaskStoreError::InvalidTransition {
                from: current.state.as_str().to_string(),
                to: next.as_str().to_string(),
            });
        }
        let changed = self.conn.execute(
            "UPDATE mcp_tasks SET state = ?2, result_json = COALESCE(?3, result_json),
                error_message = COALESCE(?4, error_message), updated_at_ms = ?5
             WHERE task_id = ?1 AND state = ?6",
            params![
                task_id,
                next.as_str(),
                result_json,
                error_message,
                now_ms,
                current.state.as_str()
            ],
        )?;
        if changed == 0 {
            return Err(TaskStoreError::InvalidTransition {
                from: "concurrent_change".to_string(),
                to: next.as_str().to_string(),
            });
        }
        Ok(())
    }
}

fn row_to_task(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRecord> {
    let raw_state: String = row.get(7)?;
    let state = TaskState::parse(&raw_state).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            7,
            rusqlite::types::Type::Text,
            Box::new(TaskStoreError::CorruptState(raw_state)),
        )
    })?;
    let poll_raw: i64 = row.get(9)?;
    let ttl_raw: i64 = row.get(10)?;
    let poll_interval_ms = u64::try_from(poll_raw).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            9,
            rusqlite::types::Type::Integer,
            Box::new(TaskStoreError::ValueOutOfRange("poll_interval_ms")),
        )
    })?;
    let ttl_ms = u64::try_from(ttl_raw).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            10,
            rusqlite::types::Type::Integer,
            Box::new(TaskStoreError::ValueOutOfRange("ttl_ms")),
        )
    })?;
    Ok(TaskRecord {
        task_id: row.get(0)?,
        origin_agent_id: row.get(1)?,
        rider_token_id: row.get(2)?,
        service_url: row.get(3)?,
        upstream_task_id: row.get(4)?,
        args_sha256: row.get(5)?,
        idempotency_key: row.get(6)?,
        state,
        outcome_unknown: row.get::<_, i64>(8)? != 0,
        poll_interval_ms,
        ttl_ms,
        result_json: row.get(11)?,
        error_message: row.get(12)?,
        created_at_ms: row.get(13)?,
        updated_at_ms: row.get(14)?,
    })
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = serde_json::Map::new();
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            for key in keys {
                if let Some(val) = map.get(key) {
                    sorted.insert(key.to_string(), canonicalize_json(val));
                }
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Returns the SHA-256 hex digest of canonical (sorted-key) tool call arguments.
pub(crate) fn hash_args(args: &Value) -> Result<String, serde_json::Error> {
    let canonical = canonicalize_json(args);
    let bytes = serde_json::to_vec(&canonical)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

pub(crate) fn parse_strict_https_url(raw: &str, label: &str) -> Result<reqwest::Url, String> {
    let parsed = reqwest::Url::parse(raw).map_err(|e| format!("invalid {label}: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(format!("{label} must use https"));
    }
    if parsed.host_str().is_none() {
        return Err(format!("{label} is missing host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{label} must not contain userinfo"));
    }
    if parsed.fragment().is_some() {
        return Err(format!("{label} must not contain a fragment"));
    }
    Ok(parsed)
}

fn validate_loopback_redirect_uri(redirect_uri: &str) -> Result<(), String> {
    let parsed =
        reqwest::Url::parse(redirect_uri).map_err(|e| format!("invalid redirect_uri: {e}"))?;
    if parsed.scheme() != "http" {
        return Err("redirect_uri must use loopback http:// per RFC 8252".to_string());
    }
    let host = parsed.host_str().unwrap_or("");
    if host != "127.0.0.1" && host != "[::1]" && host != "::1" {
        return Err("redirect_uri host must be 127.0.0.1 or [::1]".to_string());
    }
    if parsed.port().is_none() {
        return Err("redirect_uri must include an explicit loopback port".to_string());
    }
    if parsed.fragment().is_some() || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("redirect_uri must not contain userinfo or fragment".to_string());
    }
    Ok(())
}

/// Normalizes a strict HTTPS remote MCP service URL via `reqwest::Url`.
pub(crate) fn normalize_service_url(resource_url: &str) -> Result<String, String> {
    let parsed = parse_strict_https_url(resource_url, "remote MCP service URL")?;
    if parsed.query().is_some() {
        return Err("remote MCP service URL must not contain query parameters".to_string());
    }
    Ok(parsed.as_str().to_string())
}

/// Builds the RFC 9728 Protected Resource Metadata well-known URL for `resource_url`.
pub(crate) fn protected_resource_metadata_url(resource_url: &str) -> Result<String, String> {
    let parsed = parse_strict_https_url(resource_url, "remote MCP service URL")?;
    if parsed.query().is_some() {
        return Err("remote MCP service URL must not contain query parameters".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "remote MCP service URL is missing host".to_string())?;
    let port_suffix = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = if parsed.path() == "/" {
        ""
    } else {
        parsed.path()
    };
    if path.is_empty() {
        Ok(format!(
            "https://{host}{port_suffix}/.well-known/oauth-protected-resource"
        ))
    } else {
        Ok(format!(
            "https://{host}{port_suffix}/.well-known/oauth-protected-resource{path}"
        ))
    }
}

/// OAuth 2.1 PKCE (`S256`) pair generated with OS randomness.
/// Redacts `verifier` in `Debug` output to prevent secret leakage into logs.
pub(crate) struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

impl fmt::Debug for PkcePair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkcePair")
            .field("verifier", &"<redacted>")
            .field("challenge", &self.challenge)
            .finish()
    }
}

pub(crate) fn generate_pkce() -> PkcePair {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    PkcePair {
        verifier,
        challenge,
    }
}

/// Builds an OAuth 2.1 authorization URL bound to `resource_url` (RFC 8707).
pub(crate) fn build_authorization_url(
    authorization_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    resource_url: &str,
    state: &str,
    pkce: &PkcePair,
    scope: Option<&str>,
) -> Result<String, String> {
    let mut url = parse_strict_https_url(authorization_endpoint, "authorization_endpoint")?;
    let _ = parse_strict_https_url(resource_url, "resource_url")?;
    validate_loopback_redirect_uri(redirect_uri)?;

    if client_id.trim().is_empty() {
        return Err("client_id must not be empty".to_string());
    }
    if state.len() < 16 {
        return Err("state must be at least 16 bytes for CSRF resistance".to_string());
    }
    if pkce.challenge.trim().is_empty() {
        return Err("pkce challenge must not be empty".to_string());
    }

    let has_reserved_param = url.query_pairs().any(|(k, _)| {
        matches!(
            k.as_ref(),
            "response_type"
                | "client_id"
                | "redirect_uri"
                | "resource"
                | "state"
                | "code_challenge"
                | "code_challenge_method"
                | "scope"
        )
    });
    if has_reserved_param {
        return Err(
            "authorization_endpoint must not pre-populate OAuth query parameters".to_string(),
        );
    }

    {
        let mut q = url.query_pairs_mut();
        q.append_pair("response_type", "code");
        q.append_pair("client_id", client_id);
        q.append_pair("redirect_uri", redirect_uri);
        q.append_pair("resource", resource_url);
        q.append_pair("state", state);
        q.append_pair("code_challenge", &pkce.challenge);
        q.append_pair("code_challenge_method", "S256");
        if let Some(s) = scope.filter(|s| !s.is_empty()) {
            q.append_pair("scope", s);
        }
    }
    Ok(url.to_string())
}

/// Fail-closed OS keychain abstraction. Implementations must refuse plaintext disk fallback.
pub(crate) trait SecretStore: Send + Sync {
    fn put(&self, service_url: &str, secret_json: &str) -> Result<(), String>;
    fn get(&self, service_url: &str) -> Result<Option<String>, String>;
    fn delete(&self, service_url: &str) -> Result<(), String>;
}

/// Non-cloneable, single-use, expiring, caller/tool/arguments-bound owner spend approval.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SpendApproval {
    service_url: String,
    tool_name: String,
    origin_agent_id: String,
    args_sha256: String,
    expires_at_ms: i64,
    consumed: bool,
}

impl SpendApproval {
    /// Constructs an approval that can only be issued from an owner-controlled surface.
    pub(crate) fn issue_from_owner(
        service_url: String,
        tool_name: String,
        origin_agent_id: String,
        args_sha256: String,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            service_url,
            tool_name,
            origin_agent_id,
            args_sha256,
            expires_at_ms,
            consumed: false,
        }
    }

    pub(crate) fn authorize(
        &mut self,
        service_url: &str,
        tool_name: &str,
        origin_agent_id: &str,
        args_sha256: &str,
        now_ms: i64,
    ) -> bool {
        if self.consumed || now_ms >= self.expires_at_ms {
            return false;
        }
        if self.service_url != service_url
            || self.tool_name != tool_name
            || self.origin_agent_id != origin_agent_id
            || self.args_sha256 != args_sha256
        {
            return false;
        }
        self.consumed = true;
        true
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn sample_record(id: &str) -> TaskRecord {
        TaskRecord {
            task_id: id.to_string(),
            origin_agent_id: "agent-a".to_string(),
            rider_token_id: 7,
            service_url: "https://mcp.heygen.com/mcp/v1/".to_string(),
            upstream_task_id: None,
            args_sha256: hash_args(&json!({"prompt": "hi"})).unwrap(),
            idempotency_key: "req-1".to_string(),
            state: TaskState::Working,
            outcome_unknown: false,
            poll_interval_ms: 2_000,
            ttl_ms: 3_600_000,
            result_json: None,
            error_message: None,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        }
    }

    #[test]
    fn terminal_states_are_immutable() {
        let store = TaskStore::open_in_memory().unwrap();
        store.insert(&sample_record("t1")).unwrap();
        store
            .transition("t1", TaskState::Completed, Some("{}"), None, 2_000)
            .unwrap();
        assert!(store
            .transition("t1", TaskState::Working, None, None, 3_000)
            .is_err());
        assert!(store
            .transition("t1", TaskState::Cancelled, None, None, 3_000)
            .is_err());
    }

    #[test]
    fn outcome_unknown_blocks_auto_resubmit_and_attach_resumes_working() {
        let store = TaskStore::open_in_memory().unwrap();
        store.insert(&sample_record("t2")).unwrap();
        store
            .mark_outcome_unknown("t2", "timeout after submit", 2_000)
            .unwrap();
        assert!(matches!(
            store.ensure_safe_to_submit("t2"),
            Err(TaskStoreError::OutcomeUnknown(_))
        ));
        store
            .attach_upstream_task_id("t2", "upstream-99", 3_000)
            .unwrap();
        assert!(store.ensure_safe_to_submit("t2").is_ok());
        assert_eq!(store.get("t2").unwrap().unwrap().state, TaskState::Working);
        assert!(store
            .attach_upstream_task_id("t2", "upstream-100", 4_000)
            .is_err());
    }

    #[test]
    fn rfc9728_and_rfc8707_urls_are_strictly_validated() {
        assert_eq!(
            protected_resource_metadata_url("https://mcp.heygen.com/").unwrap(),
            "https://mcp.heygen.com/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            protected_resource_metadata_url("https://mcp.heygen.com/mcp/v1/").unwrap(),
            "https://mcp.heygen.com/.well-known/oauth-protected-resource/mcp/v1/"
        );
        assert!(protected_resource_metadata_url("http://mcp.heygen.com/mcp/v1/").is_err());
        assert!(protected_resource_metadata_url("https://user:pass@mcp.heygen.com/").is_err());
        assert!(protected_resource_metadata_url("https://mcp.heygen.com/?x=1").is_err());

        let pkce = generate_pkce();
        assert!(!format!("{pkce:?}").contains(&pkce.verifier));

        let auth = build_authorization_url(
            "https://auth.heygen.com/authorize",
            "x0x-client",
            "http://127.0.0.1:41234/cb",
            "https://mcp.heygen.com/mcp/v1/",
            "0123456789abcdef",
            &pkce,
            Some("video:generate"),
        )
        .unwrap();
        assert!(auth.contains("resource=https%3A%2F%2Fmcp.heygen.com%2Fmcp%2Fv1%2F"));
        assert!(auth.contains("code_challenge_method=S256"));

        assert!(build_authorization_url(
            "https://auth.heygen.com/authorize?redirect_uri=https://evil.example",
            "x0x-client",
            "http://127.0.0.1:41234/cb",
            "https://mcp.heygen.com/mcp/v1/",
            "0123456789abcdef",
            &pkce,
            None,
        )
        .is_err());
        assert!(build_authorization_url(
            "https://auth.heygen.com/authorize",
            "x0x-client",
            "https://evil.example/cb",
            "https://mcp.heygen.com/mcp/v1/",
            "0123456789abcdef",
            &pkce,
            None,
        )
        .is_err());
        assert!(build_authorization_url(
            "https://auth.heygen.com/authorize",
            "x0x-client",
            "http://127.0.0.1:41234/cb",
            "https://mcp.heygen.com/mcp/v1/#frag",
            "0123456789abcdef",
            &pkce,
            None,
        )
        .is_err());
    }

    #[test]
    fn spend_approval_is_single_use_and_fully_bound() {
        let hash = hash_args(&json!({"prompt": "clip"})).unwrap();
        let other = hash_args(&json!({"prompt": "different"})).unwrap();
        let mut approval = SpendApproval::issue_from_owner(
            "https://mcp.heygen.com/mcp/v1/".to_string(),
            "heygen.generate_video".to_string(),
            "agent-a".to_string(),
            hash.clone(),
            5_000,
        );
        assert!(!approval.authorize(
            "https://mcp.heygen.com/mcp/v1/",
            "heygen.generate_video",
            "agent-a",
            &other,
            1_000
        ));
        assert!(!approval.authorize(
            "https://mcp.heygen.com/mcp/v1/",
            "heygen.other_tool",
            "agent-a",
            &hash,
            1_000
        ));
        assert!(!approval.authorize(
            "https://mcp.heygen.com/mcp/v1/",
            "heygen.generate_video",
            "agent-b",
            &hash,
            1_000
        ));
        assert!(approval.authorize(
            "https://mcp.heygen.com/mcp/v1/",
            "heygen.generate_video",
            "agent-a",
            &hash,
            1_000
        ));
        assert!(!approval.authorize(
            "https://mcp.heygen.com/mcp/v1/",
            "heygen.generate_video",
            "agent-a",
            &hash,
            1_001
        ));
    }

    #[cfg(unix)]
    #[test]
    fn open_refuses_symlinks_on_db_and_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.sqlite");
        let db_link = dir.path().join("mcp-tasks.sqlite");
        std::os::unix::fs::symlink(&target, &db_link).unwrap();
        let err = TaskStore::open(&db_link).err().expect("symlink must fail");
        assert!(
            matches!(err, TaskStoreError::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidInput)
        );
        assert!(!target.exists());

        let db_path = dir.path().join("real.sqlite");
        let wal_target = dir.path().join("wal-target");
        let wal_link = dir.path().join("real.sqlite-wal");
        std::os::unix::fs::symlink(&wal_target, &wal_link).unwrap();
        let err = TaskStore::open(&db_path)
            .err()
            .expect("wal symlink must fail");
        assert!(
            matches!(err, TaskStoreError::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidInput)
        );
    }
}
