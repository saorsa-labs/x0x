//! Async NDJSON `acp-stdio` turn runner.
//!
//! Generic ACP agents run strictly as same-owner wakes (`WakeIsolation::CrossOwnerTextOnly`
//! is always refused). Each turn spawns the agent in its own process group on Unix,
//! negotiates `initialize`, creates a fresh session with `mcpServers: []`, streams
//! `session/update` notifications through [`ReplyAccumulator`], auto-denies every
//! `session/request_permission` request, and cancels/kills the process group on timeout
//! or shutdown.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::watch;

use super::acp::{
    deny_permission_response, initialize_request, session_cancel_notification, session_new_request,
    session_prompt_request, AcpProtocolVersion, ReplyAccumulator, MAX_ACP_LINE_BYTES,
};
use super::plan::{WakeIsolation, MAX_PROMPT_BYTES_TOTAL};

/// Default timeout for `initialize` and `session/new`.
pub(crate) const DEFAULT_INIT_TIMEOUT: Duration = Duration::from_secs(15);
/// Default timeout for a `session/prompt` turn.
pub(crate) const DEFAULT_TURN_TIMEOUT: Duration = Duration::from_secs(120);
/// Default grace window after `session/cancel` or `SIGTERM` before `SIGKILL`.
pub(crate) const DEFAULT_CANCEL_GRACE: Duration = Duration::from_secs(2);

const REQUEST_ID_INIT: u64 = 1;
const REQUEST_ID_SESSION_NEW: u64 = 2;
const REQUEST_ID_SESSION_PROMPT: u64 = 3;
#[cfg(not(unix))]
const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Per-turn timeouts for an `acp-stdio` launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AcpTurnConfig {
    /// Timeout applied to `initialize` and to `session/new`.
    pub init_timeout: Duration,
    /// Timeout applied to `session/prompt`.
    pub turn_timeout: Duration,
    /// Grace window allowed for clean shutdown before escalating to `SIGKILL`.
    pub cancel_grace: Duration,
}

impl Default for AcpTurnConfig {
    fn default() -> Self {
        Self {
            init_timeout: DEFAULT_INIT_TIMEOUT,
            turn_timeout: DEFAULT_TURN_TIMEOUT,
            cancel_grace: DEFAULT_CANCEL_GRACE,
        }
    }
}

/// Logical request parameters for [`run_acp_turn_on_streams`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct AcpTurnRequest<'a> {
    /// Working directory sent to `session/new`.
    pub cwd: &'a str,
    /// Prompt text sent in `session/prompt`.
    pub prompt: &'a str,
    /// Optional idempotency key attached to `session/prompt`.
    pub idempotency_key: Option<&'a str>,
}

/// Subprocess specification for [`run_acp_turn`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct AcpSpawnSpec<'a> {
    /// Executable path or bare program name.
    pub program: &'a Path,
    /// Static CLI arguments for the ACP server.
    pub args: &'a [String],
    /// Session-marker environment variables stripped from the child.
    pub env_remove: &'a [String],
    /// Wake isolation mode (`CrossOwnerTextOnly` is always refused).
    pub isolation: WakeIsolation<'a>,
    /// Prompt text sent in `session/prompt`.
    pub prompt: &'a str,
    /// Optional idempotency key attached to `session/prompt`.
    pub idempotency_key: Option<&'a str>,
}

/// Successful result of a single `acp-stdio` turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AcpTurnOutput {
    /// Final accumulated reply text.
    pub reply: String,
    /// Whether reply accumulation hit `MAX_ACP_REPLY_BYTES`.
    pub truncated: bool,
    /// Negotiated ACP protocol version.
    pub protocol_version: AcpProtocolVersion,
    /// Session identifier returned by `session/new`.
    pub session_id: String,
    /// Optional `stopReason` from the `session/prompt` response.
    pub stop_reason: Option<String>,
    /// Number of `session/request_permission` requests automatically denied.
    pub denied_permissions: usize,
}

/// Errors produced by the `acp-stdio` turn runner.
#[derive(Debug, Error)]
pub(crate) enum AcpRunnerError {
    /// Cross-owner wakes are strictly forbidden for `acp-stdio`.
    #[error("acp-stdio does not allow cross-owner wakes")]
    CrossOwnerRefused,
    /// Prompt failed validation before spawning or sending.
    #[error("invalid ACP prompt: {0}")]
    InvalidPrompt(&'static str),
    /// Failed to spawn the ACP child process.
    #[error("failed to spawn ACP agent: {0}")]
    Spawn(#[source] std::io::Error),
    /// Child process did not provide piped stdin/stdout.
    #[error("ACP child missing piped stdin or stdout")]
    MissingStdio,
    /// I/O error on the NDJSON stream.
    #[error("ACP stream I/O error: {0}")]
    Io(#[source] std::io::Error),
    /// Agent sent a single line exceeding `MAX_ACP_LINE_BYTES`.
    #[error("ACP NDJSON frame exceeded {limit} bytes")]
    LineTooLong {
        /// Maximum permitted line length in bytes.
        limit: usize,
    },
    /// Agent sent malformed JSON.
    #[error("ACP NDJSON parse error: {0}")]
    InvalidJson(String),
    /// Agent negotiated an unsupported ACP protocol version.
    #[error("unsupported ACP protocol version")]
    UnsupportedProtocolVersion,
    /// Agent returned a JSON-RPC error object.
    #[error("ACP RPC error in {method} (code={code:?}): {message}")]
    RpcError {
        /// RPC method name.
        method: &'static str,
        /// Optional JSON-RPC error code.
        code: Option<i64>,
        /// Error message text.
        message: String,
    },
    /// `session/new` succeeded without a non-empty `sessionId`.
    #[error("ACP session/new response missing sessionId")]
    MissingSessionId,
    /// Agent closed stdout before returning the expected response.
    #[error("ACP stream closed unexpectedly during {0}")]
    UnexpectedEof(&'static str),
    /// Phase exceeded its configured timeout.
    #[error("ACP turn timed out during {phase}")]
    Timeout {
        /// Phase that timed out.
        phase: &'static str,
    },
    /// Caller requested shutdown during the turn.
    #[error("ACP turn cancelled by shutdown")]
    Cancelled,
    /// Turn completed without producing any reply text.
    #[error("ACP turn produced an empty reply")]
    EmptyReply,
}

fn validate_prompt(prompt: &str) -> Result<(), AcpRunnerError> {
    if prompt.is_empty() {
        return Err(AcpRunnerError::InvalidPrompt("empty prompt"));
    }
    if prompt.contains('\0') {
        return Err(AcpRunnerError::InvalidPrompt("prompt contains NUL byte"));
    }
    if prompt.len() > MAX_PROMPT_BYTES_TOTAL {
        return Err(AcpRunnerError::InvalidPrompt("prompt exceeds size cap"));
    }
    Ok(())
}

/// Guards a spawned Unix process group so it is never left behind if the turn future is dropped.
///
/// The leader must not be reaped before signalling, so the kernel keeps the `pgid` reserved.
pub(crate) struct ProcessGroupGuard {
    #[cfg(unix)]
    pgid: Option<libc::pid_t>,
}

impl ProcessGroupGuard {
    #[cfg(unix)]
    pub(crate) fn of(child: &Child) -> Self {
        Self {
            pgid: child
                .id()
                .and_then(|pid| libc::pid_t::try_from(pid).ok())
                .filter(|pid| *pid > 1),
        }
    }

    #[cfg(not(unix))]
    pub(crate) fn of(_child: &Child) -> Self {
        Self {}
    }

    fn disarm(&mut self) {
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }

    #[cfg(unix)]
    fn send_signal(&self, sig: libc::c_int) {
        if let Some(pgid) = self.pgid {
            // SAFETY: `killpg` takes no pointers. The child was spawned with `process_group(0)`,
            // so `pgid` names the group it created, and the unreaped leader keeps it allocated.
            let _ = unsafe { libc::killpg(pgid, sig) };
        }
    }

    pub(crate) async fn shutdown_and_reap(mut self, child: &mut Child, grace: Duration) {
        #[cfg(unix)]
        {
            if let Some(pgid) = self.pgid {
                match tokio::time::timeout(grace, super::version::wait_exited_unreaped(pgid)).await
                {
                    Ok(Err(e)) if e.raw_os_error() == Some(libc::ECHILD) => {
                        self.disarm();
                        return;
                    }
                    Ok(Ok(())) => {
                        self.send_signal(libc::SIGKILL);
                        self.disarm();
                        let _ = child.wait().await;
                        return;
                    }
                    Ok(Err(_)) | Err(_) => {}
                }

                self.send_signal(libc::SIGTERM);
                match tokio::time::timeout(grace, super::version::wait_exited_unreaped(pgid)).await
                {
                    Ok(Err(e)) if e.raw_os_error() == Some(libc::ECHILD) => {
                        self.disarm();
                        return;
                    }
                    _ => {
                        self.send_signal(libc::SIGKILL);
                    }
                }
            }
            self.disarm();
            let _ = child.wait().await;
        }

        #[cfg(not(unix))]
        {
            let deadline = tokio::time::Instant::now() + grace;
            while tokio::time::Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    self.disarm();
                    return;
                }
                tokio::time::sleep(EXIT_POLL_INTERVAL).await;
            }
            let _ = child.start_kill();
            self.disarm();
            let _ = child.wait().await;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            // SAFETY: same invariant as `send_signal`; leader has not been reaped.
            let _ = unsafe { libc::killpg(pgid, libc::SIGKILL) };
        }
    }
}

/// Spawns an `acp-stdio` agent and executes a single same-owner turn.
///
/// Cross-owner wakes (`WakeIsolation::CrossOwnerTextOnly`) are unconditionally refused.
pub(crate) async fn run_acp_turn(
    spec: AcpSpawnSpec<'_>,
    config: &AcpTurnConfig,
    shutdown: Option<watch::Receiver<bool>>,
) -> Result<AcpTurnOutput, AcpRunnerError> {
    let cwd = match spec.isolation {
        WakeIsolation::SameOwner { cwd } => cwd,
        WakeIsolation::CrossOwnerTextOnly { .. } => return Err(AcpRunnerError::CrossOwnerRefused),
    };
    validate_prompt(spec.prompt)?;

    let mut cmd = Command::new(spec.program);
    cmd.args(spec.args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for key in spec.env_remove {
        cmd.env_remove(key);
    }
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd.spawn().map_err(AcpRunnerError::Spawn)?;
    let guard = ProcessGroupGuard::of(&child);
    let mut stdin = child.stdin.take().ok_or(AcpRunnerError::MissingStdio)?;
    let stdout = child.stdout.take().ok_or(AcpRunnerError::MissingStdio)?;
    let mut reader = BufReader::new(stdout);

    let cwd_str = cwd.to_string_lossy();
    let request = AcpTurnRequest {
        cwd: cwd_str.as_ref(),
        prompt: spec.prompt,
        idempotency_key: spec.idempotency_key,
    };

    let result = run_acp_turn_on_streams(&mut reader, &mut stdin, request, config, shutdown).await;

    drop(stdin);
    guard
        .shutdown_and_reap(&mut child, config.cancel_grace)
        .await;

    result
}

/// Runs the ACP NDJSON turn protocol over arbitrary async streams.
pub(crate) async fn run_acp_turn_on_streams<R, W>(
    reader: &mut R,
    writer: &mut W,
    request: AcpTurnRequest<'_>,
    config: &AcpTurnConfig,
    mut shutdown: Option<watch::Receiver<bool>>,
) -> Result<AcpTurnOutput, AcpRunnerError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    validate_prompt(request.prompt)?;

    if shutdown.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Err(AcpRunnerError::Cancelled);
    }

    let protocol_version = tokio::time::timeout(
        config.init_timeout,
        do_initialize(reader, writer, &mut shutdown),
    )
    .await
    .map_err(|_| AcpRunnerError::Timeout {
        phase: "initialize",
    })??;

    let session_id = tokio::time::timeout(
        config.init_timeout,
        do_session_new(reader, writer, request.cwd, &mut shutdown),
    )
    .await
    .map_err(|_| AcpRunnerError::Timeout {
        phase: "session/new",
    })??;

    let prompt_frame = session_prompt_request(
        REQUEST_ID_SESSION_PROMPT,
        &session_id,
        request.prompt,
        request.idempotency_key,
    );
    let mut acc = ReplyAccumulator::default();
    let mut denied_permissions = 0usize;

    let stop_reason = match tokio::time::timeout(config.turn_timeout, async {
        tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => {
                return Err(AcpRunnerError::Cancelled);
            }
            res = write_frame(writer, &prompt_frame) => {
                res?;
            }
        }
        loop {
            let frame = tokio::select! {
                () = wait_for_shutdown(&mut shutdown) => {
                    return Err(AcpRunnerError::Cancelled);
                }
                res = read_frame(reader, MAX_ACP_LINE_BYTES) => {
                    match res? {
                        Some(frame) => frame,
                        None => return Err(AcpRunnerError::UnexpectedEof("session/prompt")),
                    }
                }
            };

            if let Some(method) = frame.get("method").and_then(Value::as_str) {
                match method {
                    "session/update" => acc.push_update(&frame["params"]),
                    "session/request_permission" => {
                        if let Some(req_id) = frame.get("id") {
                            let resp = deny_permission_response(req_id, &frame["params"]);
                            write_frame(writer, &resp).await?;
                            denied_permissions = denied_permissions.saturating_add(1);
                        }
                    }
                    other => {
                        if let Some(req_id) = frame.get("id") {
                            let resp = method_not_found_response(req_id, other);
                            write_frame(writer, &resp).await?;
                        }
                    }
                }
                continue;
            }

            if is_response_for_id(&frame, REQUEST_ID_SESSION_PROMPT) {
                if let Some(err) = extract_rpc_error("session/prompt", &frame) {
                    return Err(err);
                }
                return Ok(frame["result"]["stopReason"].as_str().map(str::to_string));
            }
        }
    })
    .await
    {
        Ok(Ok(stop_reason)) => stop_reason,
        Ok(Err(err)) => {
            if matches!(err, AcpRunnerError::Cancelled) {
                let _ = tokio::time::timeout(
                    config.cancel_grace,
                    write_frame(writer, &session_cancel_notification(&session_id)),
                )
                .await;
            }
            return Err(err);
        }
        Err(_) => {
            let _ = tokio::time::timeout(
                config.cancel_grace,
                write_frame(writer, &session_cancel_notification(&session_id)),
            )
            .await;
            return Err(AcpRunnerError::Timeout {
                phase: "session/prompt",
            });
        }
    };

    let (reply, truncated) = acc.finish();
    if reply.is_empty() {
        return Err(AcpRunnerError::EmptyReply);
    }

    Ok(AcpTurnOutput {
        reply,
        truncated,
        protocol_version,
        session_id,
        stop_reason,
        denied_permissions,
    })
}

async fn do_initialize<R, W>(
    reader: &mut R,
    writer: &mut W,
    shutdown: &mut Option<watch::Receiver<bool>>,
) -> Result<AcpProtocolVersion, AcpRunnerError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    write_frame(writer, &initialize_request(REQUEST_ID_INIT)).await?;
    let resp = wait_for_response(reader, writer, "initialize", REQUEST_ID_INIT, shutdown).await?;
    AcpProtocolVersion::negotiate(AcpProtocolVersion::V1, &resp)
        .ok_or(AcpRunnerError::UnsupportedProtocolVersion)
}

async fn do_session_new<R, W>(
    reader: &mut R,
    writer: &mut W,
    cwd: &str,
    shutdown: &mut Option<watch::Receiver<bool>>,
) -> Result<String, AcpRunnerError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    write_frame(writer, &session_new_request(REQUEST_ID_SESSION_NEW, cwd)).await?;
    let resp = wait_for_response(
        reader,
        writer,
        "session/new",
        REQUEST_ID_SESSION_NEW,
        shutdown,
    )
    .await?;
    resp["result"]["sessionId"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .ok_or(AcpRunnerError::MissingSessionId)
}

async fn wait_for_response<R, W>(
    reader: &mut R,
    writer: &mut W,
    method: &'static str,
    expected_id: u64,
    shutdown: &mut Option<watch::Receiver<bool>>,
) -> Result<Value, AcpRunnerError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let frame = tokio::select! {
            () = wait_for_shutdown(shutdown) => {
                return Err(AcpRunnerError::Cancelled);
            }
            res = read_frame(reader, MAX_ACP_LINE_BYTES) => {
                match res? {
                    Some(frame) => frame,
                    None => return Err(AcpRunnerError::UnexpectedEof(method)),
                }
            }
        };

        if let Some(req_method) = frame.get("method").and_then(Value::as_str) {
            if let Some(req_id) = frame.get("id") {
                let resp = if req_method == "session/request_permission" {
                    deny_permission_response(req_id, &frame["params"])
                } else {
                    method_not_found_response(req_id, req_method)
                };
                write_frame(writer, &resp).await?;
            }
            continue;
        }

        if is_response_for_id(&frame, expected_id) {
            if let Some(err) = extract_rpc_error(method, &frame) {
                return Err(err);
            }
            return Ok(frame);
        }
    }
}

async fn wait_for_shutdown(shutdown: &mut Option<watch::Receiver<bool>>) {
    let Some(rx) = shutdown.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
            return;
        }
    }
}

fn method_not_found_response(id: &Value, method: &str) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32601,
            "message": format!("method not supported: {method}"),
        }
    })
}

fn is_response_for_id(frame: &Value, expected_id: u64) -> bool {
    frame.get("method").is_none() && frame.get("id").and_then(Value::as_u64) == Some(expected_id)
}

fn extract_rpc_error(method: &'static str, frame: &Value) -> Option<AcpRunnerError> {
    let err = frame.get("error")?;
    Some(AcpRunnerError::RpcError {
        method,
        code: err.get("code").and_then(Value::as_i64),
        message: err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error")
            .to_string(),
    })
}

/// Serializes and writes a single newline-delimited JSON-RPC frame.
pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
) -> Result<(), AcpRunnerError> {
    let mut encoded =
        serde_json::to_vec(value).map_err(|e| AcpRunnerError::InvalidJson(e.to_string()))?;
    encoded.push(b'\n');
    writer
        .write_all(&encoded)
        .await
        .map_err(AcpRunnerError::Io)?;
    writer.flush().await.map_err(AcpRunnerError::Io)
}

/// Reads a single non-empty newline-delimited JSON frame without buffering beyond
/// `max_line_bytes`.
pub(crate) async fn read_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_line_bytes: usize,
) -> Result<Option<Value>, AcpRunnerError> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let eof = read_line_bounded(reader, &mut buf, max_line_bytes).await?;
        let trimmed = trim_ascii_whitespace(&buf);
        if trimmed.is_empty() {
            if eof {
                return Ok(None);
            }
            continue;
        }
        let parsed = serde_json::from_slice::<Value>(trimmed)
            .map_err(|e| AcpRunnerError::InvalidJson(e.to_string()))?;
        return Ok(Some(parsed));
    }
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    dst: &mut Vec<u8>,
    max_line_bytes: usize,
) -> Result<bool, AcpRunnerError> {
    loop {
        let available = reader.fill_buf().await.map_err(AcpRunnerError::Io)?;
        if available.is_empty() {
            return Ok(true);
        }

        if let Some(pos) = available.iter().position(|b| *b == b'\n') {
            if dst.len().saturating_add(pos) > max_line_bytes {
                reader.consume(pos + 1);
                return Err(AcpRunnerError::LineTooLong {
                    limit: max_line_bytes,
                });
            }
            dst.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            return Ok(false);
        }

        if dst.len().saturating_add(available.len()) > max_line_bytes {
            let consumed = available.len();
            reader.consume(consumed);
            return Err(AcpRunnerError::LineTooLong {
                limit: max_line_bytes,
            });
        }
        let consumed = available.len();
        dst.extend_from_slice(available);
        reader.consume(consumed);
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some(first) = bytes.first() {
        if first.is_ascii_whitespace() {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(last) = bytes.last() {
        if last.is_ascii_whitespace() {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use serde_json::json;
    use tokio::io::{duplex, BufReader};

    use super::*;
    use crate::harness_adapter::builtin::{ForeignTextOnlySpec, ForeignVersionPin};

    fn dummy_foreign_spec() -> ForeignTextOnlySpec {
        ForeignTextOnlySpec {
            tools_off_flags: &[],
            auth_env_vars: &[],
            config_dir_env: None,
            isolate_home: false,
            config_files: &[],
            config_path_flags: &[],
            config_file_env: &[],
            version_pin: Some(ForeignVersionPin {
                expected_version: "1.0.0",
                version_flag: "--version",
            }),
        }
    }

    #[tokio::test]
    async fn cross_owner_wake_is_refused() {
        let dir = Path::new("/tmp");
        let spec = AcpSpawnSpec {
            program: Path::new("nonexistent-acp-agent"),
            args: &[],
            env_remove: &[],
            isolation: WakeIsolation::CrossOwnerTextOnly {
                spec: dummy_foreign_spec(),
                temp_cwd: dir,
            },
            prompt: "hello",
            idempotency_key: None,
        };
        let err = run_acp_turn(spec, &AcpTurnConfig::default(), None)
            .await
            .unwrap_err();
        assert!(matches!(err, AcpRunnerError::CrossOwnerRefused));
    }

    #[tokio::test]
    async fn happy_path_accumulates_reply_and_sends_empty_mcp_servers() {
        let (client_io, agent_io) = duplex(16 * 1024);
        let (client_r, mut client_w) = tokio::io::split(client_io);
        let (agent_r, mut agent_w) = tokio::io::split(agent_io);
        let mut client_r = BufReader::new(client_r);
        let mut agent_r = BufReader::new(agent_r);

        let agent = tokio::spawn(async move {
            let init = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(init["method"], "initialize");
            assert_eq!(
                init["params"]["clientCapabilities"]["fs"]["readTextFile"],
                false
            );
            assert_eq!(init["params"]["clientCapabilities"]["terminal"], false);
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": init["id"], "result": { "protocolVersion": 1 } }),
            )
            .await
            .unwrap();

            let new_sess = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(new_sess["method"], "session/new");
            assert_eq!(new_sess["params"]["mcpServers"], json!([]));
            assert_eq!(new_sess["params"]["cwd"], "/work");
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": new_sess["id"], "result": { "sessionId": "s-42" } }),
            )
            .await
            .unwrap();

            let prompt = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(prompt["method"], "session/prompt");
            assert_eq!(prompt["params"]["sessionId"], "s-42");
            assert_eq!(prompt["params"]["idempotencyKey"], "k-1");

            write_frame(
                &mut agent_w,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": { "update": { "sessionUpdate": "agent_message_chunk", "content": { "type": "text", "text": "thinking" } } }
                }),
            )
            .await
            .unwrap();
            write_frame(
                &mut agent_w,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": { "update": { "sessionUpdate": "tool_call" } }
                }),
            )
            .await
            .unwrap();
            write_frame(
                &mut agent_w,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": { "update": { "sessionUpdate": "agent_message_chunk", "content": { "type": "text", "text": "done." } } }
                }),
            )
            .await
            .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": prompt["id"], "result": { "stopReason": "end_turn" } }),
            )
            .await
            .unwrap();
        });

        let out = run_acp_turn_on_streams(
            &mut client_r,
            &mut client_w,
            AcpTurnRequest {
                cwd: "/work",
                prompt: "say done",
                idempotency_key: Some("k-1"),
            },
            &AcpTurnConfig::default(),
            None,
        )
        .await
        .unwrap();

        agent.await.unwrap();
        assert_eq!(out.protocol_version, AcpProtocolVersion::V1);
        assert_eq!(out.session_id, "s-42");
        assert_eq!(out.reply, "done.");
        assert!(!out.truncated);
        assert_eq!(out.stop_reason.as_deref(), Some("end_turn"));
        assert_eq!(out.denied_permissions, 0);
    }

    #[tokio::test]
    async fn permission_requests_are_auto_denied() {
        let (client_io, agent_io) = duplex(16 * 1024);
        let (client_r, mut client_w) = tokio::io::split(client_io);
        let (agent_r, mut agent_w) = tokio::io::split(agent_io);
        let mut client_r = BufReader::new(client_r);
        let mut agent_r = BufReader::new(agent_r);

        let agent = tokio::spawn(async move {
            let init = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": init["id"], "result": { "protocolVersion": 1 } }),
            )
            .await
            .unwrap();

            let new_sess = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": new_sess["id"], "result": { "sessionId": "s-perm" } }),
            )
            .await
            .unwrap();

            let prompt = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();

            write_frame(
                &mut agent_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 90,
                    "method": "session/request_permission",
                    "params": {
                        "options": [
                            { "optionId": "yes", "kind": "allow_always" },
                            { "optionId": "no", "kind": "reject_once" }
                        ]
                    }
                }),
            )
            .await
            .unwrap();
            let deny1 = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(deny1["id"], 90);
            assert_eq!(deny1["result"]["outcome"]["optionId"], "no");

            write_frame(
                &mut agent_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 91,
                    "method": "session/request_permission",
                    "params": { "options": [{ "optionId": "yes", "kind": "allow_always" }] }
                }),
            )
            .await
            .unwrap();
            let deny2 = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(deny2["id"], 91);
            assert_eq!(deny2["result"]["outcome"]["outcome"], "cancelled");

            write_frame(
                &mut agent_w,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": { "update": { "sessionUpdate": "agent_message_chunk", "content": { "type": "text", "text": "refused" } } }
                }),
            )
            .await
            .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": prompt["id"], "result": {} }),
            )
            .await
            .unwrap();
        });

        let out = run_acp_turn_on_streams(
            &mut client_r,
            &mut client_w,
            AcpTurnRequest {
                cwd: "/work",
                prompt: "try tool",
                idempotency_key: None,
            },
            &AcpTurnConfig::default(),
            None,
        )
        .await
        .unwrap();

        agent.await.unwrap();
        assert_eq!(out.protocol_version, AcpProtocolVersion::V1);
        assert_eq!(out.denied_permissions, 2);
        assert_eq!(out.reply, "refused");
    }

    #[tokio::test]
    async fn enforces_max_acp_line_bytes() {
        let oversized = vec![b'a'; 32];
        let mut reader = BufReader::new(oversized.as_slice());
        let err = read_frame(&mut reader, 16).await.unwrap_err();
        assert!(matches!(err, AcpRunnerError::LineTooLong { limit: 16 }));
    }

    #[tokio::test]
    async fn read_frame_handles_blank_lines_and_trailing_json_without_newline() {
        let payload = b"\r\n   \n{\"ok\":true}";
        let mut reader = BufReader::new(payload.as_slice());
        let frame = read_frame(&mut reader, 128).await.unwrap().unwrap();
        assert_eq!(frame["ok"], true);
        assert!(read_frame(&mut reader, 128).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn turn_timeout_sends_session_cancel() {
        let (client_io, agent_io) = duplex(16 * 1024);
        let (client_r, mut client_w) = tokio::io::split(client_io);
        let (agent_r, mut agent_w) = tokio::io::split(agent_io);
        let mut client_r = BufReader::new(client_r);
        let mut agent_r = BufReader::new(agent_r);

        let agent = tokio::spawn(async move {
            let init = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": init["id"], "result": { "protocolVersion": 1 } }),
            )
            .await
            .unwrap();

            let new_sess = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": new_sess["id"], "result": { "sessionId": "s-timeout" } }),
            )
            .await
            .unwrap();

            let _prompt = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap()
        });

        let cfg = AcpTurnConfig {
            init_timeout: Duration::from_secs(2),
            turn_timeout: Duration::from_millis(50),
            cancel_grace: Duration::from_millis(100),
        };
        let err = run_acp_turn_on_streams(
            &mut client_r,
            &mut client_w,
            AcpTurnRequest {
                cwd: "/work",
                prompt: "hang",
                idempotency_key: None,
            },
            &cfg,
            None,
        )
        .await
        .unwrap_err();

        let cancel = agent.await.unwrap();
        assert!(matches!(
            err,
            AcpRunnerError::Timeout {
                phase: "session/prompt"
            }
        ));
        assert_eq!(cancel["method"], "session/cancel");
        assert_eq!(cancel["params"]["sessionId"], "s-timeout");
    }

    #[tokio::test]
    async fn shutdown_sends_session_cancel() {
        let (client_io, agent_io) = duplex(16 * 1024);
        let (client_r, mut client_w) = tokio::io::split(client_io);
        let (agent_r, mut agent_w) = tokio::io::split(agent_io);
        let mut client_r = BufReader::new(client_r);
        let mut agent_r = BufReader::new(agent_r);
        let (tx, rx) = watch::channel(false);

        let agent = tokio::spawn(async move {
            let init = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": init["id"], "result": { "protocolVersion": 1 } }),
            )
            .await
            .unwrap();

            let new_sess = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": new_sess["id"], "result": { "sessionId": "s-shut" } }),
            )
            .await
            .unwrap();

            let _prompt = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            let _ = tx.send(true);
            read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap()
        });

        let err = run_acp_turn_on_streams(
            &mut client_r,
            &mut client_w,
            AcpTurnRequest {
                cwd: "/work",
                prompt: "cancel me",
                idempotency_key: None,
            },
            &AcpTurnConfig::default(),
            Some(rx),
        )
        .await
        .unwrap_err();

        let cancel = agent.await.unwrap();
        assert!(matches!(err, AcpRunnerError::Cancelled));
        assert_eq!(cancel["method"], "session/cancel");
        assert_eq!(cancel["params"]["sessionId"], "s-shut");
    }

    #[tokio::test]
    async fn init_timeout_and_unsupported_version_and_nul_prompt() {
        let (client_io, _agent_io) = duplex(1024);
        let (client_r, mut client_w) = tokio::io::split(client_io);
        let mut client_r = BufReader::new(client_r);
        let cfg = AcpTurnConfig {
            init_timeout: Duration::from_millis(40),
            turn_timeout: Duration::from_secs(1),
            cancel_grace: Duration::from_millis(50),
        };
        let err = run_acp_turn_on_streams(
            &mut client_r,
            &mut client_w,
            AcpTurnRequest {
                cwd: "/work",
                prompt: "hi",
                idempotency_key: None,
            },
            &cfg,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            AcpRunnerError::Timeout {
                phase: "initialize"
            }
        ));

        let (client_io, agent_io) = duplex(4096);
        let (client_r, mut client_w) = tokio::io::split(client_io);
        let (agent_r, mut agent_w) = tokio::io::split(agent_io);
        let mut client_r = BufReader::new(client_r);
        let mut agent_r = BufReader::new(agent_r);
        let agent = tokio::spawn(async move {
            let init = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": init["id"], "result": { "protocolVersion": 99 } }),
            )
            .await
            .unwrap();
        });
        let err = run_acp_turn_on_streams(
            &mut client_r,
            &mut client_w,
            AcpTurnRequest {
                cwd: "/work",
                prompt: "hi",
                idempotency_key: None,
            },
            &AcpTurnConfig::default(),
            None,
        )
        .await
        .unwrap_err();
        agent.await.unwrap();
        assert!(matches!(err, AcpRunnerError::UnsupportedProtocolVersion));

        let (client_io, _agent_io) = duplex(1024);
        let (client_r, mut client_w) = tokio::io::split(client_io);
        let mut client_r = BufReader::new(client_r);
        let err = run_acp_turn_on_streams(
            &mut client_r,
            &mut client_w,
            AcpTurnRequest {
                cwd: "/work",
                prompt: "bad\0prompt",
                idempotency_key: None,
            },
            &AcpTurnConfig::default(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AcpRunnerError::InvalidPrompt(_)));
    }

    #[tokio::test]
    async fn unsupported_agent_request_gets_method_not_found() {
        let (client_io, agent_io) = duplex(16 * 1024);
        let (client_r, mut client_w) = tokio::io::split(client_io);
        let (agent_r, mut agent_w) = tokio::io::split(agent_io);
        let mut client_r = BufReader::new(client_r);
        let mut agent_r = BufReader::new(agent_r);

        let agent = tokio::spawn(async move {
            let init = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": init["id"], "result": { "protocolVersion": 1 } }),
            )
            .await
            .unwrap();

            let new_sess = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": new_sess["id"], "result": { "sessionId": "s-req" } }),
            )
            .await
            .unwrap();

            let prompt = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 55,
                    "method": "fs/read_text_file",
                    "params": { "path": "/etc/passwd" }
                }),
            )
            .await
            .unwrap();
            let err_resp = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(err_resp["id"], 55);
            assert_eq!(err_resp["error"]["code"], -32601);

            write_frame(
                &mut agent_w,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": { "update": { "sessionUpdate": "agent_message_chunk", "content": { "type": "text", "text": "ok" } } }
                }),
            )
            .await
            .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": prompt["id"], "result": { "stopReason": "end_turn" } }),
            )
            .await
            .unwrap();
        });

        let out = run_acp_turn_on_streams(
            &mut client_r,
            &mut client_w,
            AcpTurnRequest {
                cwd: "/work",
                prompt: "hello",
                idempotency_key: None,
            },
            &AcpTurnConfig::default(),
            None,
        )
        .await
        .unwrap();

        agent.await.unwrap();
        assert_eq!(out.reply, "ok");
    }

    #[tokio::test]
    async fn non_reading_peer_times_out_on_prompt_and_cancel_writes() {
        let (client_io, agent_io) = duplex(256);
        let (client_r, mut client_w) = tokio::io::split(client_io);
        let (agent_r, mut agent_w) = tokio::io::split(agent_io);
        let mut client_r = BufReader::new(client_r);
        let mut agent_r = BufReader::new(agent_r);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let agent = tokio::spawn(async move {
            let init = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": init["id"], "result": { "protocolVersion": 1 } }),
            )
            .await
            .unwrap();

            let new_sess = read_frame(&mut agent_r, MAX_ACP_LINE_BYTES)
                .await
                .unwrap()
                .unwrap();
            write_frame(
                &mut agent_w,
                &json!({ "jsonrpc": "2.0", "id": new_sess["id"], "result": { "sessionId": "s-stall" } }),
            )
            .await
            .unwrap();

            // Hold both halves open without reading so prompt & cancel writes fill the buffer.
            let _ = stop_rx.await;
            drop((agent_r, agent_w));
        });

        let cfg = AcpTurnConfig {
            init_timeout: Duration::from_secs(2),
            turn_timeout: Duration::from_millis(80),
            cancel_grace: Duration::from_millis(80),
        };
        let large_prompt = "x".repeat(2048);
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            run_acp_turn_on_streams(
                &mut client_r,
                &mut client_w,
                AcpTurnRequest {
                    cwd: "/work",
                    prompt: &large_prompt,
                    idempotency_key: None,
                },
                &cfg,
                None,
            ),
        )
        .await
        .expect("turn must not hang when peer stops reading")
        .unwrap_err();

        let _ = stop_tx.send(());
        agent.await.unwrap();
        assert!(matches!(
            err,
            AcpRunnerError::Timeout {
                phase: "session/prompt"
            }
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn process_group_guard_kills_descendants_when_leader_exits_first() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 30 & echo $!; exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .process_group(0);

        let mut child = cmd.spawn().unwrap();
        let guard = ProcessGroupGuard::of(&child);
        let stdout = child.stdout.take().unwrap();
        let mut lines = BufReader::new(stdout).lines();
        let descendant_pid: libc::pid_t =
            lines.next_line().await.unwrap().unwrap().parse().unwrap();

        guard
            .shutdown_and_reap(&mut child, Duration::from_secs(2))
            .await;

        // `sleep 30` inherits stdout, so EOF proves the kernel terminated it even if it is
        // briefly still a zombie waiting to be reaped.
        let eof = tokio::time::timeout(Duration::from_secs(2), lines.next_line())
            .await
            .expect("descendant stdout pipe did not reach EOF after group teardown")
            .unwrap();
        assert!(
            eof.is_none(),
            "descendant pid {descendant_pid} kept stdout open after group teardown: {eof:?}"
        );
    }

    #[test]
    fn cross_owner_gate_always_refuses_acp_stdio() {
        let entry = crate::harness_adapter::AdapterEntry {
            label: "acp-test",
            bin: "claude",
            adapter: Some("acp-stdio"),
            allow_foreign_wake: true,
            foreign_wake_profile: x0x_api::harness::ForeignWakeProfile::TextOnly,
        };
        let auth = crate::harness_adapter::AuthorizedForeignSender::new_unchecked_for_supervisor();
        assert_eq!(
            crate::harness_adapter::cross_owner_gate(&entry, &auth),
            Err(crate::harness_adapter::CrossOwnerRefusal::UnsupportedCli)
        );
    }
}
