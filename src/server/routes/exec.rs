//! Route handlers (`category: "exec"` in `src/api/mod.rs`).
//!
//! Extracted verbatim from `src/server/mod.rs` as part of the #125 / WS1.4
//! server decomposition. The router registrations stay in the parent module.

use super::super::sse::SseEvent;
use super::super::state::AppState;
use super::super::{api_error, bad_request, parse_agent_id_hex};
use crate as x0x;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Deserialize;
use std::sync::Arc;
use x0x::exec::service::ExecServiceError;
use x0x::exec::{ExecJob, ExecJobState, ExecRunResult, ExecStartError};

/// Pushed to the durable owner when a request started with `async` ends.
pub(in crate::server) const EXEC_COMPLETED_EVENT: &str = "exec.completed";
/// `resync` stream name for [`EXEC_COMPLETED_EVENT`].
pub(in crate::server) const EXEC_RESYNC_STREAM: &str = "exec";

/// POST /exec/run request body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct ExecRunRequest {
    /// Target agent ID as 64-character hex string.
    agent_id: String,
    /// Exact argv vector. Never interpreted by a shell.
    argv: Vec<String>,
    /// Optional base64 stdin payload.
    #[serde(default)]
    stdin_b64: Option<String>,
    /// Optional timeout in milliseconds. Remote ACL caps apply.
    #[serde(default)]
    timeout_ms: Option<u32>,
    /// Requester-controlled CWD is rejected in v1 unless future ACL support is added.
    #[serde(default)]
    cwd: Option<String>,
    /// Return the request id at once and run detached from this connection.
    #[serde(default)]
    r#async: bool,
}

/// POST /exec/cancel request body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct ExecCancelRequest {
    /// Request ID as 32 hex chars.
    request_id: String,
    /// Optional target agent ID. If omitted, the local pending-session table is used.
    #[serde(default)]
    agent_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Exec handlers
// ---------------------------------------------------------------------------

/// POST /exec/run — run a strictly allowlisted command on a remote daemon.
pub(in crate::server) async fn exec_run(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    Json(req): Json<ExecRunRequest>,
) -> axum::response::Response {
    // Issue #446: initiating remote command execution is an owner act —
    // remote ACLs bound the blast radius, but the initiating authority
    // is local. Session bearers are read-only principals (ADR-0039).
    if !actor.is_durable_owner() {
        return durable_owner_required();
    }
    let agent_id = match parse_agent_id_hex(&req.agent_id) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response();
        }
    };
    if req.argv.is_empty() {
        return bad_request("argv must not be empty").into_response();
    }
    let stdin = match req.stdin_b64.as_deref() {
        Some(encoded) => match BASE64.decode(encoded) {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                return bad_request(format!("invalid stdin_b64: {e}")).into_response();
            }
        },
        None => None,
    };
    let options = x0x::exec::ExecRunOptions {
        argv: req.argv,
        stdin,
        timeout_ms: req.timeout_ms,
        cwd: req.cwd,
    };
    if req.r#async {
        return start_detached(&state, agent_id, options);
    }
    match state.exec_service.run_remote(agent_id, options).await {
        Ok(result) => (StatusCode::OK, Json(run_result_json(&result))).into_response(),
        Err(e) => {
            let status = match e {
                ExecServiceError::Protocol(_) => StatusCode::BAD_REQUEST,
                ExecServiceError::Timeout => StatusCode::GATEWAY_TIMEOUT,
                ExecServiceError::ResponseChannelClosed => StatusCode::BAD_GATEWAY,
                ExecServiceError::Transport(_) | ExecServiceError::Denied(_) => {
                    StatusCode::BAD_GATEWAY
                }
            };
            (
                status,
                Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response()
        }
    }
}

fn durable_owner_required() -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "ok": false,
            "error": "remote exec requires the durable API token (not a session token)"
        })),
    )
        .into_response()
}

fn start_detached(
    state: &AppState,
    agent_id: x0x::identity::AgentId,
    options: x0x::exec::ExecRunOptions,
) -> axum::response::Response {
    let broadcast_tx = state.broadcast_tx.clone();
    let started = state
        .exec_service
        .start_remote(agent_id, options, move |job| {
            if let Some(event) = completed_event(&job) {
                let _ = broadcast_tx.send(event);
            }
        });
    match started {
        Ok(request_id) => {
            let request_id = request_id.to_hex();
            let result_path = format!("/exec/run/{request_id}");
            (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({
                    "ok": true,
                    "request_id": request_id,
                    "state": "running",
                    "result_path": result_path,
                })),
            )
                .into_response()
        }
        Err(e) => {
            let status = match e {
                ExecStartError::EmptyArgv => StatusCode::BAD_REQUEST,
                ExecStartError::TooManyRunning => StatusCode::TOO_MANY_REQUESTS,
                ExecStartError::ShuttingDown => StatusCode::SERVICE_UNAVAILABLE,
            };
            api_error(status, e.to_string()).into_response()
        }
    }
}

fn run_result_json(result: &ExecRunResult) -> serde_json::Value {
    let denial_reason = result.denial_reason.map(|r| r.as_str());
    let warnings: Vec<&'static str> = result.warnings.iter().map(|w| w.as_str()).collect();
    serde_json::json!({
        "ok": true,
        "request_id": result.request_id.to_hex(),
        "code": result.code,
        "signal": result.signal,
        "duration_ms": result.duration_ms,
        "stdout_b64": BASE64.encode(&result.stdout),
        "stderr_b64": BASE64.encode(&result.stderr),
        "stdout_bytes_total": result.stdout_bytes_total,
        "stderr_bytes_total": result.stderr_bytes_total,
        "truncated": result.truncated,
        "denial_reason": denial_reason,
        "warnings": warnings,
    })
}

fn error_kind(error: &ExecServiceError) -> &'static str {
    match error {
        ExecServiceError::Protocol(_) => "protocol",
        ExecServiceError::Transport(_) => "transport",
        ExecServiceError::Timeout => "timeout",
        ExecServiceError::Denied(_) => "denied",
        ExecServiceError::ResponseChannelClosed => "response_channel_closed",
    }
}

fn elapsed_ms(job: &ExecJob) -> u64 {
    u64::try_from(job.elapsed.as_millis()).unwrap_or(u64::MAX)
}

/// The push for a finished job. It never carries argv, output or error text.
fn completed_event(job: &ExecJob) -> Option<SseEvent> {
    let ExecJobState::Finished(result) = &job.state else {
        return None;
    };
    let mut data = match result.as_ref() {
        Ok(result) => serde_json::json!({
            "state": "completed",
            "code": result.code,
            "signal": result.signal,
            "duration_ms": result.duration_ms,
            "truncated": result.truncated,
            "denial_reason": result.denial_reason.map(|r| r.as_str()),
            "error_kind": null,
        }),
        Err(e) => serde_json::json!({
            "state": "failed",
            "code": null,
            "signal": null,
            "duration_ms": elapsed_ms(job),
            "truncated": false,
            "denial_reason": null,
            "error_kind": error_kind(e),
        }),
    };
    data["request_id"] = job.request_id.to_hex().into();
    data["agent_id"] = hex::encode(job.target.as_bytes()).into();
    Some(SseEvent {
        event_type: EXEC_COMPLETED_EVENT.to_string(),
        data,
    })
}

/// GET /exec/run/:request_id — state and result of a request started with `async`.
pub(in crate::server) async fn exec_result(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    axum::extract::Path(request_id): axum::extract::Path<String>,
) -> axum::response::Response {
    if !actor.is_durable_owner() {
        return durable_owner_required();
    }
    let request_id = match x0x::exec::ExecRequestId::from_hex(&request_id) {
        Ok(id) => id,
        Err(e) => return bad_request(e.to_string()).into_response(),
    };
    let Some(job) = state.exec_service.job(request_id) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "exec request not found, or its result has expired",
        )
        .into_response();
    };
    let mut body = match &job.state {
        ExecJobState::Running => serde_json::json!({
            "ok": true,
            "request_id": request_id.to_hex(),
            "state": "running",
            "age_ms": elapsed_ms(&job),
        }),
        ExecJobState::Finished(result) => match result.as_ref() {
            Ok(result) => {
                let mut body = run_result_json(result);
                body["state"] = "completed".into();
                body
            }
            Err(e) => serde_json::json!({
                "ok": true,
                "request_id": request_id.to_hex(),
                "state": "failed",
                "duration_ms": elapsed_ms(&job),
                "error_kind": error_kind(e),
                "error": e.to_string(),
            }),
        },
    };
    body["agent_id"] = hex::encode(job.target.as_bytes()).into();
    (StatusCode::OK, Json(body)).into_response()
}

/// POST /exec/cancel — cancel an in-flight exec request originated by this daemon.
pub(in crate::server) async fn exec_cancel(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    Json(req): Json<ExecCancelRequest>,
) -> axum::response::Response {
    // Issue #446: same durable-owner fence as /exec/run — cancelling is
    // authority over an in-flight owner-initiated act.
    if !actor.is_durable_owner() {
        return durable_owner_required();
    }
    let request_id = match x0x::exec::ExecRequestId::from_hex(&req.request_id) {
        Ok(id) => id,
        Err(e) => {
            return bad_request(e.to_string()).into_response();
        }
    };
    let target = match req.agent_id.as_deref() {
        Some(agent_hex) => match parse_agent_id_hex(agent_hex) {
            Ok(id) => Some(id),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": e })),
                )
                    .into_response();
            }
        },
        None => None,
    };
    match state.exec_service.cancel_remote(request_id, target).await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response(),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
    }
}

/// GET /exec/sessions — list local pending client sessions and remote active sessions.
pub(in crate::server) async fn exec_sessions(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    Json(state.exec_service.sessions_snapshot().await)
}

/// GET /diagnostics/exec — exec counters, active sessions, and safe ACL summary.
pub(in crate::server) async fn exec_diagnostics(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    Json(state.exec_service.diagnostics_snapshot().await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::sse::tests::{isolated_test_state, read_sse_until};
    use axum::routing::{get, post};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    use x0x::exec::{DenialReason, ExecFrame, ExecRequestId};

    const DURABLE: &str = "test-token";
    const SECRET: &[u8] = b"secret-output";

    struct Server {
        state: Arc<AppState>,
        base: String,
        http: reqwest::Client,
        _dir: tempfile::TempDir,
    }

    async fn server() -> Server {
        let (state, dir) = isolated_test_state().await;
        let app = axum::Router::new()
            .route("/exec/run", post(exec_run))
            .route("/exec/run/:request_id", get(exec_result))
            .route("/events", get(crate::server::sse::events_sse))
            .route("/ws", get(crate::server::ws::ws_handler))
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                crate::server::auth::auth_middleware,
            ))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let base = listener.local_addr().expect("addr").to_string();
        tokio::spawn(async move { axum::serve(listener, app).await });
        Server {
            state,
            base,
            http: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("client"),
            _dir: dir,
        }
    }

    impl Server {
        fn run_body(&self) -> serde_json::Value {
            serde_json::json!({
                "agent_id": hex::encode(self.state.agent.agent_id().as_bytes()),
                "argv": ["secret-argv"],
                "async": true,
            })
        }

        async fn start(&self) -> ExecRequestId {
            let resp = self
                .http
                .post(format!("http://{}/exec/run", self.base))
                .bearer_auth(DURABLE)
                .json(&self.run_body())
                .send()
                .await
                .expect("POST");
            assert_eq!(resp.status(), 202);
            let body: serde_json::Value = resp.json().await.expect("json");
            let id = body["request_id"].as_str().expect("request_id");
            assert_eq!(body["state"], "running");
            assert_eq!(body["result_path"], format!("/exec/run/{id}"));
            ExecRequestId::from_hex(id).expect("hex")
        }

        async fn result(&self, id: &str, bearer: &str) -> (u16, serde_json::Value) {
            let resp = self
                .http
                .get(format!("http://{}/exec/run/{id}", self.base))
                .bearer_auth(bearer)
                .send()
                .await
                .expect("GET");
            let status = resp.status().as_u16();
            (status, resp.json().await.expect("json"))
        }

        async fn finish(&self, request_id: ExecRequestId, denial_reason: Option<DenialReason>) {
            let exec = &self.state.exec_service;
            exec.deliver_frame_for_testing(
                request_id,
                ExecFrame::Stdout {
                    request_id,
                    seq: 0,
                    data: SECRET.to_vec(),
                },
            )
            .await;
            exec.deliver_frame_for_testing(
                request_id,
                ExecFrame::Exit {
                    request_id,
                    code: denial_reason.is_none().then_some(3),
                    signal: None,
                    duration_ms: 41,
                    stdout_bytes_total: SECRET.len() as u64,
                    stderr_bytes_total: 0,
                    truncated: false,
                    denial_reason,
                },
            )
            .await;
        }
    }

    async fn next_completed(
        rx: &mut tokio::sync::broadcast::Receiver<SseEvent>,
    ) -> serde_json::Value {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let event = rx.recv().await.expect("broadcast");
                if event.event_type == EXEC_COMPLETED_EVENT {
                    return event.data;
                }
            }
        })
        .await
        .expect("exec.completed")
    }

    #[tokio::test]
    async fn async_run_survives_client_disconnect_and_pushes_completion() {
        let server = server().await;
        let mut rx = server.state.broadcast_tx.subscribe();

        let body = server.run_body().to_string();
        let mut socket = tokio::net::TcpStream::connect(&server.base)
            .await
            .expect("connect");
        let request = format!(
            "POST /exec/run HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {DURABLE}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(request.as_bytes()).await.expect("write");
        let mut response = String::new();
        while !response.contains("\"state\":\"running\"") {
            let mut chunk = [0; 1024];
            let n = socket.read(&mut chunk).await.expect("read");
            assert_ne!(n, 0, "closed early: {response}");
            response.push_str(&String::from_utf8_lossy(&chunk[..n]));
        }
        assert!(response.starts_with("HTTP/1.1 202"), "{response}");
        drop(socket);

        let id = response
            .split("\"request_id\":\"")
            .nth(1)
            .and_then(|rest| rest.get(..32))
            .expect("request_id");
        let request_id = ExecRequestId::from_hex(id).expect("hex");
        let (status, running) = server.result(id, DURABLE).await;
        assert_eq!((status, &running["state"]), (200, &"running".into()));

        server.finish(request_id, None).await;
        let event = next_completed(&mut rx).await;
        assert_eq!(
            event,
            serde_json::json!({
                "request_id": id,
                "agent_id": hex::encode(server.state.agent.agent_id().as_bytes()),
                "state": "completed",
                "code": 3,
                "signal": null,
                "duration_ms": 41,
                "truncated": false,
                "denial_reason": null,
                "error_kind": null,
            }),
            "the push is metadata only"
        );

        let (status, done) = server.result(id, DURABLE).await;
        assert_eq!(status, 200);
        assert_eq!(done["state"], "completed");
        assert_eq!(done["code"], 3);
        assert_eq!(done["stdout_b64"], BASE64.encode(SECRET));
    }

    #[tokio::test]
    async fn completion_reaches_the_durable_owner_only() {
        let server = server().await;
        let session = server.state.sessions.issue();
        let mut durable_sse = open_events(&server, DURABLE).await;
        let mut session_sse = open_events(&server, &session).await;
        let mut durable_ws = open_ws(&server, DURABLE).await;
        let mut session_ws = open_ws(&server, &session).await;

        let mut rx = server.state.broadcast_tx.subscribe();
        let request_id = server.start().await;
        server
            .finish(request_id, Some(DenialReason::ArgvNotAllowed))
            .await;
        let event = next_completed(&mut rx).await;
        assert_eq!(event["denial_reason"], "argv_not_allowed");
        server
            .state
            .broadcast_tx
            .send(SseEvent {
                event_type: "status".to_string(),
                data: serde_json::json!({ "marker": "end-of-test" }),
            })
            .expect("subscribers");

        let id = request_id.to_hex();
        let durable_text = read_sse_until(&mut durable_sse, "end-of-test").await;
        assert!(durable_text.contains("event: exec.completed"));
        assert!(durable_text.contains(&id));
        let session_text = read_sse_until(&mut session_sse, "end-of-test").await;
        assert!(!session_text.contains("exec."), "{session_text}");
        let durable_text = read_ws_until(&mut durable_ws, "end-of-test").await;
        assert!(durable_text.contains("\"type\":\"exec.completed\""));
        assert!(durable_text.contains(&id));
        let session_text = read_ws_until(&mut session_ws, "end-of-test").await;
        assert!(!session_text.contains("exec."), "{session_text}");
    }

    async fn open_events(server: &Server, bearer: &str) -> axum::body::BodyDataStream {
        let resp = server
            .http
            .get(format!("http://{}/events?backfill=0", server.base))
            .bearer_auth(bearer)
            .send()
            .await
            .expect("GET /events");
        assert_eq!(resp.status(), 200);
        let mut stream = axum::body::Body::from_stream(resp.bytes_stream()).into_data_stream();
        read_sse_until(&mut stream, "event: live").await;
        stream
    }

    type Ws = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    async fn open_ws(server: &Server, bearer: &str) -> Ws {
        let mut request = format!("ws://{}/ws", server.base)
            .into_client_request()
            .expect("request");
        request.headers_mut().insert(
            "authorization",
            format!("Bearer {bearer}").parse().expect("header"),
        );
        let (mut ws, _) = tokio_tungstenite::connect_async(request)
            .await
            .expect("ws connects");
        read_ws_until(&mut ws, "\"connected\"").await;
        ws
    }

    async fn read_ws_until(ws: &mut Ws, needle: &str) -> String {
        use futures::StreamExt as _;
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut text = String::new();
            while !text.contains(needle) {
                let frame = ws.next().await.expect("open").expect("frame");
                text.push_str(&frame.to_string());
            }
            text
        })
        .await
        .expect("ws frame")
    }

    #[tokio::test]
    async fn async_run_and_result_refuse_session_tokens() {
        let server = server().await;
        let session = server.state.sessions.issue();
        let resp = server
            .http
            .post(format!("http://{}/exec/run", server.base))
            .bearer_auth(&session)
            .json(&server.run_body())
            .send()
            .await
            .expect("POST");
        assert_eq!(resp.status(), 403);

        let id = server.start().await.to_hex();
        assert_eq!(server.result(&id, &session).await.0, 403);
        assert_eq!(server.result(&id, DURABLE).await.0, 200);
        assert_eq!(server.result(&"00".repeat(16), DURABLE).await.0, 404);
        assert_eq!(server.result("not-hex", DURABLE).await.0, 400);
    }

    #[tokio::test]
    async fn a_failed_async_run_reports_its_error_kind() {
        let server = server().await;
        let mut rx = server.state.broadcast_tx.subscribe();
        let mut body = server.run_body();
        body["agent_id"] = "ab".repeat(32).into();
        let started: serde_json::Value = server
            .http
            .post(format!("http://{}/exec/run", server.base))
            .bearer_auth(DURABLE)
            .json(&body)
            .send()
            .await
            .expect("POST")
            .json()
            .await
            .expect("json");
        let event = next_completed(&mut rx).await;
        assert_eq!(event["request_id"], started["request_id"]);
        assert_eq!(event["state"], "failed");
        assert_eq!(event["error_kind"], "transport");
        assert!(event.get("error").is_none());

        let id = started["request_id"].as_str().expect("request_id");
        let (status, result) = server.result(id, DURABLE).await;
        assert_eq!(status, 200);
        assert_eq!(result["state"], "failed");
        assert!(result["error"].is_string());
    }
}
