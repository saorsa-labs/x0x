//! Call lifecycle route handlers (`category: "calls"` in `src/api/mod.rs`).
//! Media is in [`super::call_media`].
//!
//! The pure state machine and the access-control gates live in
//! [`crate::calls`]; this module owns the daemon I/O: REST handlers, the
//! inbound DM listener, the missed-call sweeper, and the `call.incoming` /
//! `call.state` broadcasts on `/events` (and, via `ws.rs`, `/ws`).

use super::super::sse::SseEvent;
use super::super::state::AppState;
use super::super::{api_error, parse_agent_id_hex};
use crate::calls::{
    valid_video_codecs, CallError, CallEvent, CallFrame, CallOffer, CallRefusal, CallRegistry,
    EndReason, MediaKinds, MAX_VIDEO_CODECS, MAX_VIDEO_CODEC_LEN, NOT_VERIFIED_REASON,
};
use crate::identity::AgentId;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// How often the sweeper checks for unanswered invites.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// POST /calls request body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct CallCreateRequest {
    /// Callee agent ID as 64-character hex string.
    agent_id: String,
    /// Request video as well as audio.
    #[serde(default)]
    video: bool,
    /// Video codecs this side can use, best first.
    #[serde(default)]
    video_codecs: Vec<String>,
}

/// Optional POST /calls/:id/accept request body.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallAcceptRequest {
    /// Video codecs chosen from the caller's `video_codecs`, best first.
    #[serde(default)]
    video_codecs: Vec<String>,
}

fn parse_accept(body: &[u8]) -> Result<CallAcceptRequest, String> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(CallAcceptRequest::default());
    }
    let req: CallAcceptRequest =
        serde_json::from_slice(body).map_err(|e| format!("invalid JSON request body: {e}"))?;
    check_video_codecs(&req.video_codecs)?;
    Ok(req)
}

fn check_video_codecs(codecs: &[String]) -> Result<(), String> {
    if valid_video_codecs(codecs) {
        return Ok(());
    }
    Err(format!(
        "video_codecs must be at most {MAX_VIDEO_CODECS} names of 1 to {MAX_VIDEO_CODEC_LEN} \
         ASCII letters, digits, '.', '-' or '_'"
    ))
}

pub(super) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Broadcast call events on the daemon event channel (`/events` SSE; the
/// `/ws` sessions forward the same `call.*` events).
pub(in crate::server) fn broadcast_call_events(state: &AppState, events: Vec<CallEvent>) {
    for event in events {
        let data = serde_json::to_value(event.snapshot()).unwrap_or(serde_json::Value::Null);
        let _ = state.broadcast_tx.send(SseEvent {
            event_type: event.event_type().to_string(),
            data,
        });
    }
}

/// Send one lifecycle frame to `peer` over the voice DM channel.
async fn send_frame(state: &AppState, peer: &AgentId, frame: &CallFrame) -> Result<(), String> {
    let payload = frame.encode().map_err(|e| e.to_string())?;
    state
        .agent
        .send_direct(peer, payload)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Upper bound on detached call-frame sends in flight. The listener and
/// sweeper emit at most one frame per call event, so legitimate call-frame
/// load is single digits per second. `send_frame` uses
/// `DmSendConfig::default()`, whose full send budget is 54.75 s (pinned by
/// `ordinary_send_budget_of_the_default_config_counts_the_raw_ack` in
/// `dm_evidence.rs`), so on silent peers the cap drains at ~4.7 frames/s.
/// That is ample for legitimate load while it caps what a remote invite
/// flood can pin.
const MAX_INFLIGHT_CALL_FRAME_SENDS: usize = 256;

static CALL_FRAME_SEND_SLOTS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_INFLIGHT_CALL_FRAME_SENDS);

/// Send one frame from a background loop without awaiting it there. Since
/// #2187 a default send can wait on a raw receive-pipeline ACK (16.25 s at
/// worst per raw stage), so an inline await would let one silent contact
/// stall the call listener or sweeper for every other call. The result is
/// only logged, as before.
fn spawn_frame_send(state: &Arc<AppState>, peer: AgentId, frame: CallFrame, failure: &'static str) {
    let Ok(slot) = CALL_FRAME_SEND_SLOTS.try_acquire() else {
        tracing::debug!(
            target: "x0x::calls",
            peer = %hex::encode(peer.as_bytes()),
            cap = MAX_INFLIGHT_CALL_FRAME_SENDS,
            "{failure}: frame shed, in-flight send cap reached"
        );
        return;
    };
    let task_state = Arc::clone(state);
    let spawned = state.spawn_detached(async move {
        // Released when the task ends, or when a shutdown-refused future is dropped unstarted.
        let _slot = slot;
        if let Err(e) = send_frame(&task_state, &peer, &frame).await {
            tracing::debug!(target: "x0x::calls", error = %e, "{failure}");
        }
    });
    if !spawned {
        tracing::debug!(
            target: "x0x::calls",
            peer = %hex::encode(peer.as_bytes()),
            "{failure}: daemon shutting down, send not started"
        );
    }
}

pub(super) fn refusal_response(refusal: CallRefusal) -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "ok": false,
            "error": "callee does not pass the trust / connect-ACL gates",
            "reason": refusal,
        })),
    )
        .into_response()
}

pub(super) fn call_error_response(err: &CallError) -> axum::response::Response {
    let status = match err {
        CallError::NotFound => StatusCode::NOT_FOUND,
        CallError::InvalidState(_) => StatusCode::CONFLICT,
        CallError::TooManyCalls => StatusCode::TOO_MANY_REQUESTS,
    };
    api_error(status, err.to_string()).into_response()
}

fn call_response(status: StatusCode, call: serde_json::Value) -> axum::response::Response {
    (
        status,
        Json(serde_json::json!({ "ok": true, "call": call })),
    )
        .into_response()
}

/// POST /calls — ring an agent (audio, optionally video).
pub(in crate::server) async fn call_create(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CallCreateRequest>,
) -> axum::response::Response {
    let callee = match parse_agent_id_hex(&req.agent_id) {
        Ok(id) => id,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e).into_response(),
    };
    if let Err(e) = check_video_codecs(&req.video_codecs) {
        return api_error(StatusCode::BAD_REQUEST, e).into_response();
    }
    if let Err(refusal) = state.agent.call_gate_outbound(&callee).await {
        return refusal_response(refusal);
    }
    let offer = CallOffer {
        media: MediaKinds {
            audio: true,
            video: req.video,
        },
        video_codecs: &req.video_codecs,
    };
    let started = state
        .calls
        .lock()
        .await
        .start_outgoing(callee, offer, now_ms());
    let (invite, events) = match started {
        Ok(v) => v,
        Err(e) => return call_error_response(&e),
    };
    broadcast_call_events(&state, events);
    let call_id = invite.call_id().to_owned();
    if let Err(e) = send_frame(&state, &callee, &invite).await {
        let events = state.calls.lock().await.fail(&call_id, now_ms());
        broadcast_call_events(&state, events);
        return api_error(
            StatusCode::BAD_GATEWAY,
            format!("invite not delivered: {e}"),
        )
        .into_response();
    }
    let snap = state.calls.lock().await.get(&call_id);
    call_response(
        StatusCode::CREATED,
        serde_json::to_value(snap).unwrap_or(serde_json::Value::Null),
    )
}

/// GET /calls — retained calls (newest first) plus gate/lifecycle counters.
pub(in crate::server) async fn call_list(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let reg = state.calls.lock().await;
    Json(serde_json::json!({
        "ok": true,
        "calls": reg.list(),
        "stats": reg.stats(),
    }))
}

/// GET /calls/:id — one call.
pub(in crate::server) async fn call_get(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    match state.calls.lock().await.get(&id) {
        Some(snap) => call_response(
            StatusCode::OK,
            serde_json::to_value(snap).unwrap_or(serde_json::Value::Null),
        ),
        None => call_error_response(&CallError::NotFound),
    }
}

/// Which local action a lifecycle route performs.
enum Action {
    /// Answer, naming the accepted video codecs.
    Accept(Vec<String>),
    Reject,
    Hangup,
}

async fn lifecycle(state: Arc<AppState>, id: String, action: Action) -> axum::response::Response {
    // Accept re-checks the caller against the gates: trust may have been
    // revoked while the call was ringing (ADR-0073 decision 4 — no bypass).
    if matches!(action, Action::Accept(_)) {
        let peer = match state.calls.lock().await.get(&id) {
            Some(snap) => snap.peer,
            None => return call_error_response(&CallError::NotFound),
        };
        let Ok(peer) = parse_agent_id_hex(&peer) else {
            return call_error_response(&CallError::NotFound);
        };
        if let Err(refusal) = state.agent.call_gate_outbound(&peer).await {
            return refusal_response(refusal);
        }
    }
    let result = {
        let mut reg = state.calls.lock().await;
        let now = now_ms();
        match &action {
            Action::Accept(video_codecs) => reg.accept(&id, video_codecs, now),
            Action::Reject => reg.reject(&id, now),
            Action::Hangup => reg.hangup(&id, now),
        }
    };
    let (peer, frame, events) = match result {
        Ok(v) => v,
        Err(e) => return call_error_response(&e),
    };
    broadcast_call_events(&state, events);
    let delivered = send_frame(&state, &peer, &frame).await;
    if let (Action::Accept(_), Err(e)) = (&action, &delivered) {
        let events = state.calls.lock().await.fail(&id, now_ms());
        broadcast_call_events(&state, events);
        return api_error(
            StatusCode::BAD_GATEWAY,
            format!("accept not delivered: {e}"),
        )
        .into_response();
    }
    // Reject/hangup are final locally whether or not the peer hears it;
    // the peer's own timeout or next frame reconciles.
    let snap = state.calls.lock().await.get(&id);
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "call": snap,
            "delivered": delivered.is_ok(),
        })),
    )
        .into_response()
}

/// POST /calls/:id/accept — answer a ringing incoming call.
pub(in crate::server) async fn call_accept(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    match parse_accept(&body) {
        Ok(req) => lifecycle(state, id, Action::Accept(req.video_codecs)).await,
        Err(e) => api_error(StatusCode::BAD_REQUEST, e).into_response(),
    }
}

/// POST /calls/:id/reject — decline a ringing incoming call.
pub(in crate::server) async fn call_reject(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    lifecycle(state, id, Action::Reject).await
}

/// POST /calls/:id/hangup — end (or cancel) a call.
pub(in crate::server) async fn call_hangup(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    lifecycle(state, id, Action::Hangup).await
}

/// Minimum spacing of `not_verified` notices to one trusted caller. The
/// caller's id can be false, so a flood must not fill
/// [`MAX_INFLIGHT_CALL_FRAME_SENDS`].
const UNVERIFIED_NOTICE_INTERVAL_MS: u64 = 1_000;

/// Minimum spacing of identity announcements caused by `not_verified`
/// notices, since each one goes to the whole network.
const UNVERIFIED_REANNOUNCE_INTERVAL_MS: u64 = 30_000;

/// Whether a `not_verified` notice to `caller` is due. The listener records
/// the notice in `sent` only after the trust check, so that strangers can
/// neither grow the map nor use up a trusted caller's notice.
fn admit_unverified_notice(
    sent: &mut HashMap<AgentId, u64>,
    caller: &AgentId,
    now_ms: u64,
) -> bool {
    sent.retain(|_, at| now_ms.saturating_sub(*at) < UNVERIFIED_NOTICE_INTERVAL_MS);
    !sent.contains_key(caller)
}

/// Announce our identity after a peer could not verify us, so that a retry
/// can ring (#2913). Unlike `POST /announce {}`, this keeps the user
/// identity of an owner who consented to be named.
fn spawn_reannounce(state: &Arc<AppState>) {
    let task_state = Arc::clone(state);
    let _ = state.spawn_detached(async move {
        if let Err(e) = task_state.agent.reannounce_identity_lightweight().await {
            tracing::debug!(target: "x0x::calls", error = %e, "identity announcement failed");
        }
    });
}

/// Background task: consume `x0x_call_*` frames from the DM channel.
///
/// Invites and accepts are gated with [`crate::Agent::call_gate_inbound`]
/// before [`CallRegistry::on_invite`] / `on_remote_frame` see them; a
/// refused invite never rings. Reject/hangup only ever END a call the
/// same peer is already party to, so they are not gated (a peer revoked
/// mid-call can still hang up).
pub(in crate::server) async fn run_call_listener(state: Arc<AppState>) {
    let mut rx = state.agent.subscribe_direct();
    let mut notices = HashMap::new();
    let mut reannounced_at: Option<u64> = None;
    loop {
        let msg = tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => break,
            msg = rx.recv() => msg,
        };
        let Some(msg) = msg else { break };
        let Some(frame) = CallFrame::decode(&msg.payload) else {
            continue;
        };
        let gated = matches!(frame, CallFrame::Invite { .. } | CallFrame::Accept { .. });
        let gate = if gated {
            state
                .agent
                .call_gate_inbound(&msg.sender, &msg.machine_id, msg.verified)
                .await
        } else {
            Ok(())
        };
        let now = now_ms();
        let (events, reply) = match &frame {
            CallFrame::Invite {
                call_id,
                media,
                video_codecs,
            } => {
                if let Err(refusal) = gate {
                    tracing::debug!(
                        target: "x0x::calls",
                        caller = %hex::encode(msg.sender.as_bytes()),
                        reason = ?refusal,
                        "call invite refused at gate (did not ring)"
                    );
                }
                let offer = CallOffer {
                    media: *media,
                    video_codecs,
                };
                let (events, known) = {
                    let mut calls = state.calls.lock().await;
                    let events = calls.on_invite(msg.sender, gate, call_id, offer, now);
                    (events, calls.get(call_id).is_some())
                };
                // An invite can arrive on two paths. An unverified copy must
                // not end the call that a verified copy started.
                let notify = !known
                    && gate == Err(CallRefusal::NotVerified)
                    && admit_unverified_notice(&mut notices, &msg.sender, now)
                    && crate::Agent::may_notify_unverified_caller(
                        state.agent.contacts(),
                        &state.agent.revocation_set(),
                        &msg.sender,
                        &msg.machine_id,
                    )
                    .await;
                if notify {
                    notices.insert(msg.sender, now);
                }
                let reply = notify.then(|| CallFrame::Hangup {
                    call_id: call_id.clone(),
                    media: *media,
                    reason: Some(NOT_VERIFIED_REASON.to_owned()),
                });
                (events, reply)
            }
            _ if gate.is_err() => continue,
            other => {
                let out = state
                    .calls
                    .lock()
                    .await
                    .on_remote_frame(msg.sender, other, now);
                (out.events, out.reply)
            }
        };
        let unverified = events
            .iter()
            .any(|event| event.snapshot().reason == Some(EndReason::NotVerified));
        if unverified
            && reannounced_at
                .is_none_or(|at| now.saturating_sub(at) >= UNVERIFIED_REANNOUNCE_INTERVAL_MS)
        {
            reannounced_at = Some(now);
            spawn_reannounce(&state);
        }
        broadcast_call_events(&state, events);
        if let Some(reply) = reply {
            spawn_frame_send(&state, msg.sender, reply, "call reply not delivered");
        }
    }
}

/// Background task: end unanswered invites as `missed` after 30 s and
/// tell the callee of our own unanswered invites to stop ringing.
pub(in crate::server) async fn run_call_sweeper(state: Arc<AppState>) {
    let mut interval = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => break,
            _ = interval.tick() => {}
        }
        let (events, frames) = state.calls.lock().await.expire(now_ms());
        broadcast_call_events(&state, events);
        for (peer, frame) in frames {
            spawn_frame_send(&state, peer, frame, "missed-call hangup not delivered");
        }
    }
}

/// A fresh registry for [`AppState`].
pub(in crate::server) fn new_registry() -> tokio::sync::Mutex<CallRegistry> {
    tokio::sync::Mutex::new(CallRegistry::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    // WHY: `POST /calls` is a public REST contract (ADR-0073 §3):
    // `agent_id` required, `video` optional (default false), unknown
    // fields rejected rather than silently ignored.
    #[test]
    fn create_request_json_shape() {
        let req: CallCreateRequest =
            serde_json::from_str(&format!(r#"{{"agent_id":"{}"}}"#, "ab".repeat(32)))
                .expect("minimal body");
        assert!(!req.video);
        let req: CallCreateRequest = serde_json::from_str(&format!(
            r#"{{"agent_id":"{}","video":true}}"#,
            "ab".repeat(32)
        ))
        .expect("video body");
        assert!(req.video);
        assert!(serde_json::from_str::<CallCreateRequest>(r#"{"video":true}"#).is_err());
        assert!(serde_json::from_str::<CallCreateRequest>(&format!(
            r#"{{"agent_id":"{}","media":"x"}}"#,
            "ab".repeat(32)
        ))
        .is_err());
    }

    #[test]
    fn accept_body_is_optional_and_checked() {
        for empty in ["", " \n", "{}"] {
            let req = parse_accept(empty.as_bytes()).expect("no codecs");
            assert!(req.video_codecs.is_empty());
        }
        let req = parse_accept(br#"{"video_codecs":["vp8","av1"]}"#).expect("codecs");
        assert_eq!(req.video_codecs, ["vp8", "av1"]);
        for bad in [
            r#"{"video_codecs":[""]}"#,
            r#"{"video_codecs":["<vp8>"]}"#,
            r#"{"video_codecs":"vp8"}"#,
            r#"{"codecs":["vp8"]}"#,
            "not json",
        ] {
            assert!(parse_accept(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    // WHY: a refused outbound call tells the caller which gate refused it
    // with a stable machine-readable `reason`.
    #[tokio::test]
    async fn refusal_response_shape() {
        let resp = refusal_response(CallRefusal::Untrusted);
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(resp.into_body(), 4096)
            .await
            .expect("body");
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(v["ok"], false);
        assert_eq!(v["reason"], "untrusted");
        assert!(v["error"].is_string());
    }

    #[test]
    fn call_errors_map_to_statuses() {
        assert_eq!(
            call_error_response(&CallError::NotFound).status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call_error_response(&CallError::InvalidState(crate::calls::CallState::Ended)).status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            call_error_response(&CallError::TooManyCalls).status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    fn test_frame() -> CallFrame {
        CallFrame::Invite {
            call_id: "ab".repeat(16),
            media: MediaKinds {
                audio: true,
                video: false,
            },
            video_codecs: Vec::new(),
        }
    }

    fn detached_task_count(state: &AppState) -> Option<usize> {
        state
            .detached_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(Vec::len)
    }

    // WHY: a flood under one trusted id must not take every send slot, and
    // one caller's notice must not silence another's.
    #[test]
    fn unverified_notice_is_limited_per_caller() {
        let (a, b) = (AgentId([1; 32]), AgentId([2; 32]));
        let mut sent = HashMap::new();
        assert!(admit_unverified_notice(&mut sent, &a, 10_000));
        assert!(sent.is_empty(), "the check alone must not record a notice");
        sent.insert(a, 10_000);
        assert!(!admit_unverified_notice(&mut sent, &a, 10_999));
        assert!(admit_unverified_notice(&mut sent, &b, 10_999));
        assert!(admit_unverified_notice(&mut sent, &a, 11_000));
    }

    // WHY: at the in-flight cap a frame is shed without a task, and the
    // shed path takes no permit, so the cap recovers once sends finish.
    #[tokio::test]
    async fn frame_send_is_shed_at_cap_without_leaking_a_permit() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let snapshot = CALL_FRAME_SEND_SLOTS.available_permits();
        let held = CALL_FRAME_SEND_SLOTS
            .try_acquire_many(u32::try_from(snapshot).expect("permit count fits u32"))
            .expect("acquire every free permit");
        assert_eq!(CALL_FRAME_SEND_SLOTS.available_permits(), 0);
        let tasks_before = detached_task_count(&state);

        spawn_frame_send(&state, AgentId([7; 32]), test_frame(), "test send");

        assert_eq!(CALL_FRAME_SEND_SLOTS.available_permits(), 0);
        assert_eq!(
            detached_task_count(&state),
            tasks_before,
            "a shed frame must not spawn a send task"
        );
        drop(held);
        assert_eq!(CALL_FRAME_SEND_SLOTS.available_permits(), snapshot);
    }

    // WHY: when shutdown has closed detached-task admission the future is
    // dropped unstarted; the permit it owns must go back to the pool.
    #[tokio::test]
    async fn shutdown_refused_frame_send_returns_its_permit() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let running = state
            .detached_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("admission starts open");
        assert!(running.is_empty());
        assert!(state.detached_admission_closed());
        let snapshot = CALL_FRAME_SEND_SLOTS.available_permits();

        spawn_frame_send(&state, AgentId([7; 32]), test_frame(), "test send");

        assert_eq!(CALL_FRAME_SEND_SLOTS.available_permits(), snapshot);
    }
}
