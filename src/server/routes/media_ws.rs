//! Shared helpers for owner-only media WebSockets (`GET /calls/:id/media` and
//! `GET /ws/webrtc`).

use super::super::api_error_with_reason;
use super::super::auth::is_allowed_loopback_origin;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

/// Refuse requests carrying any `Origin` header that is not a literal loopback IP.
pub(super) fn check_loopback_origin(headers: &HeaderMap) -> Option<Response> {
    if !headers
        .get_all(header::ORIGIN)
        .iter()
        .all(is_allowed_loopback_origin)
    {
        return Some(
            api_error_with_reason(
                StatusCode::FORBIDDEN,
                "origin is not a loopback address",
                "origin_not_allowed",
            )
            .into_response(),
        );
    }
    None
}

#[cfg(feature = "voice")]
pub(super) use voice_helpers::*;

#[cfg(feature = "voice")]
mod voice_helpers {
    use super::super::super::state::AppState;
    use super::super::super::ws::WS_UPGRADE_HANDOFF;
    use crate::calls::CallRefusal;
    use crate::identity::AgentId;
    use axum::extract::ws::{close_code, WebSocket, WebSocketUpgrade};
    use axum::response::Response;
    use std::future::Future;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::broadcast::error::RecvError;

    /// Pause after a failed link send. The link refuses sends while its lane
    /// backs off from a peer that has not attached.
    pub const SEND_RETRY_PAUSE: Duration = Duration::from_millis(500);

    /// How often a live session re-runs the media gate. Revocations also
    /// trigger it at once; the timer covers trust, ACL and expiry changes.
    pub const REGATE_INTERVAL: Duration = Duration::from_secs(1);

    /// Bound on telling the client why the session closed.
    pub const CLOSE_SEND_BOUND: Duration = Duration::from_secs(1);

    pub type Closed = (u16, &'static str);

    pub const CLIENT_GONE: Closed = (close_code::NORMAL, "client closed");
    pub const UNREADABLE: Closed = (close_code::PROTOCOL, "message is unreadable or too large");
    pub const PEER_REFUSED: Closed = (close_code::POLICY, "peer no longer permitted");
    pub const SHUTTING_DOWN: Closed = (close_code::AWAY, "daemon shutting down");
    pub const LINK_CLOSED: Closed = (close_code::ERROR, "media link closed");
    pub const NOT_BINARY: Closed = (close_code::UNSUPPORTED, "media frames must be binary");
    pub const EMPTY_FRAME: Closed = (close_code::INVALID, "media frame is empty");

    /// Resolves with the refusal reason when `peer` stops passing the media gate.
    pub async fn peer_refused(agent: &crate::Agent, peer: &AgentId) -> CallRefusal {
        let mut revocations = agent.subscribe_revocation_events();
        let mut timer = tokio::time::interval(REGATE_INTERVAL);
        let mut events_open = true;
        loop {
            tokio::select! {
                event = revocations.recv(), if events_open => {
                    events_open = !matches!(event, Err(RecvError::Closed));
                }
                _ = timer.tick() => {}
            }
            if let Err(refusal) = agent.call_media_gate(peer).await {
                return refusal;
            }
        }
    }

    /// Spawn the drained handoff task that owns `resource` until the upgraded
    /// socket arrives, `shutdown_started` fires, or [`WS_UPGRADE_HANDOFF`]
    /// elapses.
    ///
    /// Returns the socket sender on success, or `Err(resource)` when
    /// `spawn_detached` refuses the task because the daemon is shutting down.
    pub fn spawn_ws_handoff<T, F, Fut>(
        state: &Arc<AppState>,
        resource: T,
        run: F,
    ) -> Result<tokio::sync::oneshot::Sender<WebSocket>, T>
    where
        T: Send + 'static,
        F: FnOnce(Arc<AppState>, Option<WebSocket>, T) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (socket_tx, socket_rx) = tokio::sync::oneshot::channel();
        let (res_tx, res_rx) = tokio::sync::oneshot::channel::<T>();
        let session_state = Arc::clone(state);
        let _ = state.spawn_detached(async move {
            let Ok(resource) = res_rx.await else {
                return;
            };
            let socket = tokio::select! {
                biased;
                () = session_state.shutdown_started.cancelled() => None,
                res = tokio::time::timeout(WS_UPGRADE_HANDOFF, socket_rx) => match res {
                    Ok(Ok(socket)) => Some(socket),
                    _ => None,
                },
            };
            run(session_state, socket, resource).await;
        });
        res_tx.send(resource)?;
        Ok(socket_tx)
    }

    /// Hand an upgraded WebSocket to a drained task owning `resource` so axum's
    /// untracked upgrade callback never owns `AppState` or live media state.
    ///
    /// Returns `Err(resource)` when `spawn_detached` refuses the task because
    /// the daemon is shutting down. Inside the task, `run` receives `None` when
    /// shutdown or [`WS_UPGRADE_HANDOFF`] ends the wait before the socket
    /// arrives, so the caller always releases `resource`.
    pub fn handoff_ws_session<T, F, Fut>(
        state: &Arc<AppState>,
        ws: WebSocketUpgrade,
        max_frame_bytes: usize,
        resource: T,
        run: F,
    ) -> Result<Response, T>
    where
        T: Send + 'static,
        F: FnOnce(Arc<AppState>, Option<WebSocket>, T) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let socket_tx = spawn_ws_handoff(state, resource, run)?;
        Ok(ws
            .max_message_size(max_frame_bytes)
            .max_frame_size(max_frame_bytes)
            .on_upgrade(move |socket| async move {
                let _ = socket_tx.send(socket);
            }))
    }
}
