//! `GET /ws/webrtc`: owner-only raw binary data lane (`WebRtcV1`, `StreamType::Data`).
//!
//! Carries opaque binary frames (1 byte to 1 MiB) between a local owner client
//! and one trusted remote peer without a call. This is not WebRTC signalling
//! (there is no SDP, ICE, or browser integration); `audio`, `video`, `screen`,
//! and `rtcp` remain behind `GET /calls/:id/media`.

use super::super::rider_auth::ActorContext;
use super::super::state::AppState;
use super::super::{api_error, api_error_with_reason};
use super::media_ws::check_loopback_origin;
use axum::extract::rejection::QueryRejection;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::sync::Arc;

/// Maximum concurrent `/ws/webrtc` sessions per daemon.
#[cfg_attr(not(feature = "voice"), allow(dead_code))]
pub(in crate::server) const MAX_SESSIONS: usize = 16;

/// Query parameters for `GET /ws/webrtc`.
#[derive(Debug, Deserialize)]
#[cfg_attr(not(feature = "voice"), allow(dead_code))]
pub(in crate::server) struct WsWebrtcParams {
    /// Target remote agent ID (64 hex digits).
    peer: String,
    /// Lane type; only `data` (the default) is accepted.
    #[serde(default)]
    r#type: Option<String>,
}

/// `GET /ws/webrtc` — attach to a peer's raw binary `WebRtcV1` data lane.
pub(in crate::server) async fn ws_webrtc(
    State(state): State<Arc<AppState>>,
    query: Result<Query<WsWebrtcParams>, QueryRejection>,
    Extension(actor): Extension<ActorContext>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if !actor.is_durable_owner() {
        return api_error(
            StatusCode::FORBIDDEN,
            "ws/webrtc requires the durable API token",
        )
        .into_response();
    }
    if let Some(resp) = check_loopback_origin(&headers) {
        return resp;
    }
    attach(state, query, ws).await
}

#[cfg(not(feature = "voice"))]
async fn attach(
    _state: Arc<AppState>,
    _query: Result<Query<WsWebrtcParams>, QueryRejection>,
    _ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    api_error_with_reason(
        StatusCode::NOT_IMPLEMENTED,
        "this x0xd was built without the voice feature",
        "voice_not_built",
    )
    .into_response()
}

#[cfg(feature = "voice")]
use bridge::attach;

#[cfg(feature = "voice")]
mod bridge {
    use super::super::super::parse_agent_id_hex;
    use super::super::media_ws::{
        handoff_ws_session, peer_refused, Closed, CLIENT_GONE, CLOSE_SEND_BOUND, EMPTY_FRAME,
        LINK_CLOSED, NOT_BINARY, PEER_REFUSED, SEND_RETRY_PAUSE, SHUTTING_DOWN, UNREADABLE,
    };
    use super::*;
    use crate::calls::CallRefusal;
    use crate::identity::AgentId;
    use crate::voice::{max_frame_bytes, VoiceLaneError, WriteProgress, X0xLinkTransport};
    use axum::extract::ws::{close_code, CloseFrame, Message, WebSocket};
    use futures::{Sink, SinkExt as _, Stream, StreamExt as _};
    use saorsa_webrtc_core::link_transport::{LinkTransport, PeerConnection, StreamType};
    use std::future::Future;
    use std::time::Duration;
    use tokio::sync::OwnedSemaphorePermit;

    /// Depth of the client-to-peer channel: 1 frame in the channel plus 1 in
    /// the reader and 1 in the writer (at most 3 frames buffered in the daemon).
    const OUTBOUND_CHANNEL_CAP: usize = 1;

    /// Close `1013` if a frame makes no furthest-offset write progress for 30 s.
    const OUTBOUND_STALL_BOUND: Duration = Duration::from_secs(30);

    /// Hard wall-clock ceiling on sending one frame (11 min).
    const OUTBOUND_CEILING_BOUND: Duration = Duration::from_secs(11 * 60);

    /// Maximum time to drain buffered client frames after the client closes or
    /// its socket stops accepting writes.
    const CLIENT_CLOSE_DRAIN_BOUND: Duration = Duration::from_secs(30);

    /// Bound on one peer-to-client WebSocket write. Kept strictly below
    /// `RELIABLE_WRITE_BOUND` (5 s) so a stalled client gets a visible `1013`
    /// before the remote sender evicts its stream and silently drops frames.
    const CLIENT_WRITE_BOUND: Duration = Duration::from_secs(3);

    const STALLED_PEER: Closed = (close_code::AGAIN, "peer not reachable");
    const SLOW_CONSUMER: Closed = (close_code::AGAIN, "slow consumer");

    fn peer_refusal_response(refusal: CallRefusal) -> Response {
        (
            StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({
                "ok": false,
                "error": "peer does not pass the trust / connect-ACL gates",
                "reason": refusal,
            })),
        )
            .into_response()
    }

    pub(super) async fn attach(
        state: Arc<AppState>,
        query: Result<Query<WsWebrtcParams>, QueryRejection>,
        ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    ) -> Response {
        let Query(params) = match query {
            Ok(q) => q,
            Err(e) => return api_error(e.status(), e.body_text()).into_response(),
        };
        let peer = match parse_agent_id_hex(&params.peer) {
            Ok(id) => id,
            Err(e) => return api_error(StatusCode::BAD_REQUEST, e).into_response(),
        };
        if peer == state.agent.agent_id() {
            return api_error(StatusCode::BAD_REQUEST, "peer must not be this agent")
                .into_response();
        }
        match params.r#type.as_deref().unwrap_or("data") {
            "data" => {}
            "audio" | "video" | "screen" | "rtcp" => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "type must be data; use GET /calls/:id/media for audio, video, screen or rtcp",
                )
                .into_response();
            }
            _ => {
                return api_error(StatusCode::BAD_REQUEST, "type must be data").into_response();
            }
        }
        let ws = match ws {
            Ok(ws) => ws,
            Err(e) => return api_error(e.status(), e.body_text()).into_response(),
        };
        if let Err(refusal) = state.agent.call_media_gate(&peer).await {
            return peer_refusal_response(refusal);
        }
        let Ok(permit) = Arc::clone(&state.ws_webrtc_sessions).try_acquire_owned() else {
            return api_error_with_reason(
                StatusCode::TOO_MANY_REQUESTS,
                "maximum concurrent /ws/webrtc sessions reached",
                "session_limit",
            )
            .into_response();
        };
        let progress = Arc::new(WriteProgress::new());
        let mut link = X0xLinkTransport::new(Arc::clone(&state.agent), peer)
            .with_lane(StreamType::Data)
            .with_write_progress(Arc::clone(&progress));
        match link.start_lane().await {
            Ok(()) => {}
            Err(e @ VoiceLaneError::SessionConflict) => {
                return api_error_with_reason(StatusCode::CONFLICT, e.to_string(), "media_busy")
                    .into_response();
            }
            Err(e) => {
                return api_error(StatusCode::SERVICE_UNAVAILABLE, e.to_string()).into_response();
            }
        }

        let max_bytes = max_frame_bytes(StreamType::Data) as usize;
        match handoff_ws_session(
            &state,
            ws,
            max_bytes,
            (link, progress, permit),
            move |session_state, socket, (mut link, progress, permit)| async move {
                if let Some(socket) = socket {
                    run_session(&session_state, socket, &mut link, &progress, permit, peer).await;
                } else {
                    let _ = link.stop().await;
                    drop(permit);
                }
            },
        ) {
            Ok(resp) => resp,
            Err((mut link, _progress, permit)) => {
                let _ = link.stop().await;
                drop(permit);
                api_error(StatusCode::SERVICE_UNAVAILABLE, "daemon is shutting down")
                    .into_response()
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum BridgeOutcome {
        /// Client sent a WebSocket Close frame; flush the reply with
        /// `sink.close()` rather than `sink.send(Close)` (tungstenite 0.24
        /// rejects `send` after a received Close).
        ClientClose,
        /// Send a daemon-chosen close frame.
        Close(Closed),
    }

    enum ClientReadEnd {
        CloseFrame,
        Eof,
        Bad(Closed),
        WriterStopped,
    }

    enum PeerToClientEnd {
        ClientWriteError,
        SlowConsumer,
        LinkClosed,
    }

    fn finish_after_drain(reader_end: Option<ClientReadEnd>) -> BridgeOutcome {
        match reader_end {
            Some(ClientReadEnd::CloseFrame) => BridgeOutcome::ClientClose,
            Some(ClientReadEnd::Bad(why)) => BridgeOutcome::Close(why),
            Some(ClientReadEnd::Eof | ClientReadEnd::WriterStopped) | None => {
                BridgeOutcome::Close(CLIENT_GONE)
            }
        }
    }

    async fn run_session(
        state: &AppState,
        socket: WebSocket,
        link: &mut X0xLinkTransport,
        progress: &WriteProgress,
        permit: OwnedSemaphorePermit,
        peer: AgentId,
    ) {
        let (mut sink, stream) = socket.split();
        let closed = async {
            tokio::select! {
                biased;
                () = state.shutdown_started.cancelled() => SHUTTING_DOWN,
                refusal = peer_refused(&state.agent, &peer) => {
                    tracing::warn!(
                        target: "x0x::ws_webrtc",
                        peer = %hex::encode(peer.as_bytes()),
                        reason = ?refusal,
                        "ws/webrtc peer no longer passes the gate"
                    );
                    PEER_REFUSED
                }
            }
        };
        let outcome = run_bridge(link, progress, stream, &mut sink, closed).await;

        // Release the lane and session permit BEFORE closing the WebSocket so a
        // client that observes the close can reattach immediately without 409/429.
        let _ = link.stop().await;
        drop(permit);

        match outcome {
            BridgeOutcome::ClientClose => {
                tracing::info!(
                    target: "x0x::ws_webrtc",
                    peer = %hex::encode(peer.as_bytes()),
                    "ws/webrtc closed by client"
                );
                let _ = tokio::time::timeout(CLOSE_SEND_BOUND, sink.close()).await;
            }
            BridgeOutcome::Close((code, reason)) => {
                tracing::info!(
                    target: "x0x::ws_webrtc",
                    peer = %hex::encode(peer.as_bytes()),
                    code,
                    reason,
                    "ws/webrtc closed"
                );
                let close = Message::Close(Some(CloseFrame {
                    code,
                    reason: reason.into(),
                }));
                let _ = tokio::time::timeout(CLOSE_SEND_BOUND, sink.send(close)).await;
            }
        }
    }

    /// Send one frame with retry-on-refusal, bounded by `OUTBOUND_STALL_BOUND`
    /// without furthest-offset progress and `OUTBOUND_CEILING_BOUND` in total.
    ///
    /// On `Err`, the caller MUST end the bridge without ever calling `link.send`
    /// again, because cancelling a send can leave a partial frame on the stream.
    async fn send_frame_bounded<L: LinkTransport>(
        link: &L,
        peer: &PeerConnection,
        progress: &WriteProgress,
        frame: &[u8],
    ) -> Result<(), Closed> {
        let mut watcher = progress.restart();
        let ceiling = tokio::time::sleep(OUTBOUND_CEILING_BOUND);
        tokio::pin!(ceiling);
        let stall = tokio::time::sleep(OUTBOUND_STALL_BOUND);
        tokio::pin!(stall);

        let send_loop = async {
            loop {
                match link.send(peer, StreamType::Data, frame).await {
                    Ok(()) => return,
                    Err(e) => {
                        tracing::debug!(
                            target: "x0x::ws_webrtc",
                            error = %e,
                            "ws/webrtc data frame not sent; retrying"
                        );
                        tokio::time::sleep(SEND_RETRY_PAUSE).await;
                    }
                }
            }
        };
        tokio::pin!(send_loop);

        loop {
            tokio::select! {
                biased;
                () = &mut send_loop => return Ok(()),
                () = &mut ceiling => return Err(STALLED_PEER),
                () = watcher.wait_advance() => {
                    stall.as_mut().reset(tokio::time::Instant::now() + OUTBOUND_STALL_BOUND);
                }
                () = &mut stall => return Err(STALLED_PEER),
            }
        }
    }

    async fn run_bridge<L, S, E, K>(
        link: &L,
        progress: &WriteProgress,
        mut stream: S,
        sink: &mut K,
        closed: impl Future<Output = Closed>,
    ) -> BridgeOutcome
    where
        L: LinkTransport,
        S: Stream<Item = Result<Message, E>> + Unpin,
        K: Sink<Message> + Unpin,
    {
        let Ok(peer) = link.default_peer() else {
            return BridgeOutcome::Close(LINK_CLOSED);
        };
        let max_bytes = max_frame_bytes(StreamType::Data) as usize;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(OUTBOUND_CHANNEL_CAP);

        let read_client = async move {
            let end = loop {
                match stream.next().await {
                    Some(Ok(Message::Binary(frame))) => {
                        if frame.is_empty() {
                            break ClientReadEnd::Bad(EMPTY_FRAME);
                        }
                        if frame.len() > max_bytes {
                            break ClientReadEnd::Bad(UNREADABLE);
                        }
                        if tx.send(frame).await.is_err() {
                            break ClientReadEnd::WriterStopped;
                        }
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    Some(Ok(Message::Text(_))) => break ClientReadEnd::Bad(NOT_BINARY),
                    // Stop polling `stream` after Close so tungstenite does not
                    // flush its reply before the outbound drain completes.
                    Some(Ok(Message::Close(_))) => break ClientReadEnd::CloseFrame,
                    None => break ClientReadEnd::Eof,
                    Some(Err(_)) => break ClientReadEnd::Bad(UNREADABLE),
                }
            };
            drop(tx);
            end
        };

        let write_link = async {
            while let Some(frame) = rx.recv().await {
                send_frame_bounded(link, &peer, progress, &frame).await?;
            }
            Ok::<(), Closed>(())
        };

        let peer_to_client = async {
            loop {
                match link.receive().await {
                    Ok((_, StreamType::Data, frame)) => {
                        match tokio::time::timeout(
                            CLIENT_WRITE_BOUND,
                            sink.send(Message::Binary(frame)),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => return PeerToClientEnd::ClientWriteError,
                            Err(_) => return PeerToClientEnd::SlowConsumer,
                        }
                    }
                    Ok(_) => {}
                    Err(_) => return PeerToClientEnd::LinkClosed,
                }
            }
        };

        tokio::pin!(closed);
        tokio::pin!(read_client);
        tokio::pin!(write_link);
        tokio::pin!(peer_to_client);

        let drain_timer = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(drain_timer);
        let mut draining = false;
        let mut reader_end: Option<ClientReadEnd> = None;
        let mut peer_active = true;

        loop {
            tokio::select! {
                biased;
                why = &mut closed => return BridgeOutcome::Close(why),
                () = &mut drain_timer, if draining => {
                    return finish_after_drain(reader_end);
                }
                res = &mut write_link => {
                    return match res {
                        Ok(()) => finish_after_drain(reader_end),
                        Err(why) => match reader_end {
                            Some(ClientReadEnd::CloseFrame) => BridgeOutcome::ClientClose,
                            _ => BridgeOutcome::Close(why),
                        },
                    };
                }
                end = &mut read_client, if reader_end.is_none() => {
                    reader_end = Some(end);
                    peer_active = false;
                    if !draining {
                        drain_timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + CLIENT_CLOSE_DRAIN_BOUND);
                        draining = true;
                    }
                }
                end = &mut peer_to_client, if peer_active => {
                    match end {
                        PeerToClientEnd::SlowConsumer => {
                            return BridgeOutcome::Close(SLOW_CONSUMER);
                        }
                        PeerToClientEnd::LinkClosed => {
                            return BridgeOutcome::Close(LINK_CLOSED);
                        }
                        PeerToClientEnd::ClientWriteError => {
                            peer_active = false;
                            if !draining {
                                drain_timer
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + CLIENT_CLOSE_DRAIN_BOUND);
                                draining = true;
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::super::super::call_media::tests::{
            lane_ws_request, make_reachable, state_with_call, PEER,
        };
        use super::super::tests::{json_response, serve, ws_request, ws_request_no_type, WAIT};
        use super::*;
        use crate::identity::MachineId;
        use async_trait::async_trait;
        use axum::http::Method;
        use saorsa_webrtc_core::link_transport::{LinkTransportError, PeerConnection};
        use std::net::SocketAddr;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll};
        use tokio::sync::{mpsc, Notify};
        use tokio_tungstenite::tungstenite;

        fn fake_peer() -> PeerConnection {
            PeerConnection {
                peer_id: "peer".to_owned(),
                remote_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            }
        }

        enum SendMode {
            Normal,
            RefuseFirst(AtomicUsize),
            RefuseAlways,
            HangForever,
            HoldFirst(tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>),
            SlowProgress {
                progress: Arc<WriteProgress>,
                step_interval: Duration,
                steps: usize,
                step_bytes: usize,
            },
            ResetLoop {
                progress: Arc<WriteProgress>,
                reset_offset: usize,
            },
        }

        type LaneFrame = (StreamType, Vec<u8>);

        struct FakeLink {
            mode: SendMode,
            send_calls: AtomicUsize,
            sent: mpsc::UnboundedSender<LaneFrame>,
            inbound: tokio::sync::Mutex<mpsc::UnboundedReceiver<LaneFrame>>,
        }

        impl FakeLink {
            fn new(
                mode: SendMode,
            ) -> (
                Self,
                mpsc::UnboundedReceiver<LaneFrame>,
                mpsc::UnboundedSender<LaneFrame>,
            ) {
                let (sent_tx, sent_rx) = mpsc::unbounded_channel();
                let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
                let link = Self {
                    mode,
                    send_calls: AtomicUsize::new(0),
                    sent: sent_tx,
                    inbound: tokio::sync::Mutex::new(inbound_rx),
                };
                (link, sent_rx, inbound_tx)
            }
        }

        #[async_trait]
        impl LinkTransport for FakeLink {
            async fn start(&mut self) -> Result<(), LinkTransportError> {
                Ok(())
            }
            async fn stop(&mut self) -> Result<(), LinkTransportError> {
                Ok(())
            }
            async fn is_running(&self) -> bool {
                true
            }
            async fn local_addr(&self) -> Result<SocketAddr, LinkTransportError> {
                Err(LinkTransportError::NotConnected)
            }
            async fn connect(
                &mut self,
                _addr: SocketAddr,
            ) -> Result<PeerConnection, LinkTransportError> {
                Ok(fake_peer())
            }
            async fn accept(&mut self) -> Result<Option<PeerConnection>, LinkTransportError> {
                Ok(None)
            }
            async fn send(
                &self,
                _peer: &PeerConnection,
                stream_type: StreamType,
                data: &[u8],
            ) -> Result<(), LinkTransportError> {
                self.send_calls.fetch_add(1, Ordering::SeqCst);
                match &self.mode {
                    SendMode::Normal => {}
                    SendMode::RefuseFirst(left) => {
                        if left
                            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                            .is_ok()
                        {
                            return Err(LinkTransportError::SendError("refused".to_owned()));
                        }
                    }
                    SendMode::RefuseAlways => {
                        return Err(LinkTransportError::SendError("always refused".to_owned()));
                    }
                    SendMode::HangForever => {
                        std::future::pending::<()>().await;
                    }
                    SendMode::HoldFirst(rx) => {
                        if let Some(waiter) = rx.lock().await.take() {
                            let _ = waiter.await;
                        }
                    }
                    SendMode::SlowProgress {
                        progress,
                        step_interval,
                        steps,
                        step_bytes,
                    } => {
                        for step in 1..=*steps {
                            tokio::time::sleep(*step_interval).await;
                            progress.advance(step * *step_bytes);
                        }
                    }
                    SendMode::ResetLoop {
                        progress,
                        reset_offset,
                    } => {
                        progress.advance(*reset_offset);
                        return Err(LinkTransportError::SendError("peer reset".to_owned()));
                    }
                }
                self.sent
                    .send((stream_type, data.to_vec()))
                    .map_err(|_| LinkTransportError::NotConnected)
            }
            async fn receive(
                &self,
            ) -> Result<(PeerConnection, StreamType, Vec<u8>), LinkTransportError> {
                let (lane, frame) = self
                    .inbound
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or(LinkTransportError::NotConnected)?;
                Ok((fake_peer(), lane, frame))
            }
            fn default_peer(&self) -> Result<PeerConnection, LinkTransportError> {
                Ok(fake_peer())
            }
        }

        /// Sink that never accepts a write (`Poll::Pending` forever).
        struct StalledSink;

        impl Sink<Message> for StalledSink {
            type Error = axum::Error;
            fn poll_ready(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Pending
            }
            fn start_send(self: Pin<&mut Self>, _item: Message) -> Result<(), Self::Error> {
                Ok(())
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Pending
            }
            fn poll_close(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Pending
            }
        }

        async fn refused(
            request: tungstenite::handshake::client::Request,
        ) -> (u16, serde_json::Value) {
            match tokio_tungstenite::connect_async(request).await {
                Err(tungstenite::Error::Http(resp)) => {
                    let status = resp.status().as_u16();
                    let body: serde_json::Value =
                        serde_json::from_slice(resp.body().as_deref().unwrap_or_default())
                            .expect("JSON error body");
                    (status, body)
                }
                other => panic!("upgrade must be refused: {other:?}"),
            }
        }

        async fn send_normal_close(
            ws: &mut (impl Sink<tungstenite::Message, Error = tungstenite::Error> + Unpin),
        ) {
            ws.send(tungstenite::Message::Close(Some(
                tungstenite::protocol::CloseFrame {
                    code: tungstenite::protocol::frame::coding::CloseCode::Normal,
                    reason: "".into(),
                },
            )))
            .await
            .expect("send close");
        }

        async fn close_code_of(
            ws: &mut (impl Stream<Item = Result<tungstenite::Message, tungstenite::Error>> + Unpin),
        ) -> u16 {
            tokio::time::timeout(WAIT, async {
                loop {
                    match ws.next().await {
                        Some(Ok(tungstenite::Message::Close(Some(frame)))) => {
                            return frame.code.into();
                        }
                        Some(Ok(_)) => {}
                        other => panic!("socket ended without a close frame: {other:?}"),
                    }
                }
            })
            .await
            .expect("socket closes")
        }

        fn peer_hex(id: AgentId) -> String {
            hex::encode(id.as_bytes())
        }

        // Test 3: 400 JSON validation for bad query params & omitted type defaults to data.
        #[tokio::test]
        async fn ws_webrtc_rejects_bad_query_with_json_400() {
            let (state, _dir, _id) = state_with_call(true).await;
            let token = Some(state.api_token.as_str());
            let own = peer_hex(state.agent.agent_id());
            let peer = peer_hex(PEER);

            for uri in [
                "/ws/webrtc".to_owned(),
                "/ws/webrtc?peer=deadbeef".to_owned(),
                format!("/ws/webrtc?peer={}", "z".repeat(64)),
                format!("/ws/webrtc?peer={own}"),
                format!("/ws/webrtc?peer={peer}&type=signaling"),
            ] {
                let (status, body) = json_response(&state, Method::GET, &uri, token, None).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
                assert_eq!(body["ok"], false, "{uri}: {body}");
                assert!(body["error"].is_string(), "{uri}: {body}");
            }

            for media_type in ["audio", "video", "screen", "rtcp"] {
                let uri = format!("/ws/webrtc?peer={peer}&type={media_type}");
                let (status, body) = json_response(&state, Method::GET, &uri, token, None).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{media_type}");
                assert_eq!(body["ok"], false);
                assert_eq!(
                    body["error"].as_str(),
                    Some(
                        "type must be data; use GET /calls/:id/media for audio, video, screen or rtcp"
                    )
                );
            }

            // Omitted `type` defaults to `data` and upgrades cleanly.
            let addr = serve(Arc::clone(&state)).await;
            let (mut ws, _) =
                tokio_tungstenite::connect_async(ws_request_no_type(&state, addr, &peer))
                    .await
                    .expect("omitted type defaults to data");
            send_normal_close(&mut ws).await;
            assert_eq!(close_code_of(&mut ws).await, close_code::NORMAL);
        }

        // Test 4: plain GET returns JSON upgrade rejection for durable, 403 for session.
        #[tokio::test]
        async fn ws_webrtc_plain_get_returns_json_upgrade_error_or_403_for_session() {
            let (state, _dir, _id) = state_with_call(true).await;
            let uri = format!("/ws/webrtc?peer={}", peer_hex(PEER));
            let (status, body) =
                json_response(&state, Method::GET, &uri, Some(&state.api_token), None).await;
            assert!(
                status == StatusCode::BAD_REQUEST || status == StatusCode::UPGRADE_REQUIRED,
                "unexpected plain GET status: {status} ({body})"
            );
            assert_eq!(body["ok"], false);
            assert!(body["error"].is_string());

            let session = state.sessions.issue();
            let (status, _) = json_response(&state, Method::GET, &uri, Some(&session), None).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }

        // Test 5: 403 with reason for untrusted & unknown peers; no lane or permit held.
        #[tokio::test]
        async fn ws_webrtc_refuses_untrusted_and_unknown_peer_without_holding_resources() {
            let (state, _dir, _id) = state_with_call(true).await;
            let addr = serve(Arc::clone(&state)).await;

            // Announced but untrusted peer.
            let untrusted = AgentId([0x61; 32]);
            let now = crate::server::routes::calls::now_ms() / 1000;
            state
                .agent
                .insert_discovered_agent_for_testing(crate::DiscoveredAgent {
                    self_name: None,
                    cert_digest: None,
                    agent_id: untrusted,
                    machine_id: MachineId([0x62; 32]),
                    user_id: None,
                    addresses: Vec::new(),
                    announced_at: now,
                    last_seen: now,
                    machine_public_key: Vec::new(),
                    nat_type: None,
                    can_receive_direct: None,
                    is_relay: None,
                    is_coordinator: None,
                    reachable_via: Vec::new(),
                    relay_candidates: Vec::new(),
                    cert_not_after: None,
                    agent_certificate: None,
                    agent_public_key: Vec::new(),
                })
                .await;
            let (status, body) =
                refused(ws_request(&state, addr, &peer_hex(untrusted), "data")).await;
            assert_eq!(status, 403, "{body}");
            assert_eq!(body["reason"], "untrusted", "{body}");
            assert!(
                body["error"]
                    .as_str()
                    .is_some_and(|s| s.contains("peer") && !s.contains("callee")),
                "{body}"
            );

            // Completely unknown peer.
            let unknown = AgentId([0x63; 32]);
            let (status, body) =
                refused(ws_request(&state, addr, &peer_hex(unknown), "data")).await;
            assert_eq!(status, 403, "{body}");
            assert_eq!(body["reason"], "not_verified", "{body}");

            // Neither failure may hold a permit or a lane.
            assert_eq!(state.ws_webrtc_sessions.available_permits(), MAX_SESSIONS);
            state
                .agent
                .register_stream_acceptor(crate::streams::StreamProtocol::WebRtcV1)
                .expect("stream acceptor must be free after gate refusals");
        }

        // Test 6: second attach and co-resident agent get 409 media_busy.
        #[tokio::test]
        async fn ws_webrtc_second_attach_and_coresident_get_409_media_busy() {
            let (state, _dir, _id) = state_with_call(true).await;
            let co_resident = AgentId([0x71; 32]);
            make_reachable(&state, co_resident, 0x5B).await;
            let addr = serve(Arc::clone(&state)).await;

            let (mut ws, _) =
                tokio_tungstenite::connect_async(ws_request(&state, addr, &peer_hex(PEER), "data"))
                    .await
                    .expect("first attach");

            let (status, body) = refused(ws_request(&state, addr, &peer_hex(PEER), "data")).await;
            assert_eq!(status, 409);
            assert_eq!(body["reason"], "media_busy");

            let (status, body) =
                refused(ws_request(&state, addr, &peer_hex(co_resident), "data")).await;
            assert_eq!(status, 409);
            assert_eq!(body["reason"], "media_busy");

            send_normal_close(&mut ws).await;
            assert_eq!(close_code_of(&mut ws).await, close_code::NORMAL);
        }

        // Test 7: lane scoping with call media in both orders.
        #[tokio::test]
        async fn ws_webrtc_shares_only_data_lane_with_calls() {
            let (state, _dir, call_id) = state_with_call(true).await;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let router = axum::Router::new()
                .route("/ws/webrtc", axum::routing::get(ws_webrtc))
                .route(
                    "/calls/:id/media",
                    axum::routing::get(crate::server::routes::call_media::call_media),
                )
                .layer(axum::middleware::from_fn_with_state(
                    Arc::clone(&state),
                    crate::server::auth::auth_middleware,
                ))
                .with_state(Arc::clone(&state));
            tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });

            // Open call audio, video, screen and rtcp sockets first.
            let mut call_sockets = Vec::new();
            for lane in ["audio", "video", "screen", "rtcp"] {
                let (ws, _) =
                    tokio_tungstenite::connect_async(lane_ws_request(&state, addr, &call_id, lane))
                        .await
                        .expect("call lane attach");
                call_sockets.push(ws);
            }

            // /ws/webrtc must attach alongside those four lanes.
            let (mut webrtc_ws, _) =
                tokio_tungstenite::connect_async(ws_request(&state, addr, &peer_hex(PEER), "data"))
                    .await
                    .expect("/ws/webrtc attaches while call non-data lanes are open");

            // Call `type=data` must now get 409 media_busy.
            let (status, body) = refused(lane_ws_request(&state, addr, &call_id, "data")).await;
            assert_eq!(status, 409);
            assert_eq!(body["reason"], "media_busy");

            // Close /ws/webrtc; reverse order: call `type=data` attaches, then /ws/webrtc gets 409.
            send_normal_close(&mut webrtc_ws).await;
            assert_eq!(close_code_of(&mut webrtc_ws).await, close_code::NORMAL);

            let (mut call_data_ws, _) =
                tokio_tungstenite::connect_async(lane_ws_request(&state, addr, &call_id, "data"))
                    .await
                    .expect("call data attaches once /ws/webrtc closed");
            let (status, body) = refused(ws_request(&state, addr, &peer_hex(PEER), "data")).await;
            assert_eq!(status, 409);
            assert_eq!(body["reason"], "media_busy");

            let _ = call_data_ws.close(None).await;
            for mut ws in call_sockets {
                let _ = ws.close(None).await;
            }
        }

        // Test 8: 1-byte and 1-MiB frames cross both ways unchanged and in order.
        #[tokio::test]
        async fn ws_webrtc_frames_1b_and_1mib_cross_both_ways_in_order() {
            let max_bytes = max_frame_bytes(StreamType::Data) as usize;
            assert_eq!(max_bytes, 1024 * 1024);

            let (link, mut sent, inbound_tx) = FakeLink::new(SendMode::Normal);
            let progress = WriteProgress::new();
            let (client_tx, client_rx) =
                futures::channel::mpsc::unbounded::<Result<Message, axum::Error>>();
            let (mut sink, mut to_client) = futures::channel::mpsc::unbounded::<Message>();

            let out_small = vec![0x42];
            let out_large = vec![0xA5; max_bytes];
            let in_small = vec![0x11];
            let in_large = vec![0x5A; max_bytes];

            client_tx
                .unbounded_send(Ok(Message::Binary(out_small.clone())))
                .expect("send out_small");
            client_tx
                .unbounded_send(Ok(Message::Binary(out_large.clone())))
                .expect("send out_large");
            inbound_tx
                .send((StreamType::Data, in_small.clone()))
                .expect("send in_small");
            inbound_tx
                .send((StreamType::Data, in_large.clone()))
                .expect("send in_large");

            let session = run_bridge(
                &link,
                &progress,
                client_rx,
                &mut sink,
                std::future::pending(),
            );
            let drive = async {
                assert_eq!(sent.recv().await, Some((StreamType::Data, out_small)));
                assert_eq!(sent.recv().await, Some((StreamType::Data, out_large)));
                assert_eq!(to_client.next().await, Some(Message::Binary(in_small)));
                assert_eq!(to_client.next().await, Some(Message::Binary(in_large)));
                client_tx
                    .unbounded_send(Ok(Message::Close(None)))
                    .expect("close");
                std::future::pending::<()>().await;
            };
            let outcome = tokio::time::timeout(WAIT, async {
                tokio::select! {
                    outcome = session => outcome,
                    () = drive => unreachable!(),
                }
            })
            .await
            .expect("roundtrip completes");
            assert_eq!(outcome, BridgeOutcome::ClientClose);
        }

        // Test 9: empty 1007, text 1003, over 1 MiB 1002 as seen by a real WS client.
        #[tokio::test]
        async fn ws_webrtc_invalid_client_frames_return_documented_close_codes() {
            let (state, _dir, _id) = state_with_call(true).await;
            let addr = serve(Arc::clone(&state)).await;
            let peer = peer_hex(PEER);
            let oversize = max_frame_bytes(StreamType::Data) as usize + 1;

            let cases = [
                (
                    tungstenite::Message::Binary(Vec::new()),
                    close_code::INVALID,
                ),
                (
                    tungstenite::Message::Text("not binary".into()),
                    close_code::UNSUPPORTED,
                ),
                (
                    tungstenite::Message::Binary(vec![0xFF; oversize]),
                    close_code::PROTOCOL,
                ),
            ];
            for (msg, expected_code) in cases {
                let (ws, _) =
                    tokio_tungstenite::connect_async(ws_request(&state, addr, &peer, "data"))
                        .await
                        .expect("attach");
                let (mut client_sink, mut client_stream) = ws.split();
                let (send_res, code) =
                    tokio::join!(client_sink.send(msg), close_code_of(&mut client_stream));
                // On an oversize frame (> 1 MiB), the server rejects the frame
                // header and closes the socket while the client is still writing
                // the body, so `send` may observe BrokenPipe or ConnectionReset.
                if expected_code != close_code::PROTOCOL {
                    send_res.expect("send invalid frame");
                }
                assert_eq!(code, expected_code, "expected close code {expected_code}");
            }
        }

        // Test 10: send 3 frames + Close while first send is held; release -> all 3
        // arrive in order and the client receives its Close echoed after them.
        #[tokio::test]
        async fn ws_webrtc_client_close_drains_buffered_frames_and_echoes_close() {
            let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
            let (link, mut sent, _inbound_tx) = FakeLink::new(SendMode::HoldFirst(
                tokio::sync::Mutex::new(Some(release_rx)),
            ));
            let link = Arc::new(link);
            let progress = Arc::new(WriteProgress::new());

            let router = axum::Router::new().route(
                "/test-drain",
                axum::routing::get({
                    let link = Arc::clone(&link);
                    let progress = Arc::clone(&progress);
                    move |ws: WebSocketUpgrade| {
                        let link = Arc::clone(&link);
                        let progress = Arc::clone(&progress);
                        async move {
                            ws.on_upgrade(move |socket| async move {
                                let (mut sink, stream) = socket.split();
                                let outcome = run_bridge(
                                    link.as_ref(),
                                    &progress,
                                    stream,
                                    &mut sink,
                                    std::future::pending(),
                                )
                                .await;
                                assert_eq!(outcome, BridgeOutcome::ClientClose);
                                let _ = tokio::time::timeout(CLOSE_SEND_BOUND, sink.close()).await;
                            })
                        }
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });

            let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/test-drain"))
                .await
                .expect("connect");

            let f1 = vec![1u8; 16];
            let f2 = vec![2u8; 16];
            let f3 = vec![3u8; 16];
            ws.send(tungstenite::Message::Binary(f1.clone()))
                .await
                .expect("f1");
            ws.send(tungstenite::Message::Binary(f2.clone()))
                .await
                .expect("f2");
            ws.send(tungstenite::Message::Binary(f3.clone()))
                .await
                .expect("f3");
            ws.send(tungstenite::Message::Close(Some(
                tungstenite::protocol::CloseFrame {
                    code: tungstenite::protocol::frame::coding::CloseCode::Normal,
                    reason: "bye".into(),
                },
            )))
            .await
            .expect("close");

            // While the first send is held, no frames have completed yet.
            assert!(sent.try_recv().is_err());

            release_tx.send(()).expect("release link");

            assert_eq!(
                tokio::time::timeout(WAIT, sent.recv()).await.expect("f1"),
                Some((StreamType::Data, f1))
            );
            assert_eq!(
                tokio::time::timeout(WAIT, sent.recv()).await.expect("f2"),
                Some((StreamType::Data, f2))
            );
            assert_eq!(
                tokio::time::timeout(WAIT, sent.recv()).await.expect("f3"),
                Some((StreamType::Data, f3))
            );
            assert_eq!(
                close_code_of(&mut ws).await,
                close_code::NORMAL,
                "client's Close code must be echoed after all 3 frames drain"
            );
        }

        // Test 11: drain cap at 30 s; shutdown and gate loss preempt immediately.
        #[tokio::test(start_paused = true)]
        async fn ws_webrtc_drain_bounds_cap_and_preempt_on_shutdown_or_gate_loss() {
            // 11a: link that never accepts ends the drain at 30 s.
            let (link, _sent, _inbound_tx) = FakeLink::new(SendMode::HangForever);
            let progress = WriteProgress::new();
            let (client_tx, client_rx) =
                futures::channel::mpsc::unbounded::<Result<Message, axum::Error>>();
            let (mut sink, _to_client) = futures::channel::mpsc::unbounded::<Message>();
            client_tx
                .unbounded_send(Ok(Message::Binary(vec![1])))
                .expect("frame");
            client_tx
                .unbounded_send(Ok(Message::Close(None)))
                .expect("close");

            let bridge = run_bridge(
                &link,
                &progress,
                client_rx,
                &mut sink,
                std::future::pending(),
            );
            tokio::pin!(bridge);
            assert!(
                tokio::time::timeout(Duration::from_secs(29), &mut bridge)
                    .await
                    .is_err(),
                "drain must not expire before 30 s"
            );
            let outcome = tokio::time::timeout(Duration::from_secs(2), &mut bridge)
                .await
                .expect("drain expires at 30 s");
            assert_eq!(outcome, BridgeOutcome::ClientClose);

            // 11b & 11c: shutdown and gate loss end an active drain immediately.
            for expected in [SHUTTING_DOWN, PEER_REFUSED] {
                let (link, _sent, _inbound_tx) = FakeLink::new(SendMode::HangForever);
                let progress = WriteProgress::new();
                let (client_tx, client_rx) =
                    futures::channel::mpsc::unbounded::<Result<Message, axum::Error>>();
                let (mut sink, _to_client) = futures::channel::mpsc::unbounded::<Message>();
                let trigger = Arc::new(Notify::new());
                let trigger_rx = Arc::clone(&trigger);

                client_tx
                    .unbounded_send(Ok(Message::Binary(vec![2])))
                    .expect("frame");
                client_tx
                    .unbounded_send(Ok(Message::Close(None)))
                    .expect("close");

                let bridge = run_bridge(&link, &progress, client_rx, &mut sink, async move {
                    trigger_rx.notified().await;
                    expected
                });
                tokio::pin!(bridge);
                assert!(
                    tokio::time::timeout(Duration::from_secs(5), &mut bridge)
                        .await
                        .is_err(),
                    "drain is running"
                );
                trigger.notify_one();
                let outcome = tokio::time::timeout(Duration::from_millis(50), &mut bridge)
                    .await
                    .expect("abort preempts drain immediately");
                assert_eq!(outcome, BridgeOutcome::Close(expected));
            }
        }

        // Test 12: refused frame retries unchanged in order; persistent refusal or hung
        // send closes 1013 at 30 s; no send after cancellation.
        #[tokio::test(start_paused = true)]
        async fn ws_webrtc_outbound_retries_and_closes_1013_on_stall() {
            // 12a: 3 refusals then accept -> frame 1 unchanged, frame 2 in order.
            let (link, mut sent, _inbound_tx) =
                FakeLink::new(SendMode::RefuseFirst(AtomicUsize::new(3)));
            let progress = WriteProgress::new();
            let (client_tx, client_rx) =
                futures::channel::mpsc::unbounded::<Result<Message, axum::Error>>();
            let (mut sink, _to_client) = futures::channel::mpsc::unbounded::<Message>();
            client_tx
                .unbounded_send(Ok(Message::Binary(vec![10, 20])))
                .expect("f1");
            client_tx
                .unbounded_send(Ok(Message::Binary(vec![30, 40])))
                .expect("f2");
            client_tx
                .unbounded_send(Ok(Message::Close(None)))
                .expect("close");

            let outcome = tokio::time::timeout(
                Duration::from_secs(10),
                run_bridge(
                    &link,
                    &progress,
                    client_rx,
                    &mut sink,
                    std::future::pending(),
                ),
            )
            .await
            .expect("retries succeed");
            assert_eq!(outcome, BridgeOutcome::ClientClose);
            assert_eq!(sent.recv().await, Some((StreamType::Data, vec![10, 20])));
            assert_eq!(sent.recv().await, Some((StreamType::Data, vec![30, 40])));

            // 12b: always-refusing link closes 1013 at 30 s.
            let (link, _sent, _inbound_tx) = FakeLink::new(SendMode::RefuseAlways);
            let progress = WriteProgress::new();
            let (client_tx, client_rx) =
                futures::channel::mpsc::unbounded::<Result<Message, axum::Error>>();
            let (mut sink, _to_client) = futures::channel::mpsc::unbounded::<Message>();
            client_tx
                .unbounded_send(Ok(Message::Binary(vec![1])))
                .expect("f1");

            let bridge = run_bridge(
                &link,
                &progress,
                client_rx,
                &mut sink,
                std::future::pending(),
            );
            tokio::pin!(bridge);
            assert!(tokio::time::timeout(Duration::from_secs(29), &mut bridge)
                .await
                .is_err());
            let outcome = tokio::time::timeout(Duration::from_secs(2), &mut bridge)
                .await
                .expect("refusing link stalls at 30 s");
            assert_eq!(outcome, BridgeOutcome::Close(STALLED_PEER));

            // 12c: hung send closes 1013 at 30 s and NEVER sends again even with a second frame.
            let (link, _sent, _inbound_tx) = FakeLink::new(SendMode::HangForever);
            let progress = WriteProgress::new();
            let (client_tx, client_rx) =
                futures::channel::mpsc::unbounded::<Result<Message, axum::Error>>();
            let (mut sink, _to_client) = futures::channel::mpsc::unbounded::<Message>();
            client_tx
                .unbounded_send(Ok(Message::Binary(vec![1])))
                .expect("f1");
            client_tx
                .unbounded_send(Ok(Message::Binary(vec![2])))
                .expect("f2");

            let bridge = run_bridge(
                &link,
                &progress,
                client_rx,
                &mut sink,
                std::future::pending(),
            );
            tokio::pin!(bridge);
            assert!(tokio::time::timeout(Duration::from_secs(29), &mut bridge)
                .await
                .is_err());
            let outcome = tokio::time::timeout(Duration::from_secs(2), &mut bridge)
                .await
                .expect("hung send stalls at 30 s");
            assert_eq!(outcome, BridgeOutcome::Close(STALLED_PEER));
            assert_eq!(
                link.send_calls.load(Ordering::SeqCst),
                1,
                "must never call link.send again after cancelling a send"
            );
        }

        // Test 13: slow link progress every 20 s for 5 min succeeds; same-offset reset
        // closes at 30 s; endless slow progress hits 11 min ceiling.
        #[tokio::test(start_paused = true)]
        async fn ws_webrtc_slow_link_progress_reset_and_ceiling() {
            // 13a: progress every 20 s for 5 min (15 steps = 300 s) keeps session alive.
            let progress = Arc::new(WriteProgress::new());
            let (link, mut sent, _inbound_tx) = FakeLink::new(SendMode::SlowProgress {
                progress: Arc::clone(&progress),
                step_interval: Duration::from_secs(20),
                steps: 15,
                step_bytes: 16 * 1024,
            });
            let (client_tx, client_rx) =
                futures::channel::mpsc::unbounded::<Result<Message, axum::Error>>();
            let (mut sink, _to_client) = futures::channel::mpsc::unbounded::<Message>();
            client_tx
                .unbounded_send(Ok(Message::Binary(vec![7; 64])))
                .expect("f1");

            let bridge = run_bridge(
                &link,
                &progress,
                client_rx,
                &mut sink,
                std::future::pending(),
            );
            tokio::pin!(bridge);
            let received = tokio::time::timeout(Duration::from_secs(305), async {
                tokio::select! {
                    outcome = &mut bridge => panic!("slow link ended early: {outcome:?}"),
                    frame = sent.recv() => frame,
                }
            })
            .await
            .expect("5 min slow link completes");
            assert_eq!(received, Some((StreamType::Data, vec![7; 64])));
            client_tx
                .unbounded_send(Ok(Message::Close(None)))
                .expect("close");
            let outcome = tokio::time::timeout(Duration::from_secs(1), &mut bridge)
                .await
                .expect("clean close after slow link");
            assert_eq!(outcome, BridgeOutcome::ClientClose);

            // 13b: peer resetting at the same offset each retry closes at 30 s.
            let progress = Arc::new(WriteProgress::new());
            let (link, _sent, _inbound_tx) = FakeLink::new(SendMode::ResetLoop {
                progress: Arc::clone(&progress),
                reset_offset: 16 * 1024,
            });
            let (client_tx, client_rx) =
                futures::channel::mpsc::unbounded::<Result<Message, axum::Error>>();
            let (mut sink, _to_client) = futures::channel::mpsc::unbounded::<Message>();
            client_tx
                .unbounded_send(Ok(Message::Binary(vec![8; 64])))
                .expect("f1");

            let bridge = run_bridge(
                &link,
                &progress,
                client_rx,
                &mut sink,
                std::future::pending(),
            );
            tokio::pin!(bridge);
            assert!(tokio::time::timeout(Duration::from_secs(29), &mut bridge)
                .await
                .is_err());
            let outcome = tokio::time::timeout(Duration::from_secs(2), &mut bridge)
                .await
                .expect("reset loop stalls at 30 s");
            assert_eq!(outcome, BridgeOutcome::Close(STALLED_PEER));

            // 13c: endless slow progress closes at the 11 min ceiling.
            let progress = Arc::new(WriteProgress::new());
            let (link, _sent, _inbound_tx) = FakeLink::new(SendMode::SlowProgress {
                progress: Arc::clone(&progress),
                step_interval: Duration::from_secs(20),
                steps: 100, // 2000 s > 11 min
                step_bytes: 16 * 1024,
            });
            let (client_tx, client_rx) =
                futures::channel::mpsc::unbounded::<Result<Message, axum::Error>>();
            let (mut sink, _to_client) = futures::channel::mpsc::unbounded::<Message>();
            client_tx
                .unbounded_send(Ok(Message::Binary(vec![9; 64])))
                .expect("f1");

            let bridge = run_bridge(
                &link,
                &progress,
                client_rx,
                &mut sink,
                std::future::pending(),
            );
            tokio::pin!(bridge);
            assert!(
                tokio::time::timeout(Duration::from_secs(11 * 60 - 1), &mut bridge)
                    .await
                    .is_err(),
                "ceiling must not fire before 11 min"
            );
            let outcome = tokio::time::timeout(Duration::from_secs(2), &mut bridge)
                .await
                .expect("ceiling fires at 11 min");
            assert_eq!(outcome, BridgeOutcome::Close(STALLED_PEER));
        }

        // Test 15: slow consumer closes 1013 at 3 s; outbound still moves before 3 s;
        // CLIENT_WRITE_BOUND < RELIABLE_WRITE_BOUND.
        #[tokio::test(start_paused = true)]
        async fn ws_webrtc_slow_consumer_closes_1013_at_3s_below_reliable_bound() {
            assert!(
                CLIENT_WRITE_BOUND < crate::voice::RELIABLE_WRITE_BOUND,
                "client write bound ({CLIENT_WRITE_BOUND:?}) must stay below RELIABLE_WRITE_BOUND ({:?})",
                crate::voice::RELIABLE_WRITE_BOUND
            );

            let (link, mut sent, inbound_tx) = FakeLink::new(SendMode::Normal);
            let progress = WriteProgress::new();
            let (client_tx, client_rx) =
                futures::channel::mpsc::unbounded::<Result<Message, axum::Error>>();
            let mut sink = StalledSink;

            // Trigger an inbound write that stalls on StalledSink.
            inbound_tx
                .send((StreamType::Data, vec![0xEE; 16]))
                .expect("inbound");
            // While the inbound write is stalled (< 3 s), outbound frames still move.
            client_tx
                .unbounded_send(Ok(Message::Binary(vec![0x11, 0x22])))
                .expect("outbound");

            let bridge = run_bridge(
                &link,
                &progress,
                client_rx,
                &mut sink,
                std::future::pending(),
            );
            tokio::pin!(bridge);

            assert!(
                tokio::time::timeout(Duration::from_secs(2), &mut bridge)
                    .await
                    .is_err(),
                "slow consumer must not close before 3 s"
            );
            assert_eq!(
                sent.try_recv()
                    .expect("outbound moved while inbound stalled"),
                (StreamType::Data, vec![0x11, 0x22])
            );

            let outcome = tokio::time::timeout(Duration::from_secs(2), &mut bridge)
                .await
                .expect("slow consumer closes at 3 s");
            assert_eq!(outcome, BridgeOutcome::Close(SLOW_CONSUMER));
        }

        // Test 16: after a clean close, next attach gets 101 immediately with no retry.
        #[tokio::test]
        async fn ws_webrtc_clean_close_frees_lane_before_close_reply() {
            let (state, _dir, _id) = state_with_call(true).await;
            let addr = serve(Arc::clone(&state)).await;
            let peer = peer_hex(PEER);

            let (mut ws1, _) =
                tokio_tungstenite::connect_async(ws_request(&state, addr, &peer, "data"))
                    .await
                    .expect("first attach");
            send_normal_close(&mut ws1).await;
            assert_eq!(close_code_of(&mut ws1).await, close_code::NORMAL);

            // Immediate reattach with zero sleep and zero retry.
            let (mut ws2, _) =
                tokio_tungstenite::connect_async(ws_request(&state, addr, &peer, "data"))
                    .await
                    .expect("immediate reattach after close must succeed");
            send_normal_close(&mut ws2).await;
            assert_eq!(close_code_of(&mut ws2).await, close_code::NORMAL);
        }

        // Test 17: shutdown before start -> 503; during handoff -> lane freed inside grace;
        // in live session -> 1001.
        #[tokio::test]
        async fn ws_webrtc_shutdown_before_start_during_handoff_and_live() {
            // 17a: shutdown before task starts -> 503, lane & permit freed.
            {
                let (state, _dir, _id) = state_with_call(true).await;
                let addr = serve(Arc::clone(&state)).await;
                drop(state.detached_tasks.lock().expect("tasks").take());

                let (status, _) = refused(ws_request(&state, addr, &peer_hex(PEER), "data")).await;
                assert_eq!(status, 503);
                assert_eq!(state.ws_webrtc_sessions.available_permits(), MAX_SESSIONS);
                state
                    .agent
                    .register_stream_acceptor(crate::streams::StreamProtocol::WebRtcV1)
                    .expect("lane must be free after 503");
            }

            // 17b: shutdown during upgrade handoff releases lane & permit inside grace.
            {
                let (state, _dir, _id) = state_with_call(true).await;
                let permit = Arc::clone(&state.ws_webrtc_sessions)
                    .try_acquire_owned()
                    .expect("permit");
                let mut link = X0xLinkTransport::new(Arc::clone(&state.agent), PEER)
                    .with_lane(StreamType::Data);
                link.start_lane().await.expect("start lane");

                // Simulate a detached handoff task waiting for a socket that never arrives.
                let (_socket_tx, socket_rx) =
                    tokio::sync::oneshot::channel::<axum::extract::ws::WebSocket>();
                let done = Arc::new(Notify::new());
                let done_tx = Arc::clone(&done);
                let session_state = Arc::clone(&state);
                assert!(state.spawn_detached(async move {
                    let socket = tokio::select! {
                        biased;
                        () = session_state.shutdown_started.cancelled() => None,
                        res = tokio::time::timeout(
                            crate::server::ws::WS_UPGRADE_HANDOFF,
                            socket_rx,
                        ) => match res {
                            Ok(Ok(s)) => Some(s),
                            _ => None,
                        },
                    };
                    assert!(socket.is_none());
                    let _ = link.stop().await;
                    drop(permit);
                    done_tx.notify_one();
                }));

                state.shutdown_started.cancel();
                tokio::time::timeout(Duration::from_secs(2), done.notified())
                    .await
                    .expect("handoff stops inside 2 s grace");
                assert_eq!(state.ws_webrtc_sessions.available_permits(), MAX_SESSIONS);
                state
                    .agent
                    .register_stream_acceptor(crate::streams::StreamProtocol::WebRtcV1)
                    .expect("lane freed during handoff shutdown");
            }

            // 17c: shutdown in a live session closes with 1001.
            {
                let (state, _dir, _id) = state_with_call(true).await;
                let addr = serve(Arc::clone(&state)).await;
                let (mut ws, _) = tokio_tungstenite::connect_async(ws_request(
                    &state,
                    addr,
                    &peer_hex(PEER),
                    "data",
                ))
                .await
                .expect("attach");
                state.shutdown_started.cancel();
                assert_eq!(close_code_of(&mut ws).await, close_code::AWAY);
            }
        }

        // Test 18: losing trust closes with 1008 and blocks reattach with 403.
        #[tokio::test]
        async fn ws_webrtc_losing_trust_closes_1008_and_blocks_reattach() {
            let (state, _dir, _id) = state_with_call(true).await;
            let addr = serve(Arc::clone(&state)).await;
            let peer = peer_hex(PEER);

            let (mut ws, _) =
                tokio_tungstenite::connect_async(ws_request(&state, addr, &peer, "data"))
                    .await
                    .expect("attach");
            state
                .agent
                .contacts()
                .write()
                .await
                .set_trust(&PEER, crate::contacts::TrustLevel::Blocked);
            assert_eq!(close_code_of(&mut ws).await, close_code::POLICY);

            let (status, _) = refused(ws_request(&state, addr, &peer, "data")).await;
            assert_eq!(status, 403);
        }

        // Test 19: 16-permit session limit returns 429 session_limit; succeeds after release.
        #[tokio::test]
        async fn ws_webrtc_enforces_16_session_limit() {
            let (state, _dir, _id) = state_with_call(true).await;
            let addr = serve(Arc::clone(&state)).await;
            let peer = peer_hex(PEER);

            let mut held = Vec::with_capacity(MAX_SESSIONS);
            for _ in 0..MAX_SESSIONS {
                held.push(
                    Arc::clone(&state.ws_webrtc_sessions)
                        .try_acquire_owned()
                        .expect("permit"),
                );
            }
            let (status, body) = refused(ws_request(&state, addr, &peer, "data")).await;
            assert_eq!(status, 429);
            assert_eq!(body["reason"], "session_limit");

            held.pop();
            let (mut ws, _) =
                tokio_tungstenite::connect_async(ws_request(&state, addr, &peer, "data"))
                    .await
                    .expect("attach succeeds after one permit is returned");
            send_normal_close(&mut ws).await;
            assert_eq!(close_code_of(&mut ws).await, close_code::NORMAL);
            drop(held);
            assert_eq!(state.ws_webrtc_sessions.available_permits(), MAX_SESSIONS);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::call_media::tests::{state_with_call, PEER};
    use super::*;
    use axum::body::to_bytes;
    use axum::http::{header, Method};
    #[cfg(feature = "voice")]
    use std::time::Duration;
    #[cfg(feature = "voice")]
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    #[cfg(feature = "voice")]
    use tokio_tungstenite::tungstenite::handshake::client::Request as WsRequest;
    use tower::ServiceExt as _;

    #[cfg(feature = "voice")]
    pub(super) const WAIT: Duration = Duration::from_secs(10);

    pub(super) fn app(state: Arc<AppState>) -> axum::Router {
        axum::Router::new()
            .route("/ws/webrtc", axum::routing::get(ws_webrtc))
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                crate::server::auth::auth_middleware,
            ))
            .with_state(state)
    }

    #[cfg(feature = "voice")]
    pub(super) async fn serve(state: Arc<AppState>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app(state)).await;
        });
        addr
    }

    #[cfg(feature = "voice")]
    pub(super) fn ws_request(
        state: &AppState,
        addr: std::net::SocketAddr,
        peer: &str,
        lane: &str,
    ) -> WsRequest {
        let mut request = format!("ws://{addr}/ws/webrtc?peer={peer}&type={lane}")
            .into_client_request()
            .expect("request");
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", state.api_token)
                .parse()
                .expect("header"),
        );
        request
    }

    #[cfg(feature = "voice")]
    pub(super) fn ws_request_no_type(
        state: &AppState,
        addr: std::net::SocketAddr,
        peer: &str,
    ) -> WsRequest {
        let mut request = format!("ws://{addr}/ws/webrtc?peer={peer}")
            .into_client_request()
            .expect("request");
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", state.api_token)
                .parse()
                .expect("header"),
        );
        request
    }

    pub(super) async fn json_response(
        state: &Arc<AppState>,
        method: Method,
        uri: &str,
        bearer: Option<&str>,
        origin: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = axum::http::Request::builder().method(method).uri(uri);
        if let Some(token) = bearer {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        let resp = app(Arc::clone(state))
            .oneshot(request.body(axum::body::Body::empty()).expect("request"))
            .await
            .expect("router answers");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap_or_default();
        let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, body)
    }

    // Test 1: Auth — plain #[tokio::test] so tests/api_coverage.rs recognizes the marker.
    #[tokio::test]
    async fn ws_webrtc_requires_the_durable_owner_token() {
        let (state, _dir, _id) = state_with_call(true).await;
        let peer = hex::encode(PEER.as_bytes());
        let uri = format!("/ws/webrtc?peer={peer}&type=data");
        let session = state.sessions.issue();

        // Issue a full-scope rider token to verify every scope is still refused (403).
        let now = super::super::calls::now_ms() / 1000;
        let rider = {
            let mut store = state.rider_tokens.lock().await;
            let all_scopes: Vec<String> = crate::server::rider_auth::RIDER_SCOPES
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            let (tok, _) = store
                .issue(
                    "aa".repeat(32),
                    vec!["bb".repeat(32)],
                    Some("ws-webrtc-auth-test".to_string()),
                    3600,
                    "cc".repeat(32),
                    None,
                    None,
                    now,
                    all_scopes,
                )
                .await
                .expect("issue rider");
            tok
        };

        // No token, wrong token, and query-only tokens get 401.
        assert_eq!(
            json_response(&state, Method::GET, &uri, None, None).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            json_response(&state, Method::GET, &uri, Some("wrong"), None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            json_response(
                &state,
                Method::GET,
                &format!("{uri}&token={session}"),
                None,
                None
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            json_response(
                &state,
                Method::GET,
                &format!("{uri}&token={}", state.api_token),
                None,
                None
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );

        // Session token and full-scope rider token get 403.
        assert_eq!(
            json_response(&state, Method::GET, &uri, Some(&session), None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            json_response(&state, Method::GET, &uri, Some(&rider), None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );

        // HEAD bypasses Method::GET in middleware, so the handler check must return 403.
        assert_eq!(
            json_response(&state, Method::HEAD, &uri, Some(&session), None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );

        // Durable bearer (alone, and alongside an ignored ?token=) reaches the handler.
        let durable_status = json_response(&state, Method::GET, &uri, Some(&state.api_token), None)
            .await
            .0;
        assert_ne!(durable_status, StatusCode::UNAUTHORIZED);
        assert_ne!(durable_status, StatusCode::FORBIDDEN);

        let with_query_tok = json_response(
            &state,
            Method::GET,
            &format!("{uri}&token=ignored"),
            Some(&state.api_token),
            None,
        )
        .await
        .0;
        assert_ne!(with_query_tok, StatusCode::UNAUTHORIZED);
        assert_ne!(with_query_tok, StatusCode::FORBIDDEN);
    }

    // Test 2: Origin check refuses foreign and `null` origins; loopback passes.
    #[tokio::test]
    async fn ws_webrtc_refuses_foreign_origin() {
        let (state, _dir, _id) = state_with_call(true).await;
        let uri = format!("/ws/webrtc?peer={}", hex::encode(PEER.as_bytes()));
        let token = Some(state.api_token.as_str());

        for origin in ["https://evil.example", "null"] {
            let (status, body) =
                json_response(&state, Method::GET, &uri, token, Some(origin)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{origin}");
            assert_eq!(body["reason"], "origin_not_allowed", "{origin}: {body}");
        }
        for loopback in ["http://127.0.0.1:12700", "http://[::1]:12700"] {
            let (status, _) = json_response(&state, Method::GET, &uri, token, Some(loopback)).await;
            assert_ne!(status, StatusCode::FORBIDDEN, "{loopback}");
        }
    }

    // Test 20: Without the voice feature, durable gets 501 (with or without peer) and session 403.
    #[cfg(not(feature = "voice"))]
    #[tokio::test]
    async fn ws_webrtc_is_501_without_the_voice_feature() {
        let (state, _dir, _id) = state_with_call(true).await;
        let token = Some(state.api_token.as_str());
        let with_peer = format!("/ws/webrtc?peer={}", hex::encode(PEER.as_bytes()));

        for uri in [with_peer.as_str(), "/ws/webrtc"] {
            let (status, body) = json_response(&state, Method::GET, uri, token, None).await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{uri}");
            assert_eq!(body["reason"], "voice_not_built", "{uri}: {body}");
        }

        let session = state.sessions.issue();
        let (status, _) =
            json_response(&state, Method::GET, "/ws/webrtc", Some(&session), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}
