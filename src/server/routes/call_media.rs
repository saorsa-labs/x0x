//! `GET /calls/:id/media`: a WebSocket carrying one accepted call's media.
//!
//! The route takes a call id, never a peer: only a call that passed the
//! `call_gate_*` checks and was answered can carry media, and the peer comes
//! from the call record. One binary message is one media frame.

use super::super::auth::is_allowed_loopback_origin;
use super::super::rider_auth::ActorContext;
use super::super::state::AppState;
use super::super::{api_error, api_error_with_reason};
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::sync::Arc;

/// Query parameters for `GET /calls/:id/media`.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct CallMediaParams {
    /// Media lane: `audio` (default), `data` or `rtcp`.
    #[serde(default)]
    r#type: Option<String>,
}

/// GET /calls/:id/media — attach to an accepted call's media.
pub(in crate::server) async fn call_media(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(params): Query<CallMediaParams>,
    Extension(actor): Extension<ActorContext>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if !actor.is_durable_owner() {
        return api_error(
            StatusCode::FORBIDDEN,
            "call media requires the durable API token",
        )
        .into_response();
    }
    if !headers
        .get_all(header::ORIGIN)
        .iter()
        .all(is_allowed_loopback_origin)
    {
        return api_error_with_reason(
            StatusCode::FORBIDDEN,
            "origin is not a loopback address",
            "origin_not_allowed",
        )
        .into_response();
    }
    attach(state, id, params.r#type, ws).await
}

#[cfg(not(feature = "voice"))]
async fn attach(
    _state: Arc<AppState>,
    _id: String,
    _lane: Option<String>,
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
    use super::super::super::ws::WS_UPGRADE_HANDOFF;
    use super::super::calls::{
        broadcast_call_events, call_error_response, now_ms, refusal_response,
    };
    use super::*;
    use crate::calls::CallError;
    use crate::identity::AgentId;
    use crate::voice::{AudioLaneMode, VoiceLaneError, X0xLinkTransport};
    use axum::extract::ws::{close_code, CloseFrame, Message, WebSocket};
    use bytes::Bytes;
    use futures::{Sink, SinkExt as _, Stream, StreamExt as _};
    use saorsa_webrtc_core::datagram_lane::{AudioDatagram, MAX_DATAGRAM_PAYLOAD};
    use saorsa_webrtc_core::link_transport::{LinkTransport, StreamType};
    use std::collections::VecDeque;
    use std::future::Future;
    use std::time::Duration;
    use tokio::sync::broadcast::error::RecvError;
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;

    /// Largest media frame. Matches the link transport's frame bound.
    const MAX_FRAME_BYTES: usize = 1024 * 1024;

    /// Frames one direction may queue: about 1.3 s of 20 ms audio.
    const MAX_QUEUED_FRAMES: usize = 64;

    /// Payload bytes one direction may queue.
    const MAX_QUEUED_BYTES: usize = 4 * 1024 * 1024;

    /// Pause after a failed link send. The link refuses sends while its lane
    /// backs off from a peer that has not attached.
    const SEND_RETRY_PAUSE: Duration = Duration::from_millis(500);

    /// How often a live session re-runs the media gate. Revocations also
    /// trigger it at once; the timer covers trust, ACL and expiry changes.
    const REGATE_INTERVAL: Duration = Duration::from_secs(1);

    /// Bound on telling the client why the session closed.
    const CLOSE_SEND_BOUND: Duration = Duration::from_secs(1);

    type Closed = (u16, &'static str);

    const CALL_ENDED: Closed = (close_code::NORMAL, "call ended");
    const CLIENT_GONE: Closed = (close_code::NORMAL, "client closed");
    const UNREADABLE: Closed = (close_code::PROTOCOL, "message is unreadable or too large");
    const PEER_REFUSED: Closed = (close_code::POLICY, "peer no longer permitted");
    const SHUTTING_DOWN: Closed = (close_code::AWAY, "daemon shutting down");
    const LINK_CLOSED: Closed = (close_code::ERROR, "media link closed");
    const NOT_BINARY: Closed = (close_code::UNSUPPORTED, "media frames must be binary");
    const EMPTY_FRAME: Closed = (close_code::INVALID, "media frame is empty");
    const FRAME_TOO_LARGE: Closed = (close_code::SIZE, "media frame is too large");
    const BAD_AUDIO: Closed = (close_code::INVALID, "audio frame header is invalid");

    fn parse_lane(name: Option<&str>) -> Option<StreamType> {
        match name.unwrap_or("audio") {
            "audio" => Some(StreamType::Audio),
            "data" => Some(StreamType::Data),
            "rtcp" => Some(StreamType::RtcpFeedback),
            _ => None,
        }
    }

    pub(super) async fn attach(
        state: Arc<AppState>,
        id: String,
        lane: Option<String>,
        ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    ) -> Response {
        let Some(lane) = parse_lane(lane.as_deref()) else {
            return api_error(StatusCode::BAD_REQUEST, "type must be audio, data or rtcp")
                .into_response();
        };
        let admitted = state.calls.lock().await.media_session(&id);
        let (peer, ended) = match admitted {
            Ok(session) => session,
            Err(e @ CallError::InvalidState(_)) => {
                return api_error_with_reason(
                    StatusCode::CONFLICT,
                    e.to_string(),
                    "call_not_accepted",
                )
                .into_response();
            }
            Err(e) => return call_error_response(&e),
        };
        let ws = match ws {
            Ok(ws) => ws,
            Err(e) => return api_error(e.status(), e.body_text()).into_response(),
        };
        if let Err(refusal) = state.agent.call_media_gate(&peer).await {
            return refusal_response(refusal);
        }
        let mode = if lane == StreamType::Audio {
            AudioLaneMode::Datagram
        } else {
            AudioLaneMode::Reliable
        };
        let mut link =
            X0xLinkTransport::new(Arc::clone(&state.agent), peer).with_audio_lane_mode(mode);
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

        // The upgrade callback must not own `AppState` (see
        // `ws::detach_ws_session`), so a drained task owns the session.
        let (socket_tx, socket_rx) = tokio::sync::oneshot::channel();
        let (link_tx, link_rx) = tokio::sync::oneshot::channel::<X0xLinkTransport>();
        let session_state = Arc::clone(&state);
        let _ = state.spawn_detached(async move {
            let Ok(mut link) = link_rx.await else {
                return;
            };
            if let Ok(Ok(socket)) = tokio::time::timeout(WS_UPGRADE_HANDOFF, socket_rx).await {
                run_session(&session_state, socket, &link, lane, &id, peer, ended).await;
            }
            let _ = link.stop().await;
        });
        // A refused task drops `link_rx`, which hands the link back.
        if let Err(mut link) = link_tx.send(link) {
            let _ = link.stop().await;
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "daemon is shutting down")
                .into_response();
        }
        ws.max_message_size(MAX_FRAME_BYTES)
            .max_frame_size(MAX_FRAME_BYTES)
            .on_upgrade(move |socket| async move {
                let _ = socket_tx.send(socket);
            })
    }

    async fn run_session(
        state: &AppState,
        socket: WebSocket,
        link: &X0xLinkTransport,
        lane: StreamType,
        id: &str,
        peer: AgentId,
        ended: CancellationToken,
    ) {
        let (mut sink, stream) = socket.split();
        let closed = async {
            tokio::select! {
                biased;
                () = ended.cancelled() => CALL_ENDED,
                () = state.shutdown_started.cancelled() => SHUTTING_DOWN,
                () = peer_refused(&state.agent, &peer) => PEER_REFUSED,
            }
        };
        let (code, reason) = run_bridge(
            link,
            lane,
            stream,
            &mut sink,
            mark_media_flowing(state, id),
            closed,
        )
        .await;
        tracing::info!(target: "x0x::calls", call_id = id, code, reason, "call media closed");
        let close = Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }));
        let _ = tokio::time::timeout(CLOSE_SEND_BOUND, sink.send(close)).await;
    }

    async fn mark_media_flowing(state: &AppState, id: &str) {
        let event = state.calls.lock().await.media_flowing(id, now_ms());
        broadcast_call_events(state, event.into_iter().collect());
    }

    /// Resolves when `peer` stops passing the media gate.
    async fn peer_refused(agent: &crate::Agent, peer: &AgentId) {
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
                tracing::warn!(
                    target: "x0x::calls",
                    peer = %hex::encode(peer.as_bytes()),
                    reason = ?refusal,
                    "call media peer no longer passes the gate"
                );
                return;
            }
        }
    }

    /// Why a client frame cannot go on `lane`, if it cannot.
    ///
    /// The datagram lane drops audio that is not an `AudioDatagram` or does
    /// not fit one packet, while the reliable lane carries it. Checking here
    /// gives the client the same answer on both.
    fn frame_fault(lane: StreamType, frame: &[u8]) -> Option<Closed> {
        let max = if lane == StreamType::Audio {
            MAX_DATAGRAM_PAYLOAD
        } else {
            MAX_FRAME_BYTES
        };
        if frame.is_empty() {
            Some(EMPTY_FRAME)
        } else if frame.len() > max {
            Some(FRAME_TOO_LARGE)
        } else if lane == StreamType::Audio
            && AudioDatagram::decode(Bytes::copy_from_slice(frame)).is_err()
        {
            Some(BAD_AUDIO)
        } else {
            None
        }
    }

    #[derive(Default)]
    struct Queued {
        frames: VecDeque<Vec<u8>>,
        bytes: usize,
    }

    /// Bounded single-consumer frame queue that drops its oldest frames when
    /// full: late media is worth less than fresh media.
    #[derive(Default)]
    struct FrameQueue {
        queued: std::sync::Mutex<Queued>,
        ready: Notify,
    }

    impl FrameQueue {
        fn lock(&self) -> std::sync::MutexGuard<'_, Queued> {
            self.queued
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        fn push(&self, frame: Vec<u8>) {
            {
                let mut q = self.lock();
                q.bytes += frame.len();
                q.frames.push_back(frame);
                while q.frames.len() > MAX_QUEUED_FRAMES || q.bytes > MAX_QUEUED_BYTES {
                    let Some(stale) = q.frames.pop_front() else {
                        break;
                    };
                    q.bytes -= stale.len();
                }
            }
            self.ready.notify_one();
        }

        async fn pop(&self) -> Vec<u8> {
            loop {
                {
                    let mut q = self.lock();
                    if let Some(frame) = q.frames.pop_front() {
                        q.bytes -= frame.len();
                        return frame;
                    }
                }
                self.ready.notified().await;
            }
        }
    }

    /// Move frames between the client socket and the call's link until
    /// either side or `closed` ends the session. `on_media` runs once, when
    /// the first frame has been sent or received on the link.
    async fn run_bridge<L, S, E, K>(
        link: &L,
        lane: StreamType,
        mut stream: S,
        sink: &mut K,
        on_media: impl Future<Output = ()>,
        closed: impl Future<Output = Closed>,
    ) -> Closed
    where
        L: LinkTransport,
        S: Stream<Item = Result<Message, E>> + Unpin,
        K: Sink<Message> + Unpin,
    {
        let Ok(peer) = link.default_peer() else {
            return LINK_CLOSED;
        };
        let to_link = FrameQueue::default();
        let to_client = FrameQueue::default();
        let flowing = Notify::new();

        let read_client = async {
            loop {
                match stream.next().await {
                    Some(Ok(Message::Binary(frame))) => {
                        if let Some(fault) = frame_fault(lane, &frame) {
                            return fault;
                        }
                        to_link.push(frame);
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    Some(Ok(Message::Text(_))) => return NOT_BINARY,
                    Some(Err(_)) => return UNREADABLE,
                    Some(Ok(Message::Close(_))) | None => return CLIENT_GONE,
                }
            }
        };
        let write_link = async {
            loop {
                let frame = to_link.pop().await;
                match link.send(&peer, lane, &frame).await {
                    Ok(()) => flowing.notify_one(),
                    Err(e) => {
                        tracing::debug!(target: "x0x::calls", error = %e, "media frame not sent");
                        tokio::time::sleep(SEND_RETRY_PAUSE).await;
                    }
                }
            }
        };
        let read_link = async {
            loop {
                match link.receive().await {
                    Ok((_, received, frame)) if received == lane => {
                        flowing.notify_one();
                        to_client.push(frame);
                    }
                    Ok(_) => {}
                    Err(_) => return LINK_CLOSED,
                }
            }
        };
        let write_client = async {
            loop {
                let frame = to_client.pop().await;
                if sink.send(Message::Binary(frame)).await.is_err() {
                    return CLIENT_GONE;
                }
            }
        };
        let report_media = async {
            flowing.notified().await;
            on_media.await;
            std::future::pending::<Closed>().await
        };
        tokio::select! {
            biased;
            why = closed => why,
            why = report_media => why,
            why = read_client => why,
            why = write_client => why,
            why = read_link => why,
            why = write_link => why,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::super::tests::{durable_ws_request, serve, state_with_call, PEER};
        use super::*;
        use crate::calls::CallState;
        use async_trait::async_trait;
        use saorsa_webrtc_core::link_transport::{LinkTransportError, PeerConnection};
        use std::net::SocketAddr;
        use tokio::sync::mpsc;
        use tokio_tungstenite::tungstenite;

        const WAIT: Duration = Duration::from_secs(10);

        fn audio_frame(seq: u32) -> Vec<u8> {
            AudioDatagram {
                seq,
                timestamp_ms: 20 * u64::from(seq),
                flags: 0,
                payload: Bytes::from_static(b"opus"),
            }
            .encode()
            .expect("encode audio")
            .to_vec()
        }

        struct FakeLink {
            sent: mpsc::UnboundedSender<(StreamType, Vec<u8>)>,
            inbound: tokio::sync::Mutex<mpsc::UnboundedReceiver<(StreamType, Vec<u8>)>>,
        }

        fn fake_peer() -> PeerConnection {
            PeerConnection {
                peer_id: "peer".to_owned(),
                remote_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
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

        #[tokio::test]
        async fn frames_cross_both_ways_and_activate_the_call() {
            let (state, _dir, id) = state_with_call(true).await;
            let (sent_tx, mut sent) = mpsc::unbounded_channel();
            let (inbound_tx, inbound) = mpsc::unbounded_channel();
            let link = FakeLink {
                sent: sent_tx,
                inbound: tokio::sync::Mutex::new(inbound),
            };
            let (client_tx, client_rx) =
                futures::channel::mpsc::unbounded::<Result<Message, axum::Error>>();
            let (mut sink, mut to_client) = futures::channel::mpsc::unbounded::<Message>();
            let mut events = state.broadcast_tx.subscribe();
            let ended = state
                .calls
                .lock()
                .await
                .media_session(&id)
                .expect("accepted call")
                .1;

            let closed = async {
                ended.cancelled().await;
                CALL_ENDED
            };
            let session = run_bridge(
                &link,
                StreamType::Audio,
                client_rx,
                &mut sink,
                mark_media_flowing(&state, &id),
                closed,
            );
            let drive = async {
                client_tx
                    .unbounded_send(Ok(Message::Binary(audio_frame(1))))
                    .expect("client frame");
                assert_eq!(sent.recv().await, Some((StreamType::Audio, audio_frame(1))));
                let event = events.recv().await.expect("call.state event");
                assert_eq!(event.data["state"], "active");

                inbound_tx
                    .send((StreamType::Video, vec![9]))
                    .expect("other lane");
                inbound_tx
                    .send((StreamType::Audio, audio_frame(2)))
                    .expect("peer frame");
                assert_eq!(
                    to_client.next().await,
                    Some(Message::Binary(audio_frame(2))),
                    "a frame from another lane must not reach the client"
                );
                state
                    .calls
                    .lock()
                    .await
                    .hangup(&id, now_ms())
                    .expect("hangup");
                std::future::pending::<()>().await;
            };
            let why = tokio::time::timeout(WAIT, async {
                tokio::select! {
                    why = session => why,
                    () = drive => unreachable!("drive never finishes"),
                }
            })
            .await
            .expect("hangup closes the session");
            assert_eq!(why, CALL_ENDED);
        }

        #[test]
        fn invalid_frames_are_refused_per_lane() {
            assert_eq!(frame_fault(StreamType::Audio, &audio_frame(1)), None);
            assert_eq!(
                frame_fault(StreamType::Audio, b"raw opus!!!!"),
                Some(BAD_AUDIO)
            );
            assert_eq!(
                frame_fault(StreamType::Audio, &vec![1; MAX_DATAGRAM_PAYLOAD + 1]),
                Some(FRAME_TOO_LARGE)
            );
            assert_eq!(frame_fault(StreamType::Data, &[]), Some(EMPTY_FRAME));
            assert_eq!(frame_fault(StreamType::Data, &[0]), None);
            assert_eq!(
                frame_fault(StreamType::Data, &vec![0; MAX_FRAME_BYTES]),
                None
            );
            assert_eq!(
                frame_fault(StreamType::Data, &vec![0; MAX_FRAME_BYTES + 1]),
                Some(FRAME_TOO_LARGE)
            );
        }

        #[test]
        fn video_is_not_a_lane() {
            assert_eq!(parse_lane(None), Some(StreamType::Audio));
            assert_eq!(parse_lane(Some("rtcp")), Some(StreamType::RtcpFeedback));
            assert_eq!(parse_lane(Some("video")), None);
        }

        #[tokio::test]
        async fn a_full_queue_drops_the_oldest_frames() {
            let queue = FrameQueue::default();
            for n in 0..=MAX_QUEUED_FRAMES {
                queue.push(vec![u8::try_from(n).expect("small"); 1]);
            }
            assert_eq!(queue.pop().await, vec![1]);

            let queue = FrameQueue::default();
            for n in 0..5u8 {
                queue.push(vec![n; MAX_FRAME_BYTES]);
            }
            assert_eq!(queue.pop().await[0], 1);
            assert_eq!(
                queue.queued.lock().expect("queue").bytes,
                MAX_QUEUED_BYTES - MAX_FRAME_BYTES
            );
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

        async fn refused(request: tungstenite::handshake::client::Request) -> (u16, String) {
            match tokio_tungstenite::connect_async(request).await {
                Err(tungstenite::Error::Http(resp)) => {
                    let status = resp.status().as_u16();
                    let body: serde_json::Value =
                        serde_json::from_slice(resp.body().as_deref().unwrap_or_default())
                            .expect("JSON error body");
                    (
                        status,
                        body["reason"].as_str().unwrap_or_default().to_owned(),
                    )
                }
                other => panic!("upgrade must be refused: {other:?}"),
            }
        }

        #[tokio::test]
        async fn one_session_per_agent_and_hangup_closes_it() {
            let (state, _dir, id) = state_with_call(true).await;
            let addr = serve(Arc::clone(&state)).await;
            let request = || durable_ws_request(&state, addr, &id);

            let (mut ws, _) = tokio_tungstenite::connect_async(request())
                .await
                .expect("attach");
            assert_eq!(refused(request()).await, (409, "media_busy".to_owned()));
            assert_eq!(
                state.calls.lock().await.get(&id).expect("call").state,
                CallState::Connecting,
                "attaching alone is not media"
            );

            state
                .calls
                .lock()
                .await
                .hangup(&id, now_ms())
                .expect("hangup");
            assert_eq!(close_code_of(&mut ws).await, close_code::NORMAL);
            assert_eq!(
                refused(request()).await,
                (409, "call_not_accepted".to_owned())
            );
            tokio::time::timeout(WAIT, async {
                loop {
                    let acceptor = state
                        .agent
                        .register_stream_acceptor(crate::streams::StreamProtocol::WebRtcV1);
                    if acceptor.is_ok() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the closed session releases the media acceptor");
        }

        #[tokio::test]
        async fn attaching_during_shutdown_is_503_and_releases_the_link() {
            let (state, _dir, id) = state_with_call(true).await;
            let addr = serve(Arc::clone(&state)).await;
            drop(state.detached_tasks.lock().expect("tasks").take());

            let (status, _) = refused(durable_ws_request(&state, addr, &id)).await;
            assert_eq!(status, 503);
            state
                .agent
                .register_stream_acceptor(crate::streams::StreamProtocol::WebRtcV1)
                .expect("the media acceptor is free");
        }

        #[tokio::test]
        async fn losing_trust_closes_the_session_and_blocks_reattach() {
            let (state, _dir, id) = state_with_call(true).await;
            let addr = serve(Arc::clone(&state)).await;
            let (mut ws, _) =
                tokio_tungstenite::connect_async(durable_ws_request(&state, addr, &id))
                    .await
                    .expect("attach");

            state
                .agent
                .contacts()
                .write()
                .await
                .set_trust(&PEER, crate::contacts::TrustLevel::Blocked);
            assert_eq!(close_code_of(&mut ws).await, close_code::POLICY);
            let (status, _) = refused(durable_ws_request(&state, addr, &id)).await;
            assert_eq!(status, 403);
        }

        #[tokio::test]
        async fn a_text_frame_closes_the_session() {
            let (state, _dir, id) = state_with_call(true).await;
            let addr = serve(Arc::clone(&state)).await;
            let (mut ws, _) =
                tokio_tungstenite::connect_async(durable_ws_request(&state, addr, &id))
                    .await
                    .expect("attach");
            ws.send(tungstenite::Message::Text("hi".into()))
                .await
                .expect("send text");
            assert_eq!(close_code_of(&mut ws).await, close_code::UNSUPPORTED);
        }

        #[tokio::test]
        async fn a_ringing_or_unknown_call_carries_no_media() {
            let (state, _dir, id) = state_with_call(false).await;
            let addr = serve(Arc::clone(&state)).await;
            assert_eq!(
                refused(durable_ws_request(&state, addr, &id)).await,
                (409, "call_not_accepted".to_owned())
            );
            let (status, _) = refused(durable_ws_request(&state, addr, &"ee".repeat(16))).await;
            assert_eq!(status, 404);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calls::MediaKinds;
    use crate::identity::{AgentId, MachineId};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    use tokio_tungstenite::tungstenite::handshake::client::Request as WsRequest;
    use tower::ServiceExt as _;

    pub(super) const PEER: AgentId = AgentId([0x5A; 32]);

    /// Offline daemon state holding one incoming call from a trusted peer.
    pub(super) async fn state_with_call(
        accepted: bool,
    ) -> (Arc<AppState>, tempfile::TempDir, String) {
        let (state, dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        state
            .agent
            .insert_discovered_agent_for_testing(crate::DiscoveredAgent {
                self_name: None,
                cert_digest: None,
                agent_id: PEER,
                machine_id: MachineId([0x5B; 32]),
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
        state.agent.set_contact_trusted_for_testing(PEER).await;
        let id = "c1".repeat(16);
        let media = MediaKinds {
            audio: true,
            video: false,
        };
        {
            let mut calls = state.calls.lock().await;
            calls.on_invite(PEER, Ok(()), &id, media, 1);
            if accepted {
                calls.accept(&id, 2).expect("accept");
            }
        }
        (state, dir, id)
    }

    fn app(state: Arc<AppState>) -> axum::Router {
        axum::Router::new()
            .route("/calls/:id/media", axum::routing::get(call_media))
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                crate::server::auth::auth_middleware,
            ))
            .with_state(state)
    }

    #[cfg_attr(not(feature = "voice"), allow(dead_code))]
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

    #[cfg_attr(not(feature = "voice"), allow(dead_code))]
    pub(super) fn durable_ws_request(
        state: &AppState,
        addr: std::net::SocketAddr,
        id: &str,
    ) -> WsRequest {
        let mut request = format!("ws://{addr}/calls/{id}/media?type=audio")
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

    async fn status_of(
        state: &Arc<AppState>,
        uri: &str,
        bearer: Option<&str>,
        origin: Option<&str>,
    ) -> StatusCode {
        let mut request = axum::http::Request::get(uri);
        if let Some(token) = bearer {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        app(Arc::clone(state))
            .oneshot(request.body(axum::body::Body::empty()).expect("request"))
            .await
            .expect("router answers")
            .status()
    }

    #[tokio::test]
    async fn media_requires_the_durable_owner_token() {
        let (state, _dir, id) = state_with_call(true).await;
        let uri = format!("/calls/{id}/media");
        let session = state.sessions.issue();
        assert_eq!(
            status_of(&state, &uri, None, None).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status_of(&state, &uri, Some("wrong"), None).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status_of(&state, &format!("{uri}?token={session}"), None, None).await,
            StatusCode::UNAUTHORIZED,
            "a session token in the URL must not open media"
        );
        assert_eq!(
            status_of(&state, &uri, Some(&session), None).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn a_foreign_origin_is_refused() {
        let (state, _dir, id) = state_with_call(true).await;
        let uri = format!("/calls/{id}/media");
        let token = Some(state.api_token.as_str());
        for origin in ["https://evil.example", "null"] {
            assert_eq!(
                status_of(&state, &uri, token, Some(origin)).await,
                StatusCode::FORBIDDEN,
                "{origin}"
            );
        }
        assert_ne!(
            status_of(&state, &uri, token, Some("http://127.0.0.1:12700")).await,
            StatusCode::FORBIDDEN
        );
    }

    #[cfg(not(feature = "voice"))]
    #[tokio::test]
    async fn media_is_501_without_the_voice_feature() {
        let (state, _dir, id) = state_with_call(true).await;
        assert_eq!(
            status_of(
                &state,
                &format!("/calls/{id}/media"),
                Some(&state.api_token),
                None
            )
            .await,
            StatusCode::NOT_IMPLEMENTED
        );
    }

    #[cfg(feature = "voice")]
    #[tokio::test]
    async fn an_unknown_lane_is_a_bad_request() {
        let (state, _dir, id) = state_with_call(true).await;
        assert_eq!(
            status_of(
                &state,
                &format!("/calls/{id}/media?type=video"),
                Some(&state.api_token),
                None
            )
            .await,
            StatusCode::BAD_REQUEST
        );
    }
}
