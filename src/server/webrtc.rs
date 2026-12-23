//! One owner WebSocket shares the existing WebRtcV1 transport's one-to-one scope.
use axum::http::StatusCode;

#[cfg(not(feature = "voice"))]
pub(super) async fn upgrade() -> (StatusCode, &'static str) {
    (
        StatusCode::NOT_IMPLEMENTED,
        "x0xd requires --features voice",
    )
}

#[cfg(feature = "voice")]
pub(super) async fn upgrade(
    ws: axum::extract::WebSocketUpgrade,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<super::AppState>>,
    axum::extract::Query(query): axum::extract::Query<Params>,
) -> Result<axum::response::Response, StatusCode> {
    use crate::voice::{VoiceLaneError, X0xLinkTransport};
    use axum::extract::ws::Message;
    use saorsa_webrtc_core::link_transport::{LinkTransport, StreamType};

    let id = super::parse_agent_id_hex(&query.peer).map_err(|_| StatusCode::BAD_REQUEST)?;
    let kind = match query.r#type.as_deref().unwrap_or("data") {
        "data" => StreamType::Data,
        "audio" => StreamType::Audio,
        "video" => StreamType::Video,
        "screen" => StreamType::Screen,
        "rtcp" => StreamType::RtcpFeedback,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let mut link = X0xLinkTransport::new(state.agent.clone(), id);
    link.start_lane().await.map_err(|e| match e {
        VoiceLaneError::SessionConflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    })?;
    let peer = link
        .default_peer()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let shutdown = state.shutdown_started.clone();
    Ok(ws
        .max_message_size(1024 * 1024)
        .on_upgrade(move |mut socket| async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    frame = socket.recv() => match frame {
                        Some(Ok(Message::Binary(bytes))) if !bytes.is_empty() => {
                            if link.send(&peer, kind, &bytes).await.is_err() { break; }
                        }
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                        _ => break,
                    },
                    inbound = link.receive() => {
                        let Ok((sender, ty, bytes)) = inbound else { break };
                        // The acceptor receives every WebRtcV1 stream on this agent.
                        if sender.peer_id != peer.peer_id || ty != kind { continue; }
                        if socket.send(Message::Binary(bytes)).await.is_err() { break; }
                    }
                }
            }
            let _ = link.stop().await;
        }))
}

#[cfg(feature = "voice")]
#[derive(serde::Deserialize)]
pub(super) struct Params {
    peer: String,
    r#type: Option<String>,
}
