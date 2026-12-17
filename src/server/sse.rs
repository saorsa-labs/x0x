//! SSE (Server-Sent Events) handlers for the x0x daemon.
//!
//! Extracted from `server/mod.rs` (#125 / WS1.4) as a mechanical move:
//! the `/events`, `/presence/events`, `/direct/events`, and `/peers/events`
//! stream handlers plus the `SseEvent` broadcast type. Handlers are
//! `pub(super)` — wired into the router by the parent module.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::sse::{Event, Sse};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Serialize;

use super::api_error;
use super::routes::{discovered_agent_entry, DiscoveredAgentEntry};
use super::state::AppState;

/// SSE event broadcast to connected clients.
#[derive(Debug, Clone, Serialize)]
pub(super) struct SseEvent {
    /// Event type: "message", "peer:connected", "peer:disconnected".
    #[serde(rename = "type")]
    pub(super) event_type: String,
    /// Event payload (JSON value).
    pub(super) data: serde_json::Value,
}

/// GET /events — Server-Sent Events stream.
pub(super) async fn events_sse(
    State(state): State<Arc<AppState>>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>>> {
    tracing::info!("[6/6 x0xd] SSE client connected to /events");
    let mut rx = state.broadcast_tx.subscribe();
    let mut shutdown_rx = state.shutdown_notify.subscribe();
    let stream = async_stream::stream! {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    tracing::info!("[6/6 x0xd] SSE client closing due to daemon shutdown");
                    break;
                }
                result = rx.recv() => {
                    match result {
                        Ok(event) => {
                            tracing::info!(
                                event_type = %event.event_type,
                                "[6/6 x0xd] SSE delivering event to client"
                            );
                            let data = serde_json::to_string(&event).unwrap_or_default();
                            yield Ok(Event::default().event(event.event_type).data(data));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(skipped, "[6/6 x0xd] SSE client lagged behind broadcast stream");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    };
    Sse::new(stream)
}

/// GET /presence/events
///
/// Server-Sent Events stream of presence online/offline events.
/// Each event is a JSON object: `{"event":"online"|"offline","agent_id":"<hex>"}`.
///
/// We derive events from the same discovery cache that powers `/presence/online`
/// so this stream reflects what local callers actually see as "online".
pub(super) async fn presence_events(
    State(state): State<Arc<AppState>>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>>> {
    let mut shutdown_rx = state.shutdown_notify.subscribe();
    let stream = async_stream::stream! {
        use std::collections::HashMap;

        let mut previous: HashMap<String, DiscoveredAgentEntry> = HashMap::new();
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = interval.tick() => {
                    let current_entries: Vec<DiscoveredAgentEntry> = match state.agent.discovered_agents().await {
                        Ok(agents) => agents.into_iter().map(discovered_agent_entry).collect(),
                        Err(_) => Vec::new(),
                    };

                    let current: HashMap<String, DiscoveredAgentEntry> = current_entries
                        .into_iter()
                        .map(|entry| (entry.agent_id.clone(), entry))
                        .collect();

                    for (agent_id, entry) in &current {
                        if !previous.contains_key(agent_id) {
                            let reachable = Some(!entry.addresses.is_empty());
                            let data = serde_json::json!({
                                "event": "online",
                                "agent_id": agent_id,
                                "reachable": reachable
                            })
                            .to_string();
                            yield Ok::<Event, std::convert::Infallible>(
                                Event::default().event("presence").data(data),
                            );
                        }
                    }

                    for agent_id in previous.keys() {
                        if !current.contains_key(agent_id) {
                            let data = serde_json::json!({
                                "event": "offline",
                                "agent_id": agent_id
                            })
                            .to_string();
                            yield Ok::<Event, std::convert::Infallible>(
                                Event::default().event("presence").data(data),
                            );
                        }
                    }

                    previous = current;
                }
            }
        }
    };
    Sse::new(stream)
}

/// Decide whether a live direct message should be emitted on `/direct/events`
/// or `/ws/direct`, returning its stream `content_type` when accepted.
///
/// Protocol frames are never stored in DM history, so they bypass the backfill
/// dedupe set whether dropped or opted in; otherwise a protocol frame arriving
/// in the backfill overlap window would miss `dedupe`, clear it early, and
/// emit overlapping chat rows twice.
pub(super) fn accept_live_direct_message(
    msg: &crate::direct::DirectMessage,
    include_protocol: bool,
    dedupe: &mut Option<std::collections::HashSet<[u8; 32]>>,
) -> Option<&'static str> {
    let class = crate::history::classify::classify_dm_content(&msg.payload);
    if class.is_protocol {
        return include_protocol.then_some(class.content_type);
    }
    if let Some(set) = dedupe.as_mut() {
        let h = *blake3::hash(&msg.payload).as_bytes();
        if set.remove(&h) {
            if set.is_empty() {
                *dedupe = None;
            }
            return None;
        }
        *dedupe = None;
    }
    Some(class.content_type)
}

fn direct_message_event_data_with_type(
    msg: &crate::direct::DirectMessage,
    content_type: &'static str,
) -> serde_json::Value {
    let mut data = serde_json::json!({
        "sender": hex::encode(msg.sender.as_bytes()),
        "machine_id": hex::encode(msg.machine_id.as_bytes()),
        "payload": BASE64.encode(&msg.payload),
        "content_type": content_type,
        "received_at": msg.received_at,
        "verified": msg.verified,
        "trust_decision": msg.trust_decision.as_ref().map(|d| d.to_string())
    });
    if let Some(origin) = &msg.observed_origin {
        if let (Some(obj), Ok(value)) = (data.as_object_mut(), serde_json::to_value(origin)) {
            obj.insert("observed_origin".to_string(), value);
        }
    }
    data
}

fn history_direct_message_event_data(
    record: &crate::history::HistoryRecord,
    content_type: &'static str,
) -> serde_json::Value {
    serde_json::json!({
        "sender": record.author_agent,
        "machine_id": record.author_machine,
        "payload": BASE64.encode(&record.payload),
        "content_type": content_type,
        "received_at": record.seen_at_ms,
        "verified": matches!(
            record.provenance,
            crate::history::Provenance::VerifiedEnvelope
        ),
        "direction": record.direction.as_str(),
    })
}

/// Serialize a received [`crate::direct::DirectMessage`] into the JSON
/// payload carried by the `/direct/events` SSE `direct_message` event.
///
/// `observed_origin` is inserted only when the message carries the opt-in
/// coarsened origin token — when the token is absent the key never appears,
/// not even as `null`. The token never reaches gossip, announcements, or
/// `/peers`.
#[cfg(test)]
fn direct_message_event_data(msg: &crate::direct::DirectMessage) -> serde_json::Value {
    let class = crate::history::classify::classify_dm_content(&msg.payload);
    direct_message_event_data_with_type(msg, class.content_type)
}

/// Query parameters for `GET /direct/events` (ADR-0023 §7 backfill).
#[derive(Debug, serde::Deserialize)]
pub(super) struct DirectEventsParams {
    /// Replay up to N stored DM rows as `history_direct_message` events,
    /// then a `live` event, then the live stream.
    backfill: Option<usize>,
    /// Opt in to daemon-internal protocol frames (`"protocol/*"`).
    /// Defaults to `false`.
    #[serde(default)]
    include_protocol: bool,
}

/// GET /direct/events — SSE stream of incoming direct messages.
pub(super) async fn direct_events_sse(
    State(state): State<Arc<AppState>>,
    axum::extract::Query(params): axum::extract::Query<DirectEventsParams>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>>> {
    tracing::info!("[6/6 x0xd] SSE client connected to /direct/events");
    // Live tap FIRST (ADR-0023 seam rule), then the stored backfill.
    let mut rx = state.agent.subscribe_direct();
    let mut shutdown_rx = state.shutdown_notify.subscribe();

    // Stored rows are fetched up-front so the live tap above is already
    // established while the blocking query runs. Author refusal is NOT
    // decided here: a slow client can pause between events, and the check
    // must see the revocation state at the moment each event is emitted.
    let mut backfill_records: Option<Vec<crate::history::HistoryRecord>> = None;
    if let Some(limit) = params.backfill {
        if let Some(history) = state.agent.history() {
            let store = std::sync::Arc::clone(history.store());
            let q = crate::history::HistoryQuery {
                scope_kind: Some(0), // dm rows
                limit,
                ..Default::default()
            };
            match tokio::task::spawn_blocking(move || store.query(&q)).await {
                Ok(Ok(mut rows)) => {
                    rows.reverse(); // oldest-first replay
                    backfill_records = Some(rows.into_iter().map(|row| row.record).collect());
                }
                Ok(Err(e)) => {
                    tracing::warn!("direct SSE backfill query failed: {e}");
                }
                Err(e) => {
                    tracing::warn!("direct SSE backfill join failed: {e}");
                }
            }
        }
    }
    let emit_marker = params.backfill.is_some();
    let include_protocol = params.include_protocol;
    let gate_state = Arc::clone(&state);

    let stream = async_stream::stream! {
        // Hashes of rows actually emitted. A refused or filtered row is
        // omitted so a later live frame is not dropped if that sender is
        // allowed again.
        let mut dedupe = if backfill_records.is_some() {
            Some(std::collections::HashSet::new())
        } else {
            None
        };
        if let Some(records) = backfill_records {
            for record in records {
                let class = crate::history::classify::classify_dm_content(&record.payload);
                if class.is_protocol && !include_protocol {
                    continue;
                }
                if super::delivery_gate::stored_dm_delivery_refused(
                    &gate_state,
                    record.author_agent.as_deref(),
                    record.author_machine.as_deref(),
                )
                .await
                {
                    continue;
                }
                if let Some(hashes) = dedupe.as_mut() {
                    hashes.insert(*blake3::hash(&record.payload).as_bytes());
                }
                let data = history_direct_message_event_data(&record, class.content_type);
                yield Ok(Event::default()
                    .event("history_direct_message")
                    .data(data.to_string()));
            }
        }
        if emit_marker {
            yield Ok(Event::default().event("live").data("{}"));
        }
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    tracing::info!("[6/6 x0xd] direct SSE client closing due to daemon shutdown");
                    break;
                }
                maybe_msg = rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        break;
                    };
                    if msg
                        .trust_decision
                        .is_some_and(|d| d != crate::trust::TrustDecision::Accept)
                    {
                        continue;
                    }
                    let Some(content_type) = accept_live_direct_message(
                        &msg,
                        include_protocol,
                        &mut dedupe,
                    ) else {
                        continue;
                    };
                    tracing::debug!(
                        target: "dm.trace",
                        stage = "inbound_sse_yielded",
                        sender = %hex::encode(msg.sender.as_bytes()),
                        machine_id = %hex::encode(msg.machine_id.as_bytes()),
                        bytes = msg.payload.len(),
                        content_type,
                    );
                    let data = direct_message_event_data_with_type(&msg, content_type);
                    let event = Event::default()
                        .event("direct_message")
                        .data(data.to_string());
                    yield Ok(event);
                }
            }
        }
    };

    Sse::new(stream).keep_alive(
        axum::response::sse::KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

/// GET /peers/events — SSE stream of ant-quic 0.27.1 `PeerLifecycleEvent`s.
///
/// Emits `Established`, `Replaced`, `Closing`, `Closed`, `ReaderExited`
/// transitions for every peer this node has a connection to. Useful for
/// dashboards and the Chrome/Dioxus/Apple harness proof runs.
pub(super) async fn peer_events_handler(
    State(state): State<Arc<AppState>>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Some(network) = state.agent.network() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "network not initialized")
            .into_response();
    };
    let Some(mut rx) = network.subscribe_all_peer_events().await else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "network node not running")
            .into_response();
    };
    let mut shutdown_rx = state.shutdown_notify.subscribe();
    let stream = async_stream::stream! {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                r = rx.recv() => {
                    match r {
                        Ok((peer, ev)) => {
                            let payload = serde_json::json!({
                                "peer_id": hex::encode(peer.0),
                                "event": format!("{ev:?}"),
                                "at_ms": std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_millis() as u64)
                                    .unwrap_or(0),
                            });
                            let data = serde_json::to_string(&payload).unwrap_or_default();
                            yield Ok::<_, std::convert::Infallible>(
                                Event::default().event("peer-lifecycle").data(data));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    }
                }
            }
        }
    };
    Sse::new(stream).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectivity::ObservedOrigin;
    use crate::direct::DirectMessage;
    use crate::identity::{AgentId, MachineId};

    fn dm_with_origin(origin: Option<ObservedOrigin>) -> DirectMessage {
        let mut msg = DirectMessage::new(
            AgentId([0x8a; 32]),
            MachineId([0xb2; 32]),
            b"hello".to_vec(),
        );
        msg.received_at = 1_774_860_000;
        msg.verified = true;
        msg.observed_origin = origin;
        msg
    }

    #[test]
    fn direct_message_event_data_is_byte_identical_without_origin() {
        // When the opt-in coarsened origin token is absent, no
        // `observed_origin` key serializes, not even as null.
        let data = direct_message_event_data(&dm_with_origin(None));
        let s = data.to_string();
        assert!(
            !s.contains("observed_origin"),
            "absent token must not serialize: {s}"
        );
        assert_eq!(
            s,
            format!(
                "{{\"content_type\":\"chat\",\"machine_id\":\"{}\",\"payload\":\"aGVsbG8=\",\"received_at\":1774860000,\"sender\":\"{}\",\"trust_decision\":null,\"verified\":true}}",
                hex::encode([0xb2; 32]),
                hex::encode([0x8a; 32]),
            )
        );
    }

    #[test]
    fn direct_message_event_data_inserts_masked_origin_when_present() {
        // Opted-in nodes emit the masked token on the DM-receive event;
        // relayed observation => direct=false, CGNAT => cgnat=true.
        let origin = ObservedOrigin {
            observed_prefix: "203.0.113.0/24".to_string(),
            direct: false,
            cgnat: true,
        };
        let data = direct_message_event_data(&dm_with_origin(Some(origin)));
        assert_eq!(
            data["observed_origin"],
            serde_json::json!({
                "observed_prefix": "203.0.113.0/24",
                "direct": false,
                "cgnat": true
            })
        );
        // The pre-existing fields are untouched by the insertion.
        assert_eq!(data["content_type"], "chat");
        assert_eq!(data["payload"], "aGVsbG8=");
        assert_eq!(data["verified"], true);
        assert_eq!(data["received_at"], 1_774_860_000);
        assert!(data["trust_decision"].is_null());
    }

    #[test]
    fn direct_events_params_defaults_include_protocol_to_false() {
        let axum::extract::Query(default) =
            axum::extract::Query::<DirectEventsParams>::try_from_uri(
                &axum::http::Uri::from_static("/direct/events"),
            )
            .expect("deserialize empty query");
        assert_eq!(default.backfill, None);
        assert!(!default.include_protocol);

        let axum::extract::Query(opted_in) =
            axum::extract::Query::<DirectEventsParams>::try_from_uri(
                &axum::http::Uri::from_static("/direct/events?backfill=25&include_protocol=true"),
            )
            .expect("deserialize query with include_protocol");
        assert_eq!(opted_in.backfill, Some(25));
        assert!(opted_in.include_protocol);
    }

    #[test]
    fn live_direct_filter_drops_protocol_before_backfill_dedupe() {
        let chat_payload = b"hello backfilled".to_vec();
        let mut dedupe = Some(std::collections::HashSet::from([*blake3::hash(
            &chat_payload,
        )
        .as_bytes()]));

        let protocol_msg = DirectMessage::new(
            AgentId([0x11; 32]),
            MachineId([0x22; 32]),
            br#"{"message_type":"treekem_catchup_request","group_id":"g"}"#.to_vec(),
        );
        assert_eq!(
            accept_live_direct_message(&protocol_msg, false, &mut dedupe),
            None
        );
        assert!(
            dedupe.is_some(),
            "suppressed protocol frame must not clear backfill dedupe state"
        );

        let overlapping_chat =
            DirectMessage::new(AgentId([0x11; 32]), MachineId([0x22; 32]), chat_payload);
        assert_eq!(
            accept_live_direct_message(&overlapping_chat, false, &mut dedupe),
            None,
            "overlapping chat row must still be deduplicated"
        );
        assert!(dedupe.is_none());

        assert_eq!(
            accept_live_direct_message(&protocol_msg, true, &mut dedupe),
            Some("protocol/treekem_catchup")
        );

        let file_offer = DirectMessage::new(
            AgentId([0x11; 32]),
            MachineId([0x22; 32]),
            br#"{"type":"file-offer","transfer_id":"t1"}"#.to_vec(),
        );
        assert_eq!(
            accept_live_direct_message(&file_offer, false, &mut dedupe),
            Some("file_transfer")
        );

        let binary = DirectMessage::new(
            AgentId([0x11; 32]),
            MachineId([0x22; 32]),
            vec![0xff, 0xfe, 0x00],
        );
        assert_eq!(
            accept_live_direct_message(&binary, false, &mut dedupe),
            Some("binary")
        );
    }

    #[test]
    fn live_direct_filter_preserves_backfill_dedupe_when_include_protocol_is_true() {
        let chat_payload = b"hello backfilled".to_vec();
        let mut dedupe = Some(std::collections::HashSet::from([*blake3::hash(
            &chat_payload,
        )
        .as_bytes()]));

        let protocol_msg = DirectMessage::new(
            AgentId([0x11; 32]),
            MachineId([0x22; 32]),
            br#"{"message_type":"treekem_catchup_request","group_id":"g"}"#.to_vec(),
        );
        assert_eq!(
            accept_live_direct_message(&protocol_msg, true, &mut dedupe),
            Some("protocol/treekem_catchup"),
            "opted-in protocol frame must be emitted"
        );
        assert!(
            dedupe.is_some(),
            "opted-in protocol frame must not clear backfill dedupe state"
        );

        let overlapping_chat =
            DirectMessage::new(AgentId([0x11; 32]), MachineId([0x22; 32]), chat_payload);
        assert_eq!(
            accept_live_direct_message(&overlapping_chat, true, &mut dedupe),
            None,
            "overlapping chat row after an opted-in protocol frame must still be deduplicated"
        );
        assert!(dedupe.is_none());

        let fresh_chat = DirectMessage::new(
            AgentId([0x11; 32]),
            MachineId([0x22; 32]),
            b"fresh live chat".to_vec(),
        );
        assert_eq!(
            accept_live_direct_message(&fresh_chat, true, &mut dedupe),
            Some("chat")
        );
    }

    #[test]
    fn history_direct_message_event_data_includes_direction() {
        let sender = hex::encode([0x11; 32]);
        let machine = hex::encode([0x22; 32]);
        let inbound = crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, b"inbound"),
            scope: crate::history::Scope::Dm(sender.clone()),
            author_agent: Some(sender.clone()),
            author_machine: Some(machine.clone()),
            author_pubkey: None,
            sent_at_ms: 100,
            seen_at_ms: 100,
            direction: crate::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload: b"inbound".to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };
        let outbound = crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, b"outbound"),
            scope: crate::history::Scope::Dm(sender.clone()),
            author_agent: Some(sender.clone()),
            author_machine: Some(machine.clone()),
            author_pubkey: None,
            sent_at_ms: 200,
            seen_at_ms: 200,
            direction: crate::history::Direction::Outbound,
            content_type: "text/plain".to_string(),
            payload: b"outbound".to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::LocalSend,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };

        let in_json = history_direct_message_event_data(&inbound, "chat");
        assert_eq!(in_json["direction"], "inbound");
        assert_eq!(in_json["verified"], true);
        assert_eq!(in_json["sender"], sender);
        assert_eq!(in_json["machine_id"], machine);
        assert_eq!(in_json["payload"], BASE64.encode(b"inbound"));
        assert_eq!(in_json["content_type"], "chat");
        assert_eq!(in_json["received_at"], 100);

        let out_json = history_direct_message_event_data(&outbound, "chat");
        assert_eq!(out_json["direction"], "outbound");
        assert_eq!(out_json["verified"], false);
        assert_eq!(out_json["payload"], BASE64.encode(b"outbound"));
        assert_eq!(out_json["received_at"], 200);
    }

    #[tokio::test]
    async fn direct_events_sse_backfill_emits_direction_on_rows() -> anyhow::Result<()> {
        use axum::response::IntoResponse;
        use futures::StreamExt;

        let dir = tempfile::tempdir()?;
        let data_dir = dir.path();
        let agent = Arc::new(
            crate::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(crate::identity::AgentKeypair::generate()?)
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .with_history(crate::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(data_dir.join("history.db")),
                    ..crate::history::HistoryConfig::default()
                })
                .build()
                .await?,
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            data_dir, agent,
        )
        .await?;
        let store = state
            .agent
            .history()
            .ok_or_else(|| anyhow::anyhow!("history missing"))?
            .store();
        let peer = hex::encode([0x33; 32]);
        let machine = hex::encode([0x44; 32]);
        store.insert(&crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, b"in-msg"),
            scope: crate::history::Scope::Dm(peer.clone()),
            author_agent: Some(peer.clone()),
            author_machine: Some(machine.clone()),
            author_pubkey: None,
            sent_at_ms: 1000,
            seen_at_ms: 1000,
            direction: crate::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload: b"in-msg".to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        })?;
        store.insert(&crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, b"out-msg"),
            scope: crate::history::Scope::Dm(peer.clone()),
            author_agent: Some(hex::encode(state.agent.agent_id().as_bytes())),
            author_machine: Some(machine),
            author_pubkey: None,
            sent_at_ms: 2000,
            seen_at_ms: 2000,
            direction: crate::history::Direction::Outbound,
            content_type: "text/plain".to_string(),
            payload: b"out-msg".to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::LocalSend,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        })?;

        let response = direct_events_sse(
            State(Arc::clone(&state)),
            axum::extract::Query(DirectEventsParams {
                backfill: Some(10),
                include_protocol: false,
            }),
        )
        .await
        .into_response();

        let mut body_stream = response.into_body().into_data_stream();
        let mut raw = String::new();
        while let Some(chunk) = body_stream.next().await {
            let bytes = chunk?;
            raw.push_str(&String::from_utf8_lossy(&bytes));
            if raw.contains("event: live") {
                let _ = state.shutdown_notify.send(true);
                break;
            }
        }

        let mut rows = Vec::new();
        for frame in raw.split("\n\n") {
            let mut event_name = None;
            let mut data_line = None;
            for line in frame.lines() {
                if let Some(ev) = line.strip_prefix("event:") {
                    event_name = Some(ev.trim());
                } else if let Some(data) = line.strip_prefix("data:") {
                    data_line = Some(data.trim());
                }
            }
            if event_name == Some("history_direct_message") {
                if let Some(data) = data_line {
                    rows.push(serde_json::from_str::<serde_json::Value>(data)?);
                }
            }
        }

        assert_eq!(rows.len(), 2, "raw SSE output:\n{raw}");
        assert_eq!(rows[0]["payload"], BASE64.encode(b"in-msg"));
        assert_eq!(rows[0]["direction"], "inbound");
        assert_eq!(rows[0]["verified"], true);
        assert_eq!(rows[1]["payload"], BASE64.encode(b"out-msg"));
        assert_eq!(rows[1]["direction"], "outbound");
        assert_eq!(rows[1]["verified"], false);
        Ok(())
    }
}
