//! Bridges verified inbound A2A-over-x0x stream and push envelopes to local SSE and WebSocket clients.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use tokio::sync::broadcast;

use crate::a2a::binding::{
    decode_envelope, probe_binding_version, JsonRpcError, JsonRpcResponse, KIND_PUSH, KIND_REQUEST,
    KIND_RESPONSE, KIND_STREAM, KIND_STREAM_CANCEL, KIND_STREAM_END, X0X_BINDING_VERSION,
};
use crate::a2a::push::{
    current_unix_secs, verify_push_payload_fresh, PushReplayGuard, SignedPushPayload,
    DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS,
};
use crate::direct::DirectMessage;
use crate::identity::AgentId;
use crate::trust::TrustDecision;

use super::sse::SseEvent;
use super::state::AppState;

/// Local SSE/WebSocket event name for one streamed A2A task update.
pub(super) const A2A_STREAM_EVENT: &str = "a2a.stream";
/// Local SSE/WebSocket event name terminating an A2A stream.
pub(super) const A2A_STREAM_END_EVENT: &str = "a2a.stream_end";
/// Local SSE/WebSocket event name for a verified A2A push notification.
pub(super) const A2A_PUSH_EVENT: &str = "a2a.push";

/// Maximum outbound stream correlations tracked by the daemon event bridge.
const MAX_EXPECTED_STREAMS: usize = 1024;

/// Tracks outbound A2A stream requests and push replay state for the daemon event bridge.
pub(super) struct A2aEventTracker {
    expected_streams: StdMutex<HashMap<(AgentId, String), Instant>>,
    push_replay_guard: PushReplayGuard,
}

impl A2aEventTracker {
    pub(super) fn new() -> Self {
        Self {
            expected_streams: StdMutex::new(HashMap::new()),
            push_replay_guard: PushReplayGuard::new(),
        }
    }

    /// Record or clear expected stream correlation IDs observed on outbound DMs.
    ///
    /// At capacity the least recently active stream is dropped, and its local
    /// consumer gets an `a2a.stream_end` event carrying a JSON-RPC error.
    pub(super) fn observe_outbound(
        &self,
        broadcast_tx: &broadcast::Sender<SseEvent>,
        recipient: &AgentId,
        payload: &[u8],
    ) {
        if payload.first() != Some(&b'{') {
            return;
        }
        if probe_binding_version(payload).as_deref() != Some(X0X_BINDING_VERSION) {
            return;
        }
        let Ok(envelope) = decode_envelope(payload) else {
            return;
        };
        let Ok(mut map) = self.expected_streams.lock() else {
            return;
        };
        let key = (*recipient, envelope.corr_id);
        if envelope.kind == KIND_REQUEST && envelope.stream == Some(true) {
            if !map.contains_key(&key) && map.len() >= MAX_EXPECTED_STREAMS {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                    let (peer, corr_id) = oldest;
                    tracing::warn!(%corr_id, "A2A stream tracking full; ending least recently active stream");
                    let error = JsonRpcError::internal("local stream tracking limit reached");
                    let _ = broadcast_tx.send(SseEvent {
                        event_type: A2A_STREAM_END_EVENT.to_string(),
                        data: serde_json::json!({
                            "sender": hex::encode(peer.as_bytes()),
                            "corr_id": corr_id.clone(),
                            "task_id": null,
                            "seq": null,
                            "jsonrpc": JsonRpcResponse::error(error, corr_id.into()),
                        }),
                    });
                }
            }
            map.insert(key, Instant::now());
        } else if envelope.kind == KIND_STREAM_CANCEL {
            map.remove(&key);
        }
    }

    fn touch_expected_stream(&self, sender: &AgentId, corr_id: &str) -> bool {
        let Ok(mut map) = self.expected_streams.lock() else {
            return false;
        };
        match map.get_mut(&(*sender, corr_id.to_string())) {
            Some(last_active) => {
                *last_active = Instant::now();
                true
            }
            None => false,
        }
    }

    fn finish_expected_stream(&self, sender: &AgentId, corr_id: &str) -> bool {
        let Ok(mut map) = self.expected_streams.lock() else {
            return false;
        };
        map.remove(&(*sender, corr_id.to_string())).is_some()
    }
}

/// Inspect an inbound direct message and broadcast verified A2A stream/push events.
///
/// Unverified senders, rejected trust decisions, unrequested stream frames,
/// stale or replayed pushes, and push payloads whose ML-DSA-65 signature fails
/// verification against `msg.sender` are dropped.
pub(super) fn handle_inbound_a2a_dm(
    broadcast_tx: &broadcast::Sender<SseEvent>,
    tracker: &A2aEventTracker,
    msg: &DirectMessage,
) -> bool {
    if msg
        .trust_decision
        .is_some_and(|d| d != TrustDecision::Accept)
    {
        return false;
    }
    if !msg.verified {
        return false;
    }
    if probe_binding_version(&msg.payload).as_deref() != Some(X0X_BINDING_VERSION) {
        return false;
    }
    let Ok(envelope) = decode_envelope(&msg.payload) else {
        return false;
    };
    let sender = hex::encode(msg.sender.as_bytes());
    match envelope.kind.as_str() {
        KIND_STREAM => {
            if envelope.seq.is_none()
                || !tracker.touch_expected_stream(&msg.sender, &envelope.corr_id)
            {
                return false;
            }
            let _ = broadcast_tx.send(SseEvent {
                event_type: A2A_STREAM_EVENT.to_string(),
                data: serde_json::json!({
                    "sender": sender,
                    "corr_id": envelope.corr_id,
                    "task_id": envelope.task_id,
                    "seq": envelope.seq,
                    "jsonrpc": envelope.jsonrpc,
                }),
            });
            true
        }
        KIND_STREAM_END => {
            if envelope.seq.is_none()
                || !tracker.finish_expected_stream(&msg.sender, &envelope.corr_id)
            {
                return false;
            }
            let _ = broadcast_tx.send(SseEvent {
                event_type: A2A_STREAM_END_EVENT.to_string(),
                data: serde_json::json!({
                    "sender": sender,
                    "corr_id": envelope.corr_id,
                    "task_id": envelope.task_id,
                    "seq": envelope.seq,
                    "jsonrpc": envelope.jsonrpc,
                }),
            });
            true
        }
        KIND_RESPONSE => {
            // A unary answer to a stream request means no stream will follow.
            tracker.finish_expected_stream(&msg.sender, &envelope.corr_id);
            false
        }
        KIND_PUSH => {
            let Ok(signed) = serde_json::from_value::<SignedPushPayload>(envelope.jsonrpc) else {
                return false;
            };
            let now = current_unix_secs();
            if verify_push_payload_fresh(
                &signed,
                Some(&msg.sender),
                now,
                DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS,
            )
            .is_err()
            {
                return false;
            }
            if !tracker
                .push_replay_guard
                .check_and_record(msg.sender, &signed, now)
            {
                return false;
            }
            let _ = broadcast_tx.send(SseEvent {
                event_type: A2A_PUSH_EVENT.to_string(),
                data: serde_json::json!({
                    "sender": sender,
                    "corr_id": envelope.corr_id,
                    "task_id": signed.task_id,
                    "seq": signed.seq,
                    "event": signed.event,
                    "token": signed.token,
                    "timestamp": signed.timestamp,
                }),
            });
            true
        }
        _ => false,
    }
}

/// Background listener forwarding verified A2A stream/push DMs to `state.broadcast_tx`.
pub(super) async fn run_a2a_event_listener(state: Arc<AppState>) {
    let mut rx = state.agent.subscribe_direct();
    loop {
        let msg = tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => break,
            msg = rx.recv() => msg,
        };
        let Some(msg) = msg else { break };
        let _ = handle_inbound_a2a_dm(&state.broadcast_tx, &state.a2a_tracker, &msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::a2a::binding::{encode_envelope, BindingEnvelope, JsonRpcRequest};
    use crate::a2a::push::{sign_push_payload, PushNotification};
    use crate::identity::{AgentKeypair, MachineId};
    use serde_json::{json, Value};

    fn dm_from(kp: &AgentKeypair, payload: Vec<u8>, verified: bool) -> DirectMessage {
        let mut msg = DirectMessage::new(kp.agent_id(), MachineId([2u8; 32]), payload);
        msg.verified = verified;
        msg.trust_decision = Some(TrustDecision::Accept);
        msg
    }

    #[test]
    fn forwards_requested_verified_stream_and_push_and_drops_unrequested_or_replayed() {
        let sender_kp = AgentKeypair::generate().expect("sender");
        let imposter_kp = AgentKeypair::generate().expect("imposter");
        let (tx, mut rx) = broadcast::channel(16);
        let tracker = A2aEventTracker::new();

        let stream_env = BindingEnvelope::new_stream_event(
            "corr-s".to_string(),
            Some("task-1".to_string()),
            0,
            &JsonRpcResponse::result(
                json!({"status": {"state": "working"}}),
                Value::String("corr-s".to_string()),
            ),
        )
        .expect("stream env");
        let stream_bytes = encode_envelope(&stream_env).expect("encode");

        // Unrequested stream frames must be dropped.
        assert!(!handle_inbound_a2a_dm(
            &tx,
            &tracker,
            &dm_from(&sender_kp, stream_bytes.clone(), true)
        ));
        assert!(rx.try_recv().is_err());

        // Observe outbound stream request from local agent to sender_kp.
        let req_env = BindingEnvelope::new_stream_request(
            "corr-s".to_string(),
            None,
            &JsonRpcRequest::new("message/stream", None, Value::String("corr-s".to_string())),
        )
        .expect("stream req");
        tracker.observe_outbound(
            &tx,
            &sender_kp.agent_id(),
            &encode_envelope(&req_env).expect("enc"),
        );

        // Unverified sender still dropped even when correlation is expected.
        assert!(!handle_inbound_a2a_dm(
            &tx,
            &tracker,
            &dm_from(&sender_kp, stream_bytes.clone(), false)
        ));
        assert!(rx.try_recv().is_err());

        // Requested & verified frame passes.
        assert!(handle_inbound_a2a_dm(
            &tx,
            &tracker,
            &dm_from(&sender_kp, stream_bytes.clone(), true)
        ));
        let ev = rx.try_recv().expect("stream event");
        assert_eq!(ev.event_type, A2A_STREAM_EVENT);
        assert_eq!(ev.data["task_id"], "task-1");
        assert_eq!(ev.data["seq"], 0);

        let now = current_unix_secs();
        let stale_signed = sign_push_payload(
            &sender_kp,
            &PushNotification {
                task_id: "task-1",
                epoch: 1,
                seq: 0,
                event: &json!({"status": {"state": "working"}}),
            },
            Some("tok".to_string()),
            now.saturating_sub(DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS + 60),
        )
        .expect("sign stale");
        let stale_push_env = BindingEnvelope::new_push(
            "push-stale".to_string(),
            "task-1".to_string(),
            0,
            &stale_signed,
        )
        .expect("stale push env");
        assert!(!handle_inbound_a2a_dm(
            &tx,
            &tracker,
            &dm_from(
                &sender_kp,
                encode_envelope(&stale_push_env).expect("enc"),
                true
            )
        ));
        assert!(rx.try_recv().is_err());

        let signed = sign_push_payload(
            &sender_kp,
            &PushNotification {
                task_id: "task-1",
                epoch: 1,
                seq: 1,
                event: &json!({"status": {"state": "completed"}}),
            },
            Some("tok".to_string()),
            now,
        )
        .expect("sign");
        let push_env =
            BindingEnvelope::new_push("push-1".to_string(), "task-1".to_string(), 1, &signed)
                .expect("push env");
        let push_bytes = encode_envelope(&push_env).expect("encode");

        // Verified transport from an imposter must fail ML-DSA signer binding.
        assert!(!handle_inbound_a2a_dm(
            &tx,
            &tracker,
            &dm_from(&imposter_kp, push_bytes.clone(), true)
        ));
        assert!(rx.try_recv().is_err());

        let mut rejected = dm_from(&sender_kp, push_bytes.clone(), true);
        rejected.trust_decision = Some(TrustDecision::RejectBlocked);
        assert!(!handle_inbound_a2a_dm(&tx, &tracker, &rejected));
        assert!(rx.try_recv().is_err());

        assert!(handle_inbound_a2a_dm(
            &tx,
            &tracker,
            &dm_from(&sender_kp, push_bytes.clone(), true)
        ));
        let ev = rx.try_recv().expect("push event");
        assert_eq!(ev.event_type, A2A_PUSH_EVENT);
        assert_eq!(ev.data["task_id"], "task-1");
        assert_eq!(ev.data["token"], "tok");

        // Replaying the same push seq must be dropped.
        assert!(!handle_inbound_a2a_dm(
            &tx,
            &tracker,
            &dm_from(&sender_kp, push_bytes, true)
        ));
        assert!(rx.try_recv().is_err());

        let end_env = BindingEnvelope::new_stream_end(
            "corr-s".to_string(),
            Some("task-1".to_string()),
            2,
            &JsonRpcResponse::result(json!({"end": true}), Value::String("corr-s".to_string())),
        )
        .expect("end env");
        assert!(handle_inbound_a2a_dm(
            &tx,
            &tracker,
            &dm_from(&sender_kp, encode_envelope(&end_env).expect("encode"), true)
        ));
        let ev = rx.try_recv().expect("end event");
        assert_eq!(ev.event_type, A2A_STREAM_END_EVENT);

        // Subsequent frames after stream-end must be dropped.
        assert!(!handle_inbound_a2a_dm(
            &tx,
            &tracker,
            &dm_from(&sender_kp, stream_bytes, true)
        ));
        assert!(rx.try_recv().is_err());

        // stream-cancel clears expected tracking immediately.
        let req2 = BindingEnvelope::new_stream_request(
            "corr-c".to_string(),
            None,
            &JsonRpcRequest::new("message/stream", None, Value::String("corr-c".to_string())),
        )
        .expect("stream req2");
        tracker.observe_outbound(
            &tx,
            &sender_kp.agent_id(),
            &encode_envelope(&req2).expect("enc"),
        );
        let cancel = BindingEnvelope::new_stream_cancel("corr-c".to_string(), None);
        tracker.observe_outbound(
            &tx,
            &sender_kp.agent_id(),
            &encode_envelope(&cancel).expect("enc"),
        );
        let after_cancel = BindingEnvelope::new_stream_event(
            "corr-c".to_string(),
            Some("task-2".to_string()),
            0,
            &JsonRpcResponse::result(json!({}), Value::String("corr-c".to_string())),
        )
        .expect("after cancel");
        assert!(!handle_inbound_a2a_dm(
            &tx,
            &tracker,
            &dm_from(
                &sender_kp,
                encode_envelope(&after_cancel).expect("enc"),
                true
            )
        ));
        assert!(rx.try_recv().is_err());
    }

    fn stream_request(corr_id: &str) -> Vec<u8> {
        let request = JsonRpcRequest::new("message/stream", None, Value::String(corr_id.into()));
        let envelope = BindingEnvelope::new_stream_request(corr_id.to_string(), None, &request)
            .expect("stream request");
        encode_envelope(&envelope).expect("encode")
    }

    #[test]
    fn unary_response_clears_expected_stream() {
        let peer_kp = AgentKeypair::generate().expect("peer");
        let (tx, mut rx) = broadcast::channel(4);
        let tracker = A2aEventTracker::new();
        tracker.observe_outbound(&tx, &peer_kp.agent_id(), &stream_request("c1"));
        assert!(tracker.touch_expected_stream(&peer_kp.agent_id(), "c1"));

        let refusal = BindingEnvelope::new(
            KIND_RESPONSE,
            "c1".to_string(),
            &JsonRpcResponse::error(
                JsonRpcError::method_not_found("message/stream"),
                Value::String("c1".to_string()),
            ),
        )
        .expect("response");
        let payload = encode_envelope(&refusal).expect("encode");
        assert!(!handle_inbound_a2a_dm(
            &tx,
            &tracker,
            &dm_from(&peer_kp, payload, true)
        ));
        assert!(!tracker.touch_expected_stream(&peer_kp.agent_id(), "c1"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn capacity_ends_the_least_recently_active_stream_with_an_event() {
        let peer = AgentKeypair::generate().expect("peer").agent_id();
        let (tx, mut rx) = broadcast::channel(4);
        let tracker = A2aEventTracker::new();
        for i in 0..MAX_EXPECTED_STREAMS {
            tracker.observe_outbound(&tx, &peer, &stream_request(&format!("c{i}")));
        }
        assert!(tracker.touch_expected_stream(&peer, "c0"));
        assert!(rx.try_recv().is_err());

        tracker.observe_outbound(&tx, &peer, &stream_request("extra"));
        let ended = rx.try_recv().expect("eviction event");
        assert_eq!(ended.event_type, A2A_STREAM_END_EVENT);
        assert_eq!(ended.data["corr_id"], "c1");
        assert!(ended.data["jsonrpc"]["error"]["message"].is_string());
        assert!(tracker.touch_expected_stream(&peer, "c0"));
        assert!(!tracker.touch_expected_stream(&peer, "c1"));
        assert!(tracker.touch_expected_stream(&peer, "extra"));
    }
}
