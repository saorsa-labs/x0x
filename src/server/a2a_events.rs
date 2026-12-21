//! Bridges verified inbound A2A-over-x0x stream and push envelopes to local SSE and WebSocket clients.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use tokio::sync::broadcast;

use crate::a2a::binding::{
    decode_envelope, probe_binding_version, KIND_PUSH, KIND_REQUEST, KIND_STREAM,
    KIND_STREAM_CANCEL, KIND_STREAM_END, X0X_BINDING_VERSION,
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
    pub(super) fn observe_outbound(&self, recipient: &AgentId, payload: &[u8]) {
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
                }
            }
            map.insert(key, Instant::now());
        } else if envelope.kind == KIND_STREAM_CANCEL {
            map.remove(&key);
        }
    }

    fn is_expected_stream(&self, sender: &AgentId, corr_id: &str) -> bool {
        let Ok(map) = self.expected_streams.lock() else {
            return false;
        };
        map.contains_key(&(*sender, corr_id.to_string()))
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
            if envelope.seq.is_none() || !tracker.is_expected_stream(&msg.sender, &envelope.corr_id)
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
        KIND_PUSH => {
            let Ok(signed) = serde_json::from_value::<SignedPushPayload>(envelope.jsonrpc) else {
                return false;
            };
            if verify_push_payload_fresh(
                &signed,
                Some(&msg.sender),
                current_unix_secs(),
                DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS,
            )
            .is_err()
            {
                return false;
            }
            if !tracker
                .push_replay_guard
                .check_and_record(msg.sender, &signed.task_id, signed.seq)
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
    use crate::a2a::binding::{encode_envelope, BindingEnvelope, JsonRpcRequest, JsonRpcResponse};
    use crate::a2a::push::sign_push_payload;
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
            "task-1",
            0,
            &json!({"status": {"state": "working"}}),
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
            "task-1",
            1,
            &json!({"status": {"state": "completed"}}),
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
        tracker.observe_outbound(&sender_kp.agent_id(), &encode_envelope(&req2).expect("enc"));
        let cancel = BindingEnvelope::new_stream_cancel("corr-c".to_string(), None);
        tracker.observe_outbound(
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
}
