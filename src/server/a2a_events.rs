//! Bridges verified inbound A2A-over-x0x stream and push envelopes to local SSE and WebSocket clients.

use std::sync::Arc;

use tokio::sync::broadcast;

use crate::a2a::binding::{
    decode_envelope, probe_binding_version, KIND_PUSH, KIND_STREAM, KIND_STREAM_END,
    X0X_BINDING_VERSION,
};
use crate::a2a::push::{verify_push_payload, SignedPushPayload};
use crate::direct::DirectMessage;
use crate::trust::TrustDecision;

use super::sse::SseEvent;
use super::state::AppState;

/// Local SSE/WebSocket event name for one streamed A2A task update.
pub(super) const A2A_STREAM_EVENT: &str = "a2a.stream";
/// Local SSE/WebSocket event name terminating an A2A stream.
pub(super) const A2A_STREAM_END_EVENT: &str = "a2a.stream_end";
/// Local SSE/WebSocket event name for a verified A2A push notification.
pub(super) const A2A_PUSH_EVENT: &str = "a2a.push";

/// Inspect an inbound direct message and broadcast verified A2A stream/push events.
///
/// Unverified senders, rejected trust decisions, and push payloads whose
/// ML-DSA-65 signature fails verification against `msg.sender` are dropped.
pub(super) fn handle_inbound_a2a_dm(
    broadcast_tx: &broadcast::Sender<SseEvent>,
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
            if verify_push_payload(&signed, Some(&msg.sender)).is_err() {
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
        let _ = handle_inbound_a2a_dm(&state.broadcast_tx, &msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::a2a::binding::{encode_envelope, BindingEnvelope, JsonRpcResponse};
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
    fn forwards_verified_stream_and_push_and_drops_unverified_or_forged() {
        let sender_kp = AgentKeypair::generate().expect("sender");
        let imposter_kp = AgentKeypair::generate().expect("imposter");
        let (tx, mut rx) = broadcast::channel(16);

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

        assert!(!handle_inbound_a2a_dm(
            &tx,
            &dm_from(&sender_kp, stream_bytes.clone(), false)
        ));
        assert!(rx.try_recv().is_err());

        assert!(handle_inbound_a2a_dm(
            &tx,
            &dm_from(&sender_kp, stream_bytes, true)
        ));
        let ev = rx.try_recv().expect("stream event");
        assert_eq!(ev.event_type, A2A_STREAM_EVENT);
        assert_eq!(ev.data["task_id"], "task-1");
        assert_eq!(ev.data["seq"], 0);

        let signed = sign_push_payload(
            &sender_kp,
            "task-1",
            1,
            &json!({"status": {"state": "completed"}}),
            Some("tok".to_string()),
            1_700_000_000,
        )
        .expect("sign");
        let push_env =
            BindingEnvelope::new_push("push-1".to_string(), "task-1".to_string(), 1, &signed)
                .expect("push env");
        let push_bytes = encode_envelope(&push_env).expect("encode");

        // Verified transport from an imposter must fail ML-DSA signer binding.
        assert!(!handle_inbound_a2a_dm(
            &tx,
            &dm_from(&imposter_kp, push_bytes.clone(), true)
        ));
        assert!(rx.try_recv().is_err());

        let mut rejected = dm_from(&sender_kp, push_bytes.clone(), true);
        rejected.trust_decision = Some(TrustDecision::RejectBlocked);
        assert!(!handle_inbound_a2a_dm(&tx, &rejected));
        assert!(rx.try_recv().is_err());

        assert!(handle_inbound_a2a_dm(
            &tx,
            &dm_from(&sender_kp, push_bytes, true)
        ));
        let ev = rx.try_recv().expect("push event");
        assert_eq!(ev.event_type, A2A_PUSH_EVENT);
        assert_eq!(ev.data["task_id"], "task-1");
        assert_eq!(ev.data["token"], "tok");

        let end_env = BindingEnvelope::new_stream_end(
            "corr-s".to_string(),
            Some("task-1".to_string()),
            2,
            &JsonRpcResponse::result(json!({"end": true}), Value::String("corr-s".to_string())),
        )
        .expect("end env");
        assert!(handle_inbound_a2a_dm(
            &tx,
            &dm_from(&sender_kp, encode_envelope(&end_env).expect("encode"), true)
        ));
        let ev = rx.try_recv().expect("end event");
        assert_eq!(ev.event_type, A2A_STREAM_END_EVENT);
    }
}
