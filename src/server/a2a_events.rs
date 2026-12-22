//! Bridges verified inbound A2A-over-x0x stream and push envelopes to local SSE and WebSocket clients.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Instant;

use tokio::sync::{broadcast, Semaphore};

use crate::a2a::binding::{
    decode_envelope, probe_binding_version, send_stream_cancel, BindingConfig, JsonRpcError,
    JsonRpcResponse, StreamOwner, KIND_PUSH, KIND_REQUEST, KIND_RESPONSE, KIND_STREAM,
    KIND_STREAM_CANCEL, KIND_STREAM_END, MAX_CONCURRENT_ORPHAN_CANCELS,
    MAX_CONCURRENT_PUSH_RECEIPTS, MAX_PEER_ID_BYTES, X0X_BINDING_VERSION,
};
use crate::a2a::push::{
    admit_push, send_push_receipt, PushAdmission, PushReplayGuard, RetainedPushes,
    SignedPushPayload,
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

/// `resync` stream name covering every `a2a.*` event.
pub(super) const A2A_RESYNC_STREAM: &str = "a2a";

/// Returns `true` when `event` is one of the local `a2a.*` broadcast events.
pub(super) fn is_a2a_event(event: &SseEvent) -> bool {
    matches!(
        event.event_type.as_str(),
        A2A_STREAM_EVENT | A2A_STREAM_END_EVENT | A2A_PUSH_EVENT
    )
}

/// Gate a live `a2a.*` broadcast event on caller privilege (`allow_a2a`, which
/// requires the durable owner token and on `/ws/direct` also `?include_protocol=true`)
/// and the sender delivery gate (`delivery_gate::stored_sender_delivery_refused`).
pub(super) async fn live_a2a_event_allowed(
    state: &AppState,
    event: &SseEvent,
    allow_a2a: bool,
) -> bool {
    if !allow_a2a {
        return false;
    }
    let Some(sender) = event
        .data
        .get("sender")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    !super::delivery_gate::stored_sender_delivery_refused(state, sender).await
}

/// Capacity of the daemon event broadcast (`AppState::broadcast_tx`).
pub(super) const EVENT_BROADCAST_CAPACITY: usize = super::push_bridges::EVENT_CHANNEL_CAPACITY;

/// Replayed ids one [`A2aPushCursor`] holds. Older ones cannot still be queued
/// in the broadcast.
const MAX_REPLAYED_IDS: usize = 2 * EVENT_BROADCAST_CAPACITY;

/// Maximum outbound stream correlations tracked by the daemon event bridge.
const MAX_EXPECTED_STREAMS: usize = 1024;

struct ExpectedStream {
    last_active: Instant,
    /// The request was sent, or the peer has already answered it.
    confirmed: bool,
}

/// Tracks outbound A2A stream requests, push replay state, and the last push
/// of each task for the daemon event bridge.
pub(super) struct A2aEventTracker {
    expected_streams: StdMutex<HashMap<(AgentId, String), ExpectedStream>>,
    push_replay_guard: PushReplayGuard,
    retained_pushes: RetainedPushes<SseEvent>,
}

enum OutboundEffect {
    None,
    OpenStream((AgentId, String)),
    CancelStream((AgentId, String)),
}

/// Effect of one outbound DM on stream tracking, settled by the send outcome.
///
/// Dropping it without [`Self::confirm`] means the send failed.
#[must_use]
pub(super) struct PendingOutbound<'a> {
    tracker: &'a A2aEventTracker,
    effect: OutboundEffect,
}

impl PendingOutbound<'_> {
    /// The DM was sent or durably queued.
    ///
    /// Above capacity the least recently active stream is dropped, and its
    /// local consumer gets an `a2a.stream_end` event carrying a JSON-RPC error.
    pub(super) fn confirm(mut self, broadcast_tx: &broadcast::Sender<SseEvent>) {
        let effect = std::mem::replace(&mut self.effect, OutboundEffect::None);
        let Ok(mut map) = self.tracker.expected_streams.lock() else {
            return;
        };
        match effect {
            OutboundEffect::None => return,
            OutboundEffect::CancelStream(key) => {
                map.remove(&key);
                return;
            }
            OutboundEffect::OpenStream(key) => {
                if let Some(stream) = map.get_mut(&key) {
                    stream.confirmed = true;
                }
            }
        }
        while map.values().filter(|s| s.confirmed).count() > MAX_EXPECTED_STREAMS {
            let Some((peer, corr_id)) = map
                .iter()
                .filter(|(_, stream)| stream.confirmed)
                .min_by_key(|(_, stream)| stream.last_active)
                .map(|(key, _)| key.clone())
            else {
                return;
            };
            map.remove(&(peer, corr_id.clone()));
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
}

impl Drop for PendingOutbound<'_> {
    fn drop(&mut self) {
        let OutboundEffect::OpenStream(key) = &self.effect else {
            return;
        };
        let Ok(mut map) = self.tracker.expected_streams.lock() else {
            return;
        };
        if map.get(key).is_some_and(|stream| !stream.confirmed) {
            map.remove(key);
        }
    }
}

impl A2aEventTracker {
    pub(super) fn new() -> Self {
        Self {
            expected_streams: StdMutex::new(HashMap::new()),
            push_replay_guard: PushReplayGuard::new(),
            retained_pushes: RetainedPushes::new(),
        }
    }

    /// Start tracking a DM that is about to be sent.
    ///
    /// Call this before the send: the first stream frame can arrive before the
    /// send returns. `payload` must be the application payload, without an
    /// owner-rider wrapper.
    pub(super) fn observe_outbound(
        &self,
        recipient: &AgentId,
        payload: &[u8],
    ) -> PendingOutbound<'_> {
        PendingOutbound {
            tracker: self,
            effect: self.outbound_effect(recipient, payload),
        }
    }

    fn outbound_effect(&self, recipient: &AgentId, payload: &[u8]) -> OutboundEffect {
        if !crate::history::classify::starts_json_object(payload)
            || probe_binding_version(payload).as_deref() != Some(X0X_BINDING_VERSION)
        {
            return OutboundEffect::None;
        }
        let Ok(envelope) = decode_envelope(payload) else {
            return OutboundEffect::None;
        };
        let key = (*recipient, envelope.corr_id);
        if envelope.kind == KIND_STREAM_CANCEL {
            return OutboundEffect::CancelStream(key);
        }
        if envelope.kind != KIND_REQUEST || envelope.stream != Some(true) {
            return OutboundEffect::None;
        }
        let Ok(mut map) = self.expected_streams.lock() else {
            return OutboundEffect::None;
        };
        map.entry(key.clone())
            .or_insert(ExpectedStream {
                last_active: Instant::now(),
                confirmed: false,
            })
            .last_active = Instant::now();
        OutboundEffect::OpenStream(key)
    }

    fn touch_expected_stream(&self, sender: &AgentId, corr_id: &str) -> bool {
        let Ok(mut map) = self.expected_streams.lock() else {
            return false;
        };
        match map.get_mut(&(*sender, corr_id.to_string())) {
            Some(stream) => {
                stream.last_active = Instant::now();
                stream.confirmed = true;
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

impl StreamOwner for A2aEventTracker {
    fn owns_stream(&self, peer: &AgentId, corr_id: &str) -> bool {
        self.expected_streams
            .lock()
            .map_or(true, |map| map.contains_key(&(*peer, corr_id.to_string())))
    }
}

/// Which pushes one `/events` or `/ws` client has already been given.
///
/// A push can reach a client both from the retained store and from the live
/// broadcast. Its `delivery_id` identifies it on both paths.
#[derive(Default)]
pub(super) struct A2aPushCursor {
    /// Replayed ids whose live copy may still be queued.
    replayed: BTreeSet<u64>,
    newest: u64,
}

impl A2aPushCursor {
    /// Retained pushes this client has not been given, oldest first, keeping
    /// the newest `limit` of those the delivery gate allows. Pushes cut by `limit` are not offered again.
    ///
    /// Subscribe to the broadcast before the first call.
    pub(super) async fn catch_up(
        &mut self,
        state: &AppState,
        limit: Option<usize>,
    ) -> Vec<SseEvent> {
        let missed = self.take_missed(&state.a2a_tracker);
        let mut allowed = Vec::new();
        for event in missed.into_iter().rev() {
            if limit.is_some_and(|limit| allowed.len() >= limit) {
                break;
            }
            let sender = event.data["sender"].as_str().unwrap_or_default();
            if !super::delivery_gate::stored_sender_delivery_refused(state, sender).await {
                allowed.push(event);
            }
        }
        allowed.reverse();
        allowed
    }

    fn take_missed(&mut self, tracker: &A2aEventTracker) -> Vec<SseEvent> {
        let seen = self.newest;
        let mut missed = Vec::new();
        for (id, event) in tracker.retained_pushes.snapshot() {
            if id > seen {
                self.replayed.insert(id);
                self.newest = id;
                missed.push(event);
            }
        }
        while self.replayed.len() > MAX_REPLAYED_IDS {
            self.replayed.pop_first();
        }
        missed
    }

    /// `false` when the live `event` is a push this client already got from
    /// [`Self::catch_up`].
    pub(super) fn admit_live(&mut self, event: &SseEvent) -> bool {
        if event.event_type != A2A_PUSH_EVENT {
            return true;
        }
        let Some(id) = event.data["delivery_id"].as_u64() else {
            return true;
        };
        // The broadcast delivers ids in order, so lower ones cannot follow.
        self.replayed = self.replayed.split_off(&id);
        self.newest = self.newest.max(id);
        !self.replayed.remove(&id)
    }
}

/// Answer owed to a peer for one inbound A2A DM.
pub(super) enum A2aReplyDue {
    PushReceipt(PushReceiptDue),
    /// The peer streams to a `corrId` that this daemon does not track.
    CancelStream {
        corr_id: String,
    },
}

pub(super) struct PushReceiptDue {
    corr_id: String,
    payload: SignedPushPayload,
    admission: PushAdmission,
}

/// Inspect an inbound direct message and broadcast verified A2A stream/push events.
///
/// The last push of each task is also retained for clients that attach later.
/// Unverified senders, rejected trust decisions, unrequested stream frames,
/// stale or replayed pushes, and push payloads whose ML-DSA-65 signature fails
/// verification against `msg.sender` are dropped. A push with a valid signature
/// gets a receipt even when it is refused, and an unrequested stream frame is
/// answered with a `stream-cancel`.
pub(super) fn handle_inbound_a2a_dm(
    broadcast_tx: &broadcast::Sender<SseEvent>,
    tracker: &A2aEventTracker,
    msg: &DirectMessage,
) -> Option<A2aReplyDue> {
    if msg
        .trust_decision
        .is_some_and(|d| d != TrustDecision::Accept)
    {
        return None;
    }
    if !msg.verified {
        return None;
    }
    if probe_binding_version(&msg.payload).as_deref() != Some(X0X_BINDING_VERSION) {
        return None;
    }
    let Ok(envelope) = decode_envelope(&msg.payload) else {
        return None;
    };
    let sender = hex::encode(msg.sender.as_bytes());
    match envelope.kind.as_str() {
        KIND_STREAM => {
            if !tracker.touch_expected_stream(&msg.sender, &envelope.corr_id) {
                return (envelope.corr_id.len() <= MAX_PEER_ID_BYTES).then_some(
                    A2aReplyDue::CancelStream {
                        corr_id: envelope.corr_id,
                    },
                );
            }
            // A frame without `seq` only asks whether the stream is still open.
            envelope.seq?;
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
            None
        }
        KIND_STREAM_END => {
            if envelope.seq.is_none()
                || !tracker.finish_expected_stream(&msg.sender, &envelope.corr_id)
            {
                return None;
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
            None
        }
        KIND_RESPONSE => {
            // A unary answer to a stream request means no stream will follow.
            tracker.finish_expected_stream(&msg.sender, &envelope.corr_id);
            None
        }
        KIND_PUSH => {
            let signed = match serde_json::from_value::<SignedPushPayload>(envelope.jsonrpc) {
                Ok(signed) => signed,
                Err(err) => {
                    tracing::warn!(%sender, %err, "dropping malformed A2A push payload");
                    return None;
                }
            };
            let admission = admit_push(
                &tracker.push_replay_guard,
                &tracker.retained_pushes,
                msg.sender,
                &envelope.corr_id,
                &signed,
                msg.payload.len(),
                |delivery_id| SseEvent {
                    event_type: A2A_PUSH_EVENT.to_string(),
                    data: serde_json::json!({
                        "sender": sender,
                        "corr_id": envelope.corr_id,
                        "task_id": signed.task_id,
                        "epoch": signed.epoch,
                        "seq": signed.seq,
                        "event": signed.event,
                        "token": signed.token,
                        "timestamp": signed.timestamp,
                        "delivery_id": delivery_id,
                    }),
                },
                |event| {
                    let _ = broadcast_tx.send(event);
                },
            )
            .ok()?;
            Some(A2aReplyDue::PushReceipt(PushReceiptDue {
                corr_id: envelope.corr_id,
                payload: signed,
                admission,
            }))
        }
        _ => None,
    }
}

fn spawn_push_receipt(
    state: &Arc<AppState>,
    slots: &Arc<Semaphore>,
    peer: AgentId,
    due: PushReceiptDue,
) {
    let PushReceiptDue {
        corr_id,
        payload,
        admission,
    } = due;
    let Ok(slot) = Arc::clone(slots).try_acquire_owned() else {
        tracing::warn!(%corr_id, ?admission, "push receipt limit reached; dropping a receipt");
        return;
    };
    let agent = Arc::clone(&state.agent);
    let _ = state.spawn_detached_with_abort(async move {
        let _slot = slot;
        let send_config = BindingConfig::default().send_config;
        send_push_receipt(&agent, send_config, peer, corr_id, &payload, admission).await;
    });
}

fn spawn_orphan_cancel(
    state: &Arc<AppState>,
    slots: &Arc<Semaphore>,
    peer: AgentId,
    corr_id: String,
) {
    if state.agent.a2a_stream_owners().any_owns(&peer, &corr_id) {
        return;
    }
    // Without a slot the next frame of that stream tries again.
    let Ok(slot) = Arc::clone(slots).try_acquire_owned() else {
        return;
    };
    let agent = Arc::clone(&state.agent);
    let _ = state.spawn_detached_with_abort(async move {
        let _slot = slot;
        let send_config = BindingConfig::default().send_config;
        send_stream_cancel(&agent, send_config, peer, corr_id, None).await;
    });
}

/// Background listener forwarding verified A2A stream/push DMs to `state.broadcast_tx`.
pub(super) async fn run_a2a_event_listener(state: Arc<AppState>) {
    let owner: Weak<dyn StreamOwner> = Arc::<A2aEventTracker>::downgrade(&state.a2a_tracker);
    state.agent.a2a_stream_owners().register(owner);
    let mut rx = state.agent.subscribe_direct();
    let receipt_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_PUSH_RECEIPTS));
    let cancel_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_ORPHAN_CANCELS));
    loop {
        let msg = tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => break,
            msg = rx.recv() => msg,
        };
        let Some(msg) = msg else { break };
        match handle_inbound_a2a_dm(&state.broadcast_tx, &state.a2a_tracker, &msg) {
            None => {}
            Some(A2aReplyDue::PushReceipt(due)) => {
                spawn_push_receipt(&state, &receipt_slots, msg.sender, due);
            }
            Some(A2aReplyDue::CancelStream { corr_id }) => {
                spawn_orphan_cancel(&state, &cancel_slots, msg.sender, corr_id);
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::a2a::binding::{encode_envelope, BindingEnvelope, JsonRpcRequest};
    use crate::a2a::push::{
        current_unix_secs, sign_push_payload, PushNotification, PushRefusal,
        DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS,
    };
    use crate::identity::{AgentKeypair, MachineId};
    use serde_json::{json, Value};

    fn dm_from(kp: &AgentKeypair, payload: Vec<u8>, verified: bool) -> DirectMessage {
        let mut msg = DirectMessage::new(kp.agent_id(), MachineId([2u8; 32]), payload);
        msg.verified = verified;
        msg.trust_decision = Some(TrustDecision::Accept);
        msg
    }

    fn forwards(
        broadcast_tx: &broadcast::Sender<SseEvent>,
        tracker: &A2aEventTracker,
        msg: &DirectMessage,
    ) -> bool {
        let forwarded = broadcast_tx.subscribe();
        let _ = handle_inbound_a2a_dm(broadcast_tx, tracker, msg);
        !forwarded.is_empty()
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

        assert!(!forwards(
            &tx,
            &tracker,
            &dm_from(&sender_kp, stream_bytes.clone(), true)
        ));
        assert!(rx.try_recv().is_err());

        let req_env = BindingEnvelope::new_stream_request(
            "corr-s".to_string(),
            None,
            &JsonRpcRequest::new("message/stream", None, Value::String("corr-s".to_string())),
        )
        .expect("stream req");
        tracker
            .observe_outbound(
                &sender_kp.agent_id(),
                &encode_envelope(&req_env).expect("enc"),
            )
            .confirm(&tx);

        assert!(!forwards(
            &tx,
            &tracker,
            &dm_from(&sender_kp, stream_bytes.clone(), false)
        ));
        assert!(rx.try_recv().is_err());

        assert!(forwards(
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
        assert!(!forwards(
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
        assert!(!forwards(
            &tx,
            &tracker,
            &dm_from(&imposter_kp, push_bytes.clone(), true)
        ));
        assert!(rx.try_recv().is_err());

        let mut rejected = dm_from(&sender_kp, push_bytes.clone(), true);
        rejected.trust_decision = Some(TrustDecision::RejectBlocked);
        assert!(!forwards(&tx, &tracker, &rejected));
        assert!(rx.try_recv().is_err());

        assert!(forwards(
            &tx,
            &tracker,
            &dm_from(&sender_kp, push_bytes.clone(), true)
        ));
        let ev = rx.try_recv().expect("push event");
        assert_eq!(ev.event_type, A2A_PUSH_EVENT);
        assert_eq!(ev.data["task_id"], "task-1");
        assert_eq!(ev.data["token"], "tok");

        assert!(!forwards(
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
        assert!(forwards(
            &tx,
            &tracker,
            &dm_from(&sender_kp, encode_envelope(&end_env).expect("encode"), true)
        ));
        let ev = rx.try_recv().expect("end event");
        assert_eq!(ev.event_type, A2A_STREAM_END_EVENT);

        assert!(!forwards(
            &tx,
            &tracker,
            &dm_from(&sender_kp, stream_bytes, true)
        ));
        assert!(rx.try_recv().is_err());

        let req2 = BindingEnvelope::new_stream_request(
            "corr-c".to_string(),
            None,
            &JsonRpcRequest::new("message/stream", None, Value::String("corr-c".to_string())),
        )
        .expect("stream req2");
        tracker
            .observe_outbound(&sender_kp.agent_id(), &encode_envelope(&req2).expect("enc"))
            .confirm(&tx);
        let cancel = BindingEnvelope::new_stream_cancel("corr-c".to_string(), None);
        tracker
            .observe_outbound(
                &sender_kp.agent_id(),
                &encode_envelope(&cancel).expect("enc"),
            )
            .confirm(&tx);
        let after_cancel = BindingEnvelope::new_stream_event(
            "corr-c".to_string(),
            Some("task-2".to_string()),
            0,
            &JsonRpcResponse::result(json!({}), Value::String("corr-c".to_string())),
        )
        .expect("after cancel");
        assert!(!forwards(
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

    #[test]
    fn every_verified_push_gets_a_receipt_with_its_verdict() {
        let sender = AgentKeypair::generate().expect("sender");
        let (tx, _rx) = broadcast::channel(4);
        let tracker = A2aEventTracker::new();
        let now = current_unix_secs();
        let verdict = |signer: &AgentKeypair, epoch, timestamp| {
            let note = PushNotification {
                task_id: "t",
                epoch,
                seq: 0,
                event: &json!({}),
            };
            let signed = sign_push_payload(signer, &note, None, timestamp).expect("sign");
            let envelope = BindingEnvelope::new_push("c".to_string(), "t".to_string(), 0, &signed)
                .expect("envelope");
            let msg = dm_from(&sender, encode_envelope(&envelope).expect("encode"), true);
            let forwarded = tx.subscribe();
            let due = handle_inbound_a2a_dm(&tx, &tracker, &msg);
            let admission = due.map(|due| match due {
                A2aReplyDue::PushReceipt(due) => {
                    assert_eq!(due.corr_id, "c");
                    due.admission
                }
                A2aReplyDue::CancelStream { .. } => panic!("a push is not a stream"),
            });
            assert_eq!(
                !forwarded.is_empty(),
                admission == Some(PushAdmission::Accepted)
            );
            admission
        };
        let skewed = now - DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS - 60;
        assert_eq!(
            verdict(&sender, 5, skewed),
            Some(PushAdmission::Refused(PushRefusal::StaleTimestamp))
        );
        assert_eq!(verdict(&sender, 5, now), Some(PushAdmission::Accepted));
        assert_eq!(verdict(&sender, 5, now), Some(PushAdmission::Duplicate));
        assert!(matches!(
            verdict(&sender, 4, now),
            Some(PushAdmission::Refused(PushRefusal::LowerEpoch {
                retry_after_secs: 1..
            }))
        ));
        let imposter = AgentKeypair::generate().expect("imposter");
        assert_eq!(verdict(&imposter, 6, now), None);
    }

    #[test]
    fn push_with_an_oversized_corr_id_is_dropped_without_a_trace() {
        let sender = AgentKeypair::generate().expect("sender");
        let (tx, mut rx) = broadcast::channel(4);
        let tracker = A2aEventTracker::new();
        let mut deliver = |corr_id_len: usize| {
            let note = PushNotification {
                task_id: "t",
                epoch: 1,
                seq: 0,
                event: &json!({}),
            };
            let signed =
                sign_push_payload(&sender, &note, None, current_unix_secs()).expect("sign");
            let envelope =
                BindingEnvelope::new_push("c".repeat(corr_id_len), "t".to_string(), 0, &signed)
                    .expect("envelope");
            let msg = dm_from(&sender, encode_envelope(&envelope).expect("encode"), true);
            let receipt_due = handle_inbound_a2a_dm(&tx, &tracker, &msg).is_some();
            let retained = tracker.retained_pushes.snapshot().len();
            (receipt_due, rx.try_recv().is_ok(), retained)
        };
        assert_eq!(deliver(MAX_PEER_ID_BYTES + 1), (false, false, 0));
        assert_eq!(deliver(MAX_PEER_ID_BYTES), (true, true, 1));
    }

    #[test]
    fn push_cursor_stays_bounded_when_no_live_push_is_read() {
        let sender = AgentKeypair::generate().expect("sender").agent_id();
        let tracker = A2aEventTracker::new();
        let mut cursor = A2aPushCursor::default();
        let total = 2 * MAX_REPLAYED_IDS as u64;
        let mut newest = None;
        for seq in 0..total {
            let push = SignedPushPayload {
                task_id: "t".to_string(),
                epoch: 1,
                seq,
                event: Value::Null,
                token: None,
                timestamp: 0,
                sender_agent_id: String::new(),
                sender_public_key: String::new(),
                signature: String::new(),
            };
            let event = tracker
                .retained_pushes
                .retain(sender, &push, 0, 1, |delivery_id| SseEvent {
                    event_type: A2A_PUSH_EVENT.to_string(),
                    data: json!({ "delivery_id": delivery_id }),
                })
                .expect("retained");
            assert_eq!(cursor.take_missed(&tracker).len(), 1);
            assert!(cursor.replayed.len() <= MAX_REPLAYED_IDS);
            newest = Some(event);
        }
        assert_eq!(cursor.replayed.len(), MAX_REPLAYED_IDS);
        assert!(!cursor.admit_live(&newest.expect("pushed")));
        assert!(cursor.replayed.is_empty());
    }

    fn stream_request(corr_id: &str) -> Vec<u8> {
        let request = JsonRpcRequest::new("message/stream", None, Value::String(corr_id.into()));
        let envelope = BindingEnvelope::new_stream_request(corr_id.to_string(), None, &request)
            .expect("stream request");
        encode_envelope(&envelope).expect("encode")
    }

    #[test]
    fn stream_request_with_leading_json_whitespace_is_tracked() {
        let (tx, _) = broadcast::channel(16);
        let tracker = A2aEventTracker::new();
        let peer = AgentKeypair::generate().expect("peer").agent_id();
        let request = [b" \n\t\r".as_slice(), &stream_request("c")].concat();

        tracker.observe_outbound(&peer, &request).confirm(&tx);

        assert!(tracker.owns_stream(&peer, "c"));
    }

    #[test]
    fn frames_of_an_untracked_stream_are_due_a_cancel() {
        let peer = AgentKeypair::generate().expect("peer");
        let (tx, mut rx) = broadcast::channel(4);
        let tracker = A2aEventTracker::new();
        let cancels = |envelope: &BindingEnvelope, verified| {
            let bytes = encode_envelope(envelope).expect("encode");
            matches!(
                handle_inbound_a2a_dm(&tx, &tracker, &dm_from(&peer, bytes, verified)),
                Some(A2aReplyDue::CancelStream { .. })
            )
        };
        let probe = BindingEnvelope::new_stream_probe("c".to_string());
        let mut event = probe.clone();
        event.seq = Some(0);

        assert!(cancels(&probe, true));
        assert!(cancels(&event, true));
        assert!(!cancels(&event, false), "unverified senders get no answer");
        let long = BindingEnvelope::new_stream_probe("c".repeat(MAX_PEER_ID_BYTES + 1));
        assert!(!cancels(&long, true));

        assert!(!tracker.owns_stream(&peer.agent_id(), "c"));
        tracker
            .observe_outbound(&peer.agent_id(), &stream_request("c"))
            .confirm(&tx);
        assert!(tracker.owns_stream(&peer.agent_id(), "c"));
        assert!(!cancels(&probe, true));
        assert!(rx.try_recv().is_err(), "a probe is not an event");
        assert!(!cancels(&event, true));
        assert_eq!(rx.try_recv().expect("event").event_type, A2A_STREAM_EVENT);
    }

    #[test]
    fn unary_response_clears_expected_stream() {
        let peer_kp = AgentKeypair::generate().expect("peer");
        let (tx, mut rx) = broadcast::channel(4);
        let tracker = A2aEventTracker::new();
        tracker
            .observe_outbound(&peer_kp.agent_id(), &stream_request("c1"))
            .confirm(&tx);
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
        assert!(!forwards(&tx, &tracker, &dm_from(&peer_kp, payload, true)));
        assert!(!tracker.touch_expected_stream(&peer_kp.agent_id(), "c1"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn capacity_ends_the_least_recently_active_stream_with_an_event() {
        let peer = AgentKeypair::generate().expect("peer").agent_id();
        let (tx, mut rx) = broadcast::channel(4);
        let tracker = A2aEventTracker::new();
        for i in 0..MAX_EXPECTED_STREAMS {
            tracker
                .observe_outbound(&peer, &stream_request(&format!("c{i}")))
                .confirm(&tx);
        }
        assert!(tracker.touch_expected_stream(&peer, "c0"));
        assert!(rx.try_recv().is_err());

        tracker
            .observe_outbound(&peer, &stream_request("extra"))
            .confirm(&tx);
        let ended = rx.try_recv().expect("eviction event");
        assert_eq!(ended.event_type, A2A_STREAM_END_EVENT);
        assert_eq!(ended.data["corr_id"], "c1");
        assert!(ended.data["jsonrpc"]["error"]["message"].is_string());
        assert!(tracker.touch_expected_stream(&peer, "c0"));
        assert!(!tracker.touch_expected_stream(&peer, "c1"));
        assert!(tracker.touch_expected_stream(&peer, "extra"));
    }

    #[test]
    fn stream_tracking_follows_the_send_outcome() {
        let peer = AgentKeypair::generate().expect("peer").agent_id();
        let (tx, mut rx) = broadcast::channel(4);
        let tracker = A2aEventTracker::new();
        let tracked = |corr_id: &str| {
            let map = tracker.expected_streams.lock().expect("lock");
            map.contains_key(&(peer, corr_id.to_string()))
        };

        drop(tracker.observe_outbound(&peer, &stream_request("failed")));
        assert!(!tracked("failed"));

        let answered = tracker.observe_outbound(&peer, &stream_request("answered"));
        assert!(tracker.touch_expected_stream(&peer, "answered"));
        drop(answered);
        assert!(tracked("answered"), "the peer is already streaming");

        let ended = tracker.observe_outbound(&peer, &stream_request("ended"));
        assert!(tracker.finish_expected_stream(&peer, "ended"));
        ended.confirm(&tx);
        assert!(!tracked("ended"));

        let cancel = BindingEnvelope::new_stream_cancel("answered".to_string(), None);
        let cancel = encode_envelope(&cancel).expect("encode");
        drop(tracker.observe_outbound(&peer, &cancel));
        assert!(tracked("answered"));
        tracker.observe_outbound(&peer, &cancel).confirm(&tx);
        assert!(!tracked("answered"));

        for i in 0..MAX_EXPECTED_STREAMS {
            tracker
                .observe_outbound(&peer, &stream_request(&format!("c{i}")))
                .confirm(&tx);
        }
        drop(tracker.observe_outbound(&peer, &stream_request("over-capacity")));
        assert!(tracked("c0"), "a failed send must not end a live stream");
        assert!(rx.try_recv().is_err());
    }

    /// Deliver a signed push from `sender` through the inbound DM path.
    pub(in crate::server) fn push_from(
        broadcast_tx: &broadcast::Sender<SseEvent>,
        tracker: &A2aEventTracker,
        sender: &AgentKeypair,
        task_id: &str,
        seq: u64,
    ) {
        let signed = sign_push_payload(
            sender,
            &PushNotification {
                task_id,
                epoch: 1,
                seq,
                event: &json!({"status": {"state": "completed"}}),
            },
            None,
            current_unix_secs(),
        )
        .expect("sign");
        let envelope = BindingEnvelope::new_push(
            format!("push-{task_id}-{seq}"),
            task_id.to_string(),
            seq,
            &signed,
        )
        .expect("push envelope");
        assert!(forwards(
            broadcast_tx,
            tracker,
            &dm_from(sender, encode_envelope(&envelope).expect("encode"), true)
        ));
    }

    #[test]
    fn push_cursor_offers_each_push_once_across_attach_and_lag() {
        let peer = AgentKeypair::generate().expect("peer");
        let (tx, _) = broadcast::channel(2);
        let tracker = A2aEventTracker::new();
        let seqs = |events: &[SseEvent]| -> Vec<(String, u64)> {
            events
                .iter()
                .map(|e| {
                    let task = e.data["task_id"].as_str().expect("task").to_string();
                    (task, e.data["seq"].as_u64().expect("seq"))
                })
                .collect()
        };

        push_from(&tx, &tracker, &peer, "a", 0);
        push_from(&tx, &tracker, &peer, "a", 1);
        let mut rx = tx.subscribe();
        push_from(&tx, &tracker, &peer, "b", 0);

        let mut cursor = A2aPushCursor::default();
        let attached = cursor.take_missed(&tracker);
        assert_eq!(
            seqs(&attached),
            [("a".to_string(), 1), ("b".to_string(), 0)]
        );
        assert!(!cursor.admit_live(&rx.try_recv().expect("live b")));
        push_from(&tx, &tracker, &peer, "b", 1);
        assert!(cursor.admit_live(&rx.try_recv().expect("live b1")));

        for task in ["c", "d", "e"] {
            push_from(&tx, &tracker, &peer, task, 0);
        }
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(1))
        ));
        let missed = cursor.take_missed(&tracker);
        assert_eq!(
            seqs(&missed),
            ["c", "d", "e"].map(|task| (task.to_string(), 0))
        );
        assert!(!cursor.admit_live(&rx.try_recv().expect("live d")));
        assert!(!cursor.admit_live(&rx.try_recv().expect("live e")));
        assert!(cursor.take_missed(&tracker).is_empty());
        assert!(cursor.replayed.is_empty());
    }
}
