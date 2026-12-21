//! A2A-over-x0x transport binding — envelope codec, unary RPC, streaming, and push.
//!
//! Implements §4–§6 of `docs/design/a2a-over-x0x-binding.md`: unary A2A
//! JSON-RPC methods (`message/send`, `tasks/get`, `tasks/cancel`, …),
//! streaming (`message/stream`, `tasks/resubscribe`), and push notification
//! config CRUD (`tasks/pushNotificationConfig/{set,get,delete}`) carried over
//! x0x direct messages with `corrId` correlation. "A2A semantics, x0x delivery."
//!
//! Wire envelope — versioned and additive:
//!
//! ```json
//! {
//!   "x0xBinding": "a2a/1",
//!   "corrId": "<corr-id>",
//!   "kind": "request",
//!   "jsonrpc": { "jsonrpc": "2.0", "method": "message/send", "params": {}, "id": "<corr-id>" }
//! }
//! ```
//!
//! `<corr-id>` is an opaque correlation string chosen by the caller; peers
//! must echo it verbatim and must not parse it. This implementation emits
//! `<uuid>-<call-token>` (see [`BindingSession::call`](crate::a2a::binding::BindingSession::call)), and the JSON-RPC
//! `id` is that same string.
//!
//! Forward-compat rules (both directions):
//!
//! - Receivers skip envelopes whose `x0xBinding` version they do not speak.
//! - Receivers skip unknown `kind` values, so streaming/push kinds
//!   (`stream`, `stream-end`, `stream-cancel`, `push`) are safely skipped by
//!   v0.65/v0.66 peers. `kind` is therefore a plain string on the wire, not a
//!   closed enum.
//! - New envelope members (`seq`, `stream`, `taskId`) are optional and omitted
//!   on unary frames so v0.65/v0.66 unary serialization is unchanged.
//! - Unknown JSON members are ignored (serde default).
//!
//! Delivery uses `send_direct_with_config` preferring the `RawQuicAcked`
//! path (design §4 delivery proof), falling back per `DmSendConfig`
//! policy when no live raw connection exists.

use crate::a2a::push::{
    deliver_push_notification, validate_push_config, verify_push_payload, PushConfigError,
    PushNotificationConfig, PushPolicy, SignedPushPayload, ValidatedPushConfig,
};
use crate::dm::{DmError, DmSendConfig};
use crate::identity::AgentId;
use crate::Agent;
use dashmap::mapref::entry::Entry as DashEntry;
use dashmap::DashMap;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, oneshot, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};
use uuid::Uuid;

/// Binding wire version carried in the `x0xBinding` envelope member.
///
/// `<name>/<major>` token: receivers skip envelopes whose version they do
/// not understand, and skip unknown `kind` values, so new envelope kinds
/// stay additive.
pub const X0X_BINDING_VERSION: &str = "a2a/1";

/// Envelope `kind` for a JSON-RPC request.
pub const KIND_REQUEST: &str = "request";
/// Envelope `kind` for a JSON-RPC response.
pub const KIND_RESPONSE: &str = "response";
/// Envelope `kind` for one streamed task update event.
pub const KIND_STREAM: &str = "stream";
/// Envelope `kind` terminating a stream sequence.
pub const KIND_STREAM_END: &str = "stream-end";
/// Envelope `kind` cancelling an active server-side stream subscription.
pub const KIND_STREAM_CANCEL: &str = "stream-cancel";
/// Envelope `kind` carrying a signed task push notification.
pub const KIND_PUSH: &str = "push";

/// JSON-RPC version member (always `"2.0"`).
const JSONRPC_2_0: &str = "2.0";

/// JSON-RPC 2.0 error code: parse error.
pub const JSONRPC_PARSE_ERROR: i64 = -32700;
/// JSON-RPC 2.0 error code: invalid request.
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0 error code: method not found.
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 error code: invalid params.
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
/// JSON-RPC 2.0 error code: internal error.
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;

/// A2A error code: task not found.
pub const A2A_TASK_NOT_FOUND: i64 = -32001;
/// A2A error code: task cannot be canceled.
pub const A2A_TASK_NOT_CANCELABLE: i64 = -32002;
/// A2A error code: push notifications not supported.
pub const A2A_PUSH_NOTIFICATION_NOT_SUPPORTED: i64 = -32003;
/// A2A error code: operation not supported.
pub const A2A_UNSUPPORTED_OPERATION: i64 = -32004;
/// A2A error code: unauthorized requester or subscriber.
pub const A2A_UNAUTHORIZED: i64 = -32005;

/// Max out-of-order stream frames buffered before reporting a sequence gap.
const MAX_REORDER_WINDOW: usize = 64;

/// Bounded per-stream delivery channel depth.
const STREAM_CHANNEL_CAPACITY: usize = 128;

/// Broadcast buffer size for local A2A stream/push events.
const LOCAL_EVENT_BROADCAST_CAPACITY: usize = 256;

// ─── Envelope ─────────────────────────────────────────────────────────────

/// One binding envelope — the DM payload unit for A2A-over-x0x traffic.
///
/// `kind` is a plain string (not a closed enum) so envelopes carrying kinds
/// introduced by later increments still decode on old peers, which skip
/// them. `jsonrpc` carries the verbatim A2A JSON-RPC 2.0 body (or signed
/// push payload for [`KIND_PUSH`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BindingEnvelope {
    /// Binding version token — must equal [`X0X_BINDING_VERSION`].
    #[serde(rename = "x0xBinding")]
    pub binding: String,
    /// Correlation id tying responses/stream frames to their request.
    #[serde(rename = "corrId")]
    pub corr_id: String,
    /// Envelope kind — `request` / `response` / `stream` / `stream-end` /
    /// `stream-cancel` / `push`; unknown kinds decode and are skipped.
    pub kind: String,
    /// Monotonic sequence number for ordered stream/push frames.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// Marks a request envelope as opening a streaming response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    /// Optional task identifier carried alongside stream/push envelopes.
    #[serde(rename = "taskId", default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Verbatim JSON-RPC 2.0 request/response object or signed push payload.
    pub jsonrpc: Value,
}

impl BindingEnvelope {
    /// Build a unary envelope at the current wire version, leaving optional
    /// streaming fields absent for wire-compatibility with v0.65/v0.66 peers.
    pub fn new(
        kind: &str,
        corr_id: String,
        jsonrpc: &impl Serialize,
    ) -> Result<Self, BindingError> {
        Ok(Self {
            binding: X0X_BINDING_VERSION.to_string(),
            corr_id,
            kind: kind.to_string(),
            seq: None,
            stream: None,
            task_id: None,
            jsonrpc: serde_json::to_value(jsonrpc)
                .map_err(|e| BindingError::Encode(e.to_string()))?,
        })
    }

    /// Build a `request` envelope marked `"stream": true`.
    pub fn new_stream_request(
        corr_id: String,
        task_id: Option<String>,
        jsonrpc: &JsonRpcRequest,
    ) -> Result<Self, BindingError> {
        Ok(Self {
            binding: X0X_BINDING_VERSION.to_string(),
            corr_id,
            kind: KIND_REQUEST.to_string(),
            seq: None,
            stream: Some(true),
            task_id,
            jsonrpc: serde_json::to_value(jsonrpc)
                .map_err(|e| BindingError::Encode(e.to_string()))?,
        })
    }

    /// Build a `stream` event envelope carrying sequence number `seq`.
    pub fn new_stream_event(
        corr_id: String,
        task_id: Option<String>,
        seq: u64,
        jsonrpc: &JsonRpcResponse,
    ) -> Result<Self, BindingError> {
        Ok(Self {
            binding: X0X_BINDING_VERSION.to_string(),
            corr_id,
            kind: KIND_STREAM.to_string(),
            seq: Some(seq),
            stream: None,
            task_id,
            jsonrpc: serde_json::to_value(jsonrpc)
                .map_err(|e| BindingError::Encode(e.to_string()))?,
        })
    }

    /// Build a `stream-end` envelope terminating a stream sequence.
    pub fn new_stream_end(
        corr_id: String,
        task_id: Option<String>,
        seq: u64,
        jsonrpc: &JsonRpcResponse,
    ) -> Result<Self, BindingError> {
        Ok(Self {
            binding: X0X_BINDING_VERSION.to_string(),
            corr_id,
            kind: KIND_STREAM_END.to_string(),
            seq: Some(seq),
            stream: None,
            task_id,
            jsonrpc: serde_json::to_value(jsonrpc)
                .map_err(|e| BindingError::Encode(e.to_string()))?,
        })
    }

    /// Build a `stream-cancel` envelope asking the peer to stop streaming `corr_id`.
    #[must_use]
    pub fn new_stream_cancel(corr_id: String, task_id: Option<String>) -> Self {
        Self {
            binding: X0X_BINDING_VERSION.to_string(),
            corr_id,
            kind: KIND_STREAM_CANCEL.to_string(),
            seq: None,
            stream: None,
            task_id,
            jsonrpc: json!({}),
        }
    }

    /// Build a `push` envelope carrying a signed task notification payload.
    pub fn new_push(
        corr_id: String,
        task_id: String,
        seq: u64,
        payload: &impl Serialize,
    ) -> Result<Self, BindingError> {
        Ok(Self {
            binding: X0X_BINDING_VERSION.to_string(),
            corr_id,
            kind: KIND_PUSH.to_string(),
            seq: Some(seq),
            stream: None,
            task_id: Some(task_id),
            jsonrpc: serde_json::to_value(payload)
                .map_err(|e| BindingError::Encode(e.to_string()))?,
        })
    }
}

/// Serialize an envelope for the DM wire, enforcing the DM payload cap.
pub fn encode_envelope(envelope: &BindingEnvelope) -> Result<Vec<u8>, BindingError> {
    let bytes = serde_json::to_vec(envelope).map_err(|e| BindingError::Encode(e.to_string()))?;
    if bytes.len() > crate::direct::MAX_DIRECT_PAYLOAD_SIZE {
        return Err(BindingError::PayloadTooLarge {
            len: bytes.len(),
            max: crate::direct::MAX_DIRECT_PAYLOAD_SIZE,
        });
    }
    Ok(bytes)
}

/// Decode an envelope, rejecting binding versions this peer does not speak.
///
/// Unknown `kind` values and unknown JSON members are *not* errors — they
/// decode successfully and callers skip them (additive evolution).
pub fn decode_envelope(bytes: &[u8]) -> Result<BindingEnvelope, BindingError> {
    let envelope: BindingEnvelope =
        serde_json::from_slice(bytes).map_err(|e| BindingError::Malformed(e.to_string()))?;
    if envelope.binding != X0X_BINDING_VERSION {
        return Err(BindingError::UnsupportedVersion(envelope.binding));
    }
    Ok(envelope)
}

/// Cheap probe of a DM payload: the `x0xBinding` version token, if this is
/// an A2A binding envelope at all. The DM channel is shared with other x0x
/// protocols, so the receive loop probes before fully decoding.
#[must_use]
pub fn probe_binding_version(bytes: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Probe {
        #[serde(rename = "x0xBinding")]
        binding: Option<String>,
    }
    serde_json::from_slice::<Probe>(bytes).ok()?.binding
}

/// Return `true` if `state` is a terminal A2A task state.
#[must_use]
pub fn is_terminal_task_state(state: &str) -> bool {
    matches!(state, "completed" | "failed" | "canceled" | "rejected")
}

/// Return `true` if a task update JSON object represents a terminal event.
#[must_use]
pub fn event_is_terminal(event: &Value) -> bool {
    if event.get("final").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    event
        .get("status")
        .and_then(|s| s.get("state"))
        .and_then(Value::as_str)
        .is_some_and(is_terminal_task_state)
}

// ─── JSON-RPC 2.0 ─────────────────────────────────────────────────────────

/// A JSON-RPC 2.0 request — the `jsonrpc` member of a `request` envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// A2A method name (e.g. `message/send`).
    pub method: String,
    /// Method params, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    /// Request id — the binding mirrors the envelope `corrId` here.
    pub id: Value,
}

impl JsonRpcRequest {
    /// Build a request at JSON-RPC version 2.0.
    #[must_use]
    pub fn new(method: impl Into<String>, params: Option<Value>, id: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_2_0.to_string(),
            method: method.into(),
            params,
            id,
        }
    }
}

/// A JSON-RPC 2.0 response — the `jsonrpc` member of a `response` envelope.
///
/// Carries exactly one of `result` / `error`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Success result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
    /// Request id echoed back.
    pub id: Value,
}

impl JsonRpcResponse {
    /// A successful response.
    #[must_use]
    pub fn result(result: Value, id: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_2_0.to_string(),
            result: Some(result),
            error: None,
            id,
        }
    }

    /// An error response.
    #[must_use]
    pub fn error(error: JsonRpcError, id: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_2_0.to_string(),
            result: None,
            error: Some(error),
            id,
        }
    }
}

/// A JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Error code (e.g. [`JSONRPC_METHOD_NOT_FOUND`]).
    pub code: i64,
    /// Human-readable message.
    pub message: String,
    /// Optional structured data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    /// Build an error with no data member.
    #[must_use]
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// `-32601` — the peer has no handler registered for this method.
    #[must_use]
    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            JSONRPC_METHOD_NOT_FOUND,
            format!("method not found: {method}"),
        )
    }

    /// `-32600` — the envelope's `jsonrpc` member is not a valid request.
    #[must_use]
    pub fn invalid_request(reason: impl Into<String>) -> Self {
        Self::new(JSONRPC_INVALID_REQUEST, reason)
    }

    /// `-32602` — method parameters are missing or invalid.
    #[must_use]
    pub fn invalid_params(reason: impl Into<String>) -> Self {
        Self::new(JSONRPC_INVALID_PARAMS, reason)
    }

    /// `-32603` — internal failure (e.g. unparseable response body).
    #[must_use]
    pub fn internal(reason: impl Into<String>) -> Self {
        Self::new(JSONRPC_INTERNAL_ERROR, reason)
    }

    /// `-32001` — referenced task does not exist on this peer.
    #[must_use]
    pub fn task_not_found(task_id: &str) -> Self {
        Self::new(A2A_TASK_NOT_FOUND, format!("task not found: {task_id}"))
    }

    /// `-32004` — requested operation is unsupported by this peer.
    #[must_use]
    pub fn unsupported_operation(reason: impl Into<String>) -> Self {
        Self::new(A2A_UNSUPPORTED_OPERATION, reason)
    }

    /// `-32005` — caller is not verified or does not own the task.
    #[must_use]
    pub fn unauthorized(reason: impl Into<String>) -> Self {
        Self::new(A2A_UNAUTHORIZED, reason)
    }
}

// ─── Errors ───────────────────────────────────────────────────────────────

/// Errors surfaced by the A2A-over-x0x binding.
#[derive(Debug, thiserror::Error)]
pub enum BindingError {
    /// Payload is not a well-formed binding envelope.
    #[error("malformed binding envelope: {0}")]
    Malformed(String),
    /// Envelope carried an `x0xBinding` version this peer does not speak.
    #[error("unsupported x0xBinding version {0:?}")]
    UnsupportedVersion(String),
    /// Serializing an envelope or JSON-RPC body failed.
    #[error("envelope encode failed: {0}")]
    Encode(String),
    /// Envelope exceeded the direct-message payload cap.
    #[error("envelope too large: {len} bytes (max {max})")]
    PayloadTooLarge {
        /// Actual encoded size.
        len: usize,
        /// Wire cap.
        max: usize,
    },
    /// The direct-message send itself failed.
    #[error("direct send failed: {0}")]
    Send(#[from] DmError),
    /// No correlated response arrived within the configured timeout.
    #[error("request timed out after {0:?}")]
    Timeout(Duration),
    /// The peer answered with a JSON-RPC error object.
    #[error("remote error {code}: {message}")]
    Remote {
        /// JSON-RPC error code.
        code: i64,
        /// Human-readable message.
        message: String,
        /// Optional structured data.
        data: Option<Value>,
    },
    /// Response carried neither (or both) `result` and `error`.
    #[error("invalid JSON-RPC response: {0}")]
    InvalidResponse(String),
    /// The session was shut down while a request was in flight.
    ///
    /// Also returned when this session can no longer open a correlation
    /// slot for a new call or stream, or when emitting on a closed task stream.
    #[error("binding session closed")]
    Closed,
}

impl BindingError {
    /// Return `true` when the remote peer indicated streaming is unsupported.
    #[must_use]
    pub fn is_streaming_unsupported(&self) -> bool {
        matches!(
            self,
            Self::Remote {
                code: JSONRPC_METHOD_NOT_FOUND | A2A_UNSUPPORTED_OPERATION,
                ..
            }
        )
    }

    /// Return `true` when a streaming caller should fall back to `tasks/get`.
    #[must_use]
    pub fn should_fallback_to_tasks_get(&self) -> bool {
        self.is_streaming_unsupported() || matches!(self, Self::Timeout(_))
    }
}

// ─── Local Events & Streaming Types ───────────────────────────────────────

/// Verified A2A stream or push event emitted to local subscribers of a [`BindingSession`].
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum A2aLocalEvent {
    /// One streamed task event received from `peer`.
    Stream {
        /// Verified sender agent id.
        peer: AgentId,
        /// Stream correlation id.
        corr_id: String,
        /// Task identifier, when present.
        task_id: Option<String>,
        /// Monotonic stream sequence number.
        seq: u64,
        /// Event payload.
        event: Value,
    },
    /// End-of-stream marker received from `peer`.
    StreamEnd {
        /// Verified sender agent id.
        peer: AgentId,
        /// Stream correlation id.
        corr_id: String,
        /// Task identifier, when present.
        task_id: Option<String>,
        /// Sequence number of the terminal marker.
        seq: u64,
        /// Optional terminal error.
        error: Option<JsonRpcError>,
    },
    /// Signed push notification verified against `peer`.
    Push {
        /// Verified sender agent id.
        peer: AgentId,
        /// Task identifier.
        task_id: String,
        /// Monotonic per-task sequence number.
        seq: u64,
        /// Task update payload.
        event: Value,
        /// Optional notification token configured by the client.
        token: Option<String>,
    },
}

/// One ordered event yielded by [`A2aEventStream::next`].
#[derive(Debug, Clone, PartialEq)]
pub struct StreamEvent {
    /// Monotonic sequence number within the task stream.
    pub seq: u64,
    /// Task identifier carried by the envelope, if any.
    pub task_id: Option<String>,
    /// Event body extracted from the JSON-RPC `result` member.
    pub data: Value,
}

/// Context passed to a server-side streaming handler (e.g. `message/stream`).
#[derive(Debug, Clone)]
pub struct StreamRequestContext {
    /// Verified originating requester.
    pub peer: AgentId,
    /// Correlation id of the request opening this stream.
    pub corr_id: String,
    /// Task identifier assigned to this stream.
    pub task_id: String,
    /// JSON-RPC request params, if any.
    pub params: Option<Value>,
}

/// Application handler for one A2A method: params in, JSON-RPC result or
/// error out. Handlers run in their own tasks so a slow handler never
/// blocks the receive loop.
pub type BindingHandler =
    Arc<dyn Fn(Option<Value>) -> BoxFuture<'static, Result<Value, JsonRpcError>> + Send + Sync>;

/// Application handler for a streaming A2A method (e.g. `message/stream`).
pub type StreamBindingHandler =
    Arc<dyn Fn(StreamRequestContext, TaskEventSink) -> BoxFuture<'static, ()> + Send + Sync>;

/// Per-session configuration.
#[derive(Debug, Clone)]
pub struct BindingConfig {
    /// Max wait for a correlated response (or first stream frame) before
    /// failing with [`BindingError::Timeout`].
    pub request_timeout: Duration,
    /// DM send behaviour for requests, responses, stream frames, and DM pushes.
    pub send_config: DmSendConfig,
    /// Maximum number of concurrently executing inbound request handlers.
    pub max_concurrent_handlers: usize,
    /// Maximum buffered events retained per task for `tasks/resubscribe`.
    pub stream_event_buffer: usize,
    /// Idle timeout awaiting the next event on an open [`A2aEventStream`].
    pub stream_idle_timeout: Duration,
    /// Policy governing push notification validation and delivery.
    pub push_policy: PushPolicy,
}

impl Default for BindingConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(30),
            send_config: DmSendConfig {
                prefer_raw_quic_if_connected: true,
                // #2187: keep the pre-#2187 dial for the preferred raw
                // attempt, bounded by the 4 s receive-ACK timeout.
                dial_for_raw_quic: true,
                raw_quic_receive_ack_timeout: Some(Duration::from_secs(4)),
                ..DmSendConfig::default()
            },
            max_concurrent_handlers: 64,
            stream_event_buffer: 256,
            stream_idle_timeout: Duration::from_secs(60),
            push_policy: PushPolicy::default(),
        }
    }
}

#[derive(Debug, Clone)]
enum TaskSignal {
    Event(u64, Value),
    End(u64, Option<JsonRpcError>),
}

struct TaskStreamData {
    events: VecDeque<(u64, Value)>,
    next_seq: u64,
    terminal: bool,
    terminal_error: Option<JsonRpcError>,
    push_config: Option<ValidatedPushConfig>,
}

struct TaskStreamState {
    task_id: String,
    owner: AgentId,
    inner: Mutex<TaskStreamData>,
    notify: broadcast::Sender<TaskSignal>,
}

/// Server-side handle for emitting ordered task updates to subscribers and push targets.
#[derive(Clone)]
pub struct TaskEventSink {
    session: Arc<SessionInner>,
    task: Arc<TaskStreamState>,
    finished: Arc<AtomicBool>,
}

impl TaskEventSink {
    /// Identifier of the task this sink writes to.
    #[must_use]
    pub fn task_id(&self) -> &str {
        &self.task.task_id
    }

    /// Authenticated agent that originated this task.
    #[must_use]
    pub fn owner(&self) -> AgentId {
        self.task.owner
    }

    /// Append one task update event, fan it out to live subscribers, and
    /// dispatch an authenticated push notification when configured.
    ///
    /// A terminal event (see [`event_is_terminal`]) automatically closes the
    /// stream with a `stream-end` envelope after the event.
    pub async fn emit(&self, event: Value) -> Result<u64, BindingError> {
        let is_term = event_is_terminal(&event);
        let (seq, end_seq, push_config) = {
            let mut data = self.task.inner.lock().map_err(|_| BindingError::Closed)?;
            if data.terminal {
                return Err(BindingError::Closed);
            }
            let seq = data.next_seq;
            data.next_seq = data.next_seq.saturating_add(1);
            data.events.push_back((seq, event.clone()));
            while data.events.len() > self.session.config.stream_event_buffer.max(1) {
                data.events.pop_front();
            }
            let end_seq = if is_term {
                data.terminal = true;
                Some(data.next_seq)
            } else {
                None
            };
            (seq, end_seq, data.push_config.clone())
        };

        let _ = self.task.notify.send(TaskSignal::Event(seq, event.clone()));
        if let Some(end_seq) = end_seq {
            self.finished.store(true, Ordering::Release);
            let _ = self.task.notify.send(TaskSignal::End(end_seq, None));
        }

        if let Some(cfg) = push_config {
            let agent = Arc::clone(&self.session.agent);
            let send_config = self.session.config.send_config.clone();
            let task_id = self.task.task_id.clone();
            let timeout = self.session.config.push_policy.delivery_timeout;
            tokio::spawn(async move {
                if let Err(err) = deliver_push_notification(
                    &agent,
                    &send_config,
                    &cfg,
                    &task_id,
                    seq,
                    &event,
                    timeout,
                )
                .await
                {
                    warn!(%task_id, seq, %err, "failed to deliver A2A push notification");
                }
            });
        }

        Ok(seq)
    }

    /// Close the task stream cleanly without emitting another event.
    pub async fn finish(&self) -> Result<(), BindingError> {
        self.terminate(None);
        Ok(())
    }

    /// Close the task stream with a JSON-RPC error reported in `stream-end`.
    pub async fn fail(&self, error: JsonRpcError) -> Result<(), BindingError> {
        self.terminate(Some(error));
        Ok(())
    }

    fn terminate(&self, error: Option<JsonRpcError>) {
        if self.finished.swap(true, Ordering::AcqRel) {
            return;
        }
        let end_seq = {
            let Ok(mut data) = self.task.inner.lock() else {
                return;
            };
            if data.terminal {
                return;
            }
            data.terminal = true;
            data.terminal_error = error.clone();
            data.next_seq
        };
        let _ = self.task.notify.send(TaskSignal::End(end_seq, error));
    }
}

impl Drop for TaskEventSink {
    fn drop(&mut self) {
        if Arc::strong_count(&self.finished) == 1 && !self.finished.load(Ordering::Acquire) {
            self.terminate(None);
        }
    }
}

struct SessionInner {
    agent: Arc<Agent>,
    /// method name → unary handler.
    handlers: DashMap<String, BindingHandler>,
    /// method name → streaming handler.
    stream_handlers: DashMap<String, StreamBindingHandler>,
    /// corrId → the in-flight unary call authorised to consume that corrId.
    in_flight: DashMap<String, InFlightCall>,
    /// corrId → the in-flight stream authorised to consume that corrId.
    in_flight_streams: DashMap<String, InFlightStream>,
    /// taskId → server-side task state & replay buffer.
    tasks: DashMap<String, Arc<TaskStreamState>>,
    /// corrId → (subscriber AgentId, cancellation token) for active server streams.
    active_server_streams: DashMap<String, (AgentId, CancellationToken)>,
    /// Backpressure cap on concurrently running inbound handlers.
    handler_semaphore: Arc<Semaphore>,
    /// Monotonic per-session source of call/stream tokens.
    call_tokens: AtomicU64,
    /// Spawned per-request handler/feeder tasks; aborted on session drop.
    handler_tasks: Mutex<JoinSet<()>>,
    /// Broadcast channel exposing verified stream/push events locally.
    local_events_tx: broadcast::Sender<A2aLocalEvent>,
    config: BindingConfig,
}

/// One agent's A2A-over-x0x endpoint — both client (`call`, `stream_call`,
/// `resubscribe`) and server (registered unary/stream handlers and push config
/// CRUD) over the shared DM channel.
///
/// Dropping the session aborts the receive task and any in-flight handlers.
pub struct BindingSession {
    inner: Arc<SessionInner>,
    receive_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// Client-side handle consuming an ordered A2A event stream until `stream-end`.
pub struct A2aEventStream {
    rx: mpsc::Receiver<Result<StreamDeliveryItem, BindingError>>,
    buffered_first: Option<StreamEvent>,
    idle_timeout: Duration,
    ended: bool,
    inner: Arc<SessionInner>,
    peer: AgentId,
    corr_id: String,
    task_id: Option<String>,
    call_token: u64,
}

impl A2aEventStream {
    /// Correlation id associated with this stream.
    #[must_use]
    pub fn corr_id(&self) -> &str {
        &self.corr_id
    }

    /// Task identifier associated with this stream, when known.
    #[must_use]
    pub fn task_id(&self) -> Option<&str> {
        self.task_id.as_deref()
    }

    /// Await the next ordered event, returning `None` once the stream ends cleanly.
    pub async fn next(&mut self) -> Option<Result<StreamEvent, BindingError>> {
        if let Some(ev) = self.buffered_first.take() {
            return Some(Ok(ev));
        }
        if self.ended {
            return None;
        }
        match tokio::time::timeout(self.idle_timeout, self.rx.recv()).await {
            Ok(Some(Ok(StreamDeliveryItem::Event(ev)))) => {
                if self.task_id.is_none() {
                    self.task_id = ev.task_id.clone();
                }
                Some(Ok(ev))
            }
            Ok(Some(Ok(StreamDeliveryItem::End(None)))) => {
                self.ended = true;
                None
            }
            Ok(Some(Ok(StreamDeliveryItem::End(Some(err))))) => {
                self.ended = true;
                Some(Err(BindingError::Remote {
                    code: err.code,
                    message: err.message,
                    data: err.data,
                }))
            }
            Ok(Some(Err(err))) => {
                self.ended = true;
                Some(Err(err))
            }
            Ok(None) => {
                self.ended = true;
                None
            }
            Err(_elapsed) => {
                self.ended = true;
                Some(Err(BindingError::Timeout(self.idle_timeout)))
            }
        }
    }
}

impl Drop for A2aEventStream {
    fn drop(&mut self) {
        self.inner
            .in_flight_streams
            .remove_if(&self.corr_id, |_, s| s.call_token == self.call_token);
        if !self.ended {
            let agent = Arc::clone(&self.inner.agent);
            let peer = self.peer;
            let corr_id = self.corr_id.clone();
            let task_id = self.task_id.clone();
            let send_config = self.inner.config.send_config.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let env = BindingEnvelope::new_stream_cancel(corr_id, task_id);
                    if let Ok(bytes) = encode_envelope(&env) {
                        let _ = agent
                            .send_direct_with_config(&peer, bytes, send_config)
                            .await;
                    }
                });
            }
        }
    }
}

impl BindingSession {
    /// Start a session on `agent`, spawning the DM receive loop.
    #[must_use]
    pub fn start(agent: Arc<Agent>, config: BindingConfig) -> Self {
        let cap = config.max_concurrent_handlers.max(1);
        let (local_events_tx, _) = broadcast::channel(LOCAL_EVENT_BROADCAST_CAPACITY);
        let inner = Arc::new(SessionInner {
            agent,
            handlers: DashMap::new(),
            stream_handlers: DashMap::new(),
            in_flight: DashMap::new(),
            in_flight_streams: DashMap::new(),
            tasks: DashMap::new(),
            active_server_streams: DashMap::new(),
            handler_semaphore: Arc::new(Semaphore::new(cap)),
            call_tokens: AtomicU64::new(1),
            handler_tasks: Mutex::new(JoinSet::new()),
            local_events_tx,
            config,
        });
        let rx = inner.agent.subscribe_direct();
        let loop_inner = Arc::clone(&inner);
        let receive_task = tokio::spawn(async move { receive_loop(loop_inner, rx).await });
        Self {
            inner,
            receive_task: Mutex::new(Some(receive_task)),
        }
    }

    /// Subscribe to verified stream and push events delivered to this session.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<A2aLocalEvent> {
        self.inner.local_events_tx.subscribe()
    }

    /// Register `handler` for a unary A2A method (e.g. `message/send`).
    pub fn register_handler<F, Fut>(&self, method: &str, handler: F)
    where
        F: Fn(Option<Value>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, JsonRpcError>> + Send + 'static,
    {
        self.inner.handlers.insert(
            method.to_string(),
            Arc::new(move |params| Box::pin(handler(params)) as BoxFuture<'static, _>),
        );
    }

    /// Register `handler` for a streaming A2A method (e.g. `message/stream`).
    pub fn register_stream_handler<F, Fut>(&self, method: &str, handler: F)
    where
        F: Fn(StreamRequestContext, TaskEventSink) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.inner.stream_handlers.insert(
            method.to_string(),
            Arc::new(move |ctx, sink| Box::pin(handler(ctx, sink)) as BoxFuture<'static, ()>),
        );
    }

    /// Create a server-side task stream owned by `owner`.
    pub fn create_task_stream(
        &self,
        task_id: impl Into<String>,
        owner: AgentId,
    ) -> Result<TaskEventSink, BindingError> {
        let task_id = task_id.into();
        let buf_cap = self.inner.config.stream_event_buffer.max(1);
        let (notify, _) = broadcast::channel(buf_cap.saturating_mul(2).max(16));
        let state = Arc::new(TaskStreamState {
            task_id: task_id.clone(),
            owner,
            inner: Mutex::new(TaskStreamData {
                events: VecDeque::new(),
                next_seq: 0,
                terminal: false,
                terminal_error: None,
                push_config: None,
            }),
            notify,
        });
        match self.inner.tasks.entry(task_id) {
            DashEntry::Occupied(_) => Err(BindingError::InvalidResponse(
                "task stream already exists".to_string(),
            )),
            DashEntry::Vacant(slot) => {
                slot.insert(Arc::clone(&state));
                Ok(TaskEventSink {
                    session: Arc::clone(&self.inner),
                    task: state,
                    finished: Arc::new(AtomicBool::new(false)),
                })
            }
        }
    }

    /// Number of unary `call`s currently awaiting a correlated response.
    #[must_use]
    pub fn in_flight_len(&self) -> usize {
        self.inner.in_flight.len()
    }

    /// Number of client event streams currently awaiting frames.
    #[must_use]
    pub fn in_flight_streams_len(&self) -> usize {
        self.inner.in_flight_streams.len()
    }

    /// Call a unary A2A method on `peer` and await its correlated response.
    pub async fn call(
        &self,
        peer: &AgentId,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, BindingError> {
        let call_token = next_call_token(&self.inner.call_tokens)?;
        let corr_id = format!("{}-{call_token}", Uuid::new_v4());
        let request = JsonRpcRequest::new(method, params, Value::String(corr_id.clone()));
        let envelope = BindingEnvelope::new(KIND_REQUEST, corr_id.clone(), &request)?;
        let bytes = encode_envelope(&envelope)?;

        let (tx, rx) = oneshot::channel();
        match self.inner.in_flight.entry(corr_id.clone()) {
            DashEntry::Occupied(_) => {
                warn!(%corr_id, "correlation id already in flight; refusing to overwrite");
                return Err(BindingError::Closed);
            }
            DashEntry::Vacant(slot) => {
                slot.insert(InFlightCall {
                    expected_peer: *peer,
                    expected_jsonrpc_id: Value::String(corr_id.clone()),
                    call_token,
                    waiter: tx,
                });
            }
        }
        let _cleanup = InFlightCleanup {
            in_flight: &self.inner.in_flight,
            corr_id: corr_id.clone(),
            call_token,
        };

        if let Err(err) = self
            .inner
            .agent
            .send_direct_with_config(peer, bytes, self.inner.config.send_config.clone())
            .await
        {
            return Err(BindingError::Send(err));
        }
        debug!(%corr_id, method, "a2a request sent");

        let response = match tokio::time::timeout(self.inner.config.request_timeout, rx).await {
            Ok(Ok(response)) => response,
            Ok(Err(_sender_dropped)) => return Err(BindingError::Closed),
            Err(_elapsed) => {
                return Err(BindingError::Timeout(self.inner.config.request_timeout));
            }
        };
        response_into_result(response)
    }

    /// Open a streaming A2A method call (e.g. `message/stream`) on `peer`.
    ///
    /// If the remote peer does not support streaming (e.g. a v0.65/v0.66 peer),
    /// it returns [`BindingError::Remote`] with `-32601` (or times out if the
    /// request is silently ignored); callers can check
    /// [`BindingError::should_fallback_to_tasks_get`].
    pub async fn stream_call(
        &self,
        peer: &AgentId,
        method: &str,
        params: Option<Value>,
    ) -> Result<A2aEventStream, BindingError> {
        let task_id = params.as_ref().and_then(extract_task_id_from_params);
        self.open_stream(peer, method, params, task_id, 0).await
    }

    /// Resubscribe to an existing task stream on `peer`, resuming strictly after
    /// `after_seq` when supplied.
    pub async fn resubscribe(
        &self,
        peer: &AgentId,
        task_id: &str,
        after_seq: Option<u64>,
    ) -> Result<A2aEventStream, BindingError> {
        let mut params = serde_json::Map::new();
        params.insert("id".to_string(), Value::String(task_id.to_string()));
        if let Some(seq) = after_seq {
            params.insert("afterSeq".to_string(), json!(seq));
        }
        let expected_start = after_seq.map_or(0, |s| s.saturating_add(1));
        self.open_stream(
            peer,
            "tasks/resubscribe",
            Some(Value::Object(params)),
            Some(task_id.to_string()),
            expected_start,
        )
        .await
    }

    async fn open_stream(
        &self,
        peer: &AgentId,
        method: &str,
        params: Option<Value>,
        task_id: Option<String>,
        expected_start_seq: u64,
    ) -> Result<A2aEventStream, BindingError> {
        let call_token = next_call_token(&self.inner.call_tokens)?;
        let corr_id = format!("{}-{call_token}", Uuid::new_v4());
        let request = JsonRpcRequest::new(method, params, Value::String(corr_id.clone()));
        let envelope =
            BindingEnvelope::new_stream_request(corr_id.clone(), task_id.clone(), &request)?;
        let bytes = encode_envelope(&envelope)?;

        let (tx, mut rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        match self.inner.in_flight_streams.entry(corr_id.clone()) {
            DashEntry::Occupied(_) => return Err(BindingError::Closed),
            DashEntry::Vacant(slot) => {
                slot.insert(InFlightStream {
                    expected_peer: *peer,
                    expected_jsonrpc_id: Value::String(corr_id.clone()),
                    call_token,
                    expected_next_seq: expected_start_seq,
                    reorder_buf: BTreeMap::new(),
                    tx,
                });
            }
        }

        let mut cleanup = InFlightStreamCleanup {
            in_flight_streams: &self.inner.in_flight_streams,
            corr_id: corr_id.clone(),
            call_token,
            active: true,
        };

        if let Err(err) = self
            .inner
            .agent
            .send_direct_with_config(peer, bytes, self.inner.config.send_config.clone())
            .await
        {
            return Err(BindingError::Send(err));
        }

        let first = match tokio::time::timeout(self.inner.config.request_timeout, rx.recv()).await {
            Ok(Some(item)) => item,
            Ok(None) => return Err(BindingError::Closed),
            Err(_elapsed) => {
                return Err(BindingError::Timeout(self.inner.config.request_timeout));
            }
        };

        let (buffered_first, ended, resolved_task_id) = match first {
            Ok(StreamDeliveryItem::Event(ev)) => {
                let tid = task_id.or_else(|| ev.task_id.clone());
                (Some(ev), false, tid)
            }
            Ok(StreamDeliveryItem::End(None)) => (None, true, task_id),
            Ok(StreamDeliveryItem::End(Some(err))) => {
                return Err(BindingError::Remote {
                    code: err.code,
                    message: err.message,
                    data: err.data,
                });
            }
            Err(err) => return Err(err),
        };

        cleanup.active = false;
        Ok(A2aEventStream {
            rx,
            buffered_first,
            idle_timeout: self.inner.config.stream_idle_timeout,
            ended,
            inner: Arc::clone(&self.inner),
            peer: *peer,
            corr_id,
            task_id: resolved_task_id,
            call_token,
        })
    }

    /// Configure push notifications for `task_id` on `peer`.
    pub async fn set_push_notification_config(
        &self,
        peer: &AgentId,
        task_id: &str,
        config: &PushNotificationConfig,
    ) -> Result<Value, BindingError> {
        self.call(
            peer,
            "tasks/pushNotificationConfig/set",
            Some(json!({
                "id": task_id,
                "pushNotificationConfig": config,
            })),
        )
        .await
    }

    /// Fetch the redacted push notification configuration for `task_id` on `peer`.
    pub async fn get_push_notification_config(
        &self,
        peer: &AgentId,
        task_id: &str,
    ) -> Result<Value, BindingError> {
        self.call(
            peer,
            "tasks/pushNotificationConfig/get",
            Some(json!({ "id": task_id })),
        )
        .await
    }

    /// Delete any push notification configuration for `task_id` on `peer`.
    pub async fn delete_push_notification_config(
        &self,
        peer: &AgentId,
        task_id: &str,
    ) -> Result<Value, BindingError> {
        self.call(
            peer,
            "tasks/pushNotificationConfig/delete",
            Some(json!({ "id": task_id })),
        )
        .await
    }
}

impl Drop for BindingSession {
    fn drop(&mut self) {
        if let Ok(Some(task)) = self.receive_task.lock().map(|mut slot| slot.take()) {
            task.abort();
        }
        if let Ok(mut tasks) = self.inner.handler_tasks.lock() {
            tasks.abort_all();
        }
    }
}

struct InFlightCleanup<'a> {
    in_flight: &'a DashMap<String, InFlightCall>,
    corr_id: String,
    call_token: u64,
}

impl Drop for InFlightCleanup<'_> {
    fn drop(&mut self) {
        self.in_flight
            .remove_if(&self.corr_id, |_, call| call.call_token == self.call_token);
    }
}

struct InFlightStreamCleanup<'a> {
    in_flight_streams: &'a DashMap<String, InFlightStream>,
    corr_id: String,
    call_token: u64,
    active: bool,
}

impl Drop for InFlightStreamCleanup<'_> {
    fn drop(&mut self) {
        if self.active {
            self.in_flight_streams
                .remove_if(&self.corr_id, |_, s| s.call_token == self.call_token);
        }
    }
}

struct InFlightCall {
    expected_peer: AgentId,
    expected_jsonrpc_id: Value,
    call_token: u64,
    waiter: oneshot::Sender<JsonRpcResponse>,
}

#[derive(Debug, Clone)]
enum StreamDeliveryItem {
    Event(StreamEvent),
    End(Option<JsonRpcError>),
}

struct InFlightStream {
    expected_peer: AgentId,
    expected_jsonrpc_id: Value,
    call_token: u64,
    expected_next_seq: u64,
    reorder_buf: BTreeMap<u64, StreamDeliveryItem>,
    tx: mpsc::Sender<Result<StreamDeliveryItem, BindingError>>,
}

fn response_into_result(response: JsonRpcResponse) -> Result<Value, BindingError> {
    match (response.result, response.error) {
        (Some(value), None) => Ok(value),
        (None, Some(error)) => Err(BindingError::Remote {
            code: error.code,
            message: error.message,
            data: error.data,
        }),
        (result, error) => Err(BindingError::InvalidResponse(format!(
            "exactly one of result/error required (result present: {}, error present: {})",
            result.is_some(),
            error.is_some()
        ))),
    }
}

fn extract_task_id_from_params(params: &Value) -> Option<String> {
    params
        .get("id")
        .or_else(|| params.get("taskId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

async fn receive_loop(inner: Arc<SessionInner>, mut rx: crate::direct::DirectMessageReceiver) {
    while let Some(msg) = rx.recv().await {
        if msg
            .trust_decision
            .is_some_and(|d| d != crate::trust::TrustDecision::Accept)
        {
            continue;
        }
        let Some(version) = probe_binding_version(&msg.payload) else {
            continue;
        };
        if version != X0X_BINDING_VERSION {
            debug!(%version, "skipping A2A binding envelope with unsupported version");
            continue;
        }
        let envelope = match decode_envelope(&msg.payload) {
            Ok(envelope) => envelope,
            Err(err) => {
                warn!(%err, "dropping malformed A2A binding envelope");
                continue;
            }
        };
        match envelope.kind.as_str() {
            KIND_REQUEST => {
                let Ok(permit) = Arc::clone(&inner.handler_semaphore).try_acquire_owned() else {
                    warn!(corr_id = %envelope.corr_id, "handler concurrency limit reached; rejecting");
                    let err_resp = JsonRpcResponse::error(
                        JsonRpcError::internal("server busy"),
                        envelope.jsonrpc.get("id").cloned().unwrap_or(Value::Null),
                    );
                    let sender = msg.sender;
                    let busy_inner = Arc::clone(&inner);
                    let corr_id = envelope.corr_id;
                    tokio::spawn(async move {
                        busy_inner.send_response(&sender, corr_id, &err_resp).await;
                    });
                    continue;
                };
                let handler_inner = Arc::clone(&inner);
                let sender = msg.sender;
                let verified = msg.verified;
                let Ok(mut tasks) = inner.handler_tasks.lock() else {
                    warn!("handler task set poisoned; dropping request");
                    continue;
                };
                while tasks.try_join_next().is_some() {}
                tasks.spawn(async move {
                    let _permit = permit;
                    handler_inner
                        .handle_request(sender, verified, envelope)
                        .await;
                });
            }
            KIND_RESPONSE => {
                if !deliver_response(&inner.in_flight, msg.sender, msg.verified, &envelope) {
                    deliver_stream_error_response(
                        &inner.in_flight_streams,
                        msg.sender,
                        msg.verified,
                        &envelope,
                    );
                }
            }
            KIND_STREAM => {
                if let Some(ev) = deliver_stream_frame(
                    &inner.in_flight_streams,
                    msg.sender,
                    msg.verified,
                    &envelope,
                ) {
                    let _ = inner.local_events_tx.send(A2aLocalEvent::Stream {
                        peer: msg.sender,
                        corr_id: envelope.corr_id,
                        task_id: ev.task_id,
                        seq: ev.seq,
                        event: ev.data,
                    });
                }
            }
            KIND_STREAM_END => {
                if let Some((seq, err)) = deliver_stream_end(
                    &inner.in_flight_streams,
                    msg.sender,
                    msg.verified,
                    &envelope,
                ) {
                    let _ = inner.local_events_tx.send(A2aLocalEvent::StreamEnd {
                        peer: msg.sender,
                        corr_id: envelope.corr_id,
                        task_id: envelope.task_id,
                        seq,
                        error: err,
                    });
                }
            }
            KIND_STREAM_CANCEL => {
                if msg.verified {
                    if let Some((_, (_owner, token))) = inner
                        .active_server_streams
                        .remove_if(&envelope.corr_id, |_, (owner, _)| *owner == msg.sender)
                    {
                        token.cancel();
                    }
                }
            }
            KIND_PUSH => {
                if !msg.verified {
                    continue;
                }
                let Ok(signed) = serde_json::from_value::<SignedPushPayload>(envelope.jsonrpc)
                else {
                    warn!(corr_id = %envelope.corr_id, "dropping malformed A2A push payload");
                    continue;
                };
                if let Err(err) = verify_push_payload(&signed, Some(&msg.sender)) {
                    warn!(corr_id = %envelope.corr_id, %err, "dropping unverified A2A push payload");
                    continue;
                }
                let _ = inner.local_events_tx.send(A2aLocalEvent::Push {
                    peer: msg.sender,
                    task_id: signed.task_id,
                    seq: signed.seq,
                    event: signed.event,
                    token: signed.token,
                });
            }
            other => {
                trace!(kind = %other, "skipping unknown A2A binding envelope kind");
            }
        }
    }
    debug!("a2a binding receive loop ended (DM channel closed)");
}

impl SessionInner {
    async fn send_response(&self, peer: &AgentId, corr_id: String, response: &JsonRpcResponse) {
        let result = BindingEnvelope::new(KIND_RESPONSE, corr_id, response)
            .and_then(|env| encode_envelope(&env));
        let bytes = match result {
            Ok(bytes) => bytes,
            Err(err) => {
                warn!(%err, "failed to encode A2A response; dropping");
                return;
            }
        };
        if let Err(err) = self
            .agent
            .send_direct_with_config(peer, bytes, self.config.send_config.clone())
            .await
        {
            warn!(%err, "failed to send A2A response");
        }
    }

    async fn send_stream_event(
        &self,
        peer: &AgentId,
        corr_id: &str,
        task_id: &str,
        seq: u64,
        jsonrpc_id: &Value,
        event: Value,
    ) -> Result<(), BindingError> {
        let resp = JsonRpcResponse::result(event, jsonrpc_id.clone());
        let env = BindingEnvelope::new_stream_event(
            corr_id.to_string(),
            Some(task_id.to_string()),
            seq,
            &resp,
        )?;
        let bytes = encode_envelope(&env)?;
        self.agent
            .send_direct_with_config(peer, bytes, self.config.send_config.clone())
            .await?;
        Ok(())
    }

    async fn send_stream_end(
        &self,
        peer: &AgentId,
        corr_id: &str,
        task_id: &str,
        seq: u64,
        jsonrpc_id: &Value,
        error: Option<JsonRpcError>,
    ) {
        let resp = match error {
            Some(err) => JsonRpcResponse::error(err, jsonrpc_id.clone()),
            None => JsonRpcResponse::result(json!({"end": true}), jsonrpc_id.clone()),
        };
        let result = BindingEnvelope::new_stream_end(
            corr_id.to_string(),
            Some(task_id.to_string()),
            seq,
            &resp,
        )
        .and_then(|env| encode_envelope(&env));
        let Ok(bytes) = result else {
            return;
        };
        if let Err(err) = self
            .agent
            .send_direct_with_config(peer, bytes, self.config.send_config.clone())
            .await
        {
            warn!(%err, corr_id, task_id, "failed to send A2A stream-end");
        }
    }

    async fn handle_request(
        self: Arc<Self>,
        peer: AgentId,
        verified: bool,
        envelope: BindingEnvelope,
    ) {
        let envelope_task_id = envelope.task_id.clone();
        let request = match serde_json::from_value::<JsonRpcRequest>(envelope.jsonrpc) {
            Ok(req) => req,
            Err(err) => {
                let resp = JsonRpcResponse::error(
                    JsonRpcError::invalid_request(format!("not a JSON-RPC 2.0 request: {err}")),
                    Value::Null,
                );
                self.send_response(&peer, envelope.corr_id, &resp).await;
                return;
            }
        };

        if let Some(stream_handler) = self
            .stream_handlers
            .get(&request.method)
            .map(|entry| Arc::clone(entry.value()))
        {
            self.handle_stream_request(
                peer,
                verified,
                envelope.corr_id,
                envelope_task_id,
                request,
                stream_handler,
            )
            .await;
            return;
        }

        match request.method.as_str() {
            "tasks/resubscribe" => {
                self.handle_resubscribe(
                    peer,
                    verified,
                    envelope.corr_id,
                    envelope_task_id,
                    request,
                )
                .await;
                return;
            }
            "tasks/pushNotificationConfig/set" => {
                let resp = self.handle_push_config_set(peer, verified, envelope_task_id, &request);
                self.send_response(&peer, envelope.corr_id, &resp).await;
                return;
            }
            "tasks/pushNotificationConfig/get" => {
                let resp = self.handle_push_config_get(peer, verified, envelope_task_id, &request);
                self.send_response(&peer, envelope.corr_id, &resp).await;
                return;
            }
            "tasks/pushNotificationConfig/delete" => {
                let resp =
                    self.handle_push_config_delete(peer, verified, envelope_task_id, &request);
                self.send_response(&peer, envelope.corr_id, &resp).await;
                return;
            }
            _ => {}
        }

        let response = self.dispatch(request).await;
        self.send_response(&peer, envelope.corr_id, &response).await;
    }

    async fn handle_stream_request(
        self: Arc<Self>,
        peer: AgentId,
        verified: bool,
        corr_id: String,
        envelope_task_id: Option<String>,
        request: JsonRpcRequest,
        handler: StreamBindingHandler,
    ) {
        if !verified {
            let resp = JsonRpcResponse::error(
                JsonRpcError::unauthorized("verified sender identity required"),
                request.id,
            );
            self.send_response(&peer, corr_id, &resp).await;
            return;
        }

        let task_id = request
            .params
            .as_ref()
            .and_then(extract_task_id_from_params)
            .or(envelope_task_id)
            .unwrap_or_else(|| format!("task-{}", Uuid::new_v4()));

        let buf_cap = self.config.stream_event_buffer.max(1);
        let (notify, _) = broadcast::channel(buf_cap.saturating_mul(2).max(16));
        let task_state = Arc::new(TaskStreamState {
            task_id: task_id.clone(),
            owner: peer,
            inner: Mutex::new(TaskStreamData {
                events: VecDeque::new(),
                next_seq: 0,
                terminal: false,
                terminal_error: None,
                push_config: None,
            }),
            notify,
        });

        match self.tasks.entry(task_id.clone()) {
            DashEntry::Occupied(existing) => {
                let err = if existing.get().owner != peer {
                    JsonRpcError::unauthorized("task belongs to another agent")
                } else {
                    JsonRpcError::invalid_params(format!("task already exists: {task_id}"))
                };
                drop(existing);
                let resp = JsonRpcResponse::error(err, request.id);
                self.send_response(&peer, corr_id, &resp).await;
                return;
            }
            DashEntry::Vacant(slot) => {
                slot.insert(Arc::clone(&task_state));
            }
        }

        // Subscribe before spawning handler so no emitted event can race the live tap.
        let sig_rx = task_state.notify.subscribe();
        let cancel = CancellationToken::new();
        self.active_server_streams
            .insert(corr_id.clone(), (peer, cancel.clone()));

        let sink = TaskEventSink {
            session: Arc::clone(&self),
            task: Arc::clone(&task_state),
            finished: Arc::new(AtomicBool::new(false)),
        };
        let ctx = StreamRequestContext {
            peer,
            corr_id: corr_id.clone(),
            task_id: task_id.clone(),
            params: request.params,
        };
        tokio::spawn(async move {
            handler(ctx, sink).await;
        });

        self.run_stream_feeder(peer, corr_id, task_id, request.id, sig_rx, 0, cancel)
            .await;
    }

    async fn handle_resubscribe(
        self: Arc<Self>,
        peer: AgentId,
        verified: bool,
        corr_id: String,
        envelope_task_id: Option<String>,
        request: JsonRpcRequest,
    ) {
        if !verified {
            let resp = JsonRpcResponse::error(
                JsonRpcError::unauthorized("verified sender identity required"),
                request.id,
            );
            self.send_response(&peer, corr_id, &resp).await;
            return;
        }
        let Some(task_id) = request
            .params
            .as_ref()
            .and_then(extract_task_id_from_params)
            .or(envelope_task_id)
        else {
            let resp =
                JsonRpcResponse::error(JsonRpcError::invalid_params("missing task id"), request.id);
            self.send_response(&peer, corr_id, &resp).await;
            return;
        };
        let after_seq = request.params.as_ref().and_then(|p| {
            p.get("afterSeq")
                .or_else(|| p.get("lastSeq"))
                .and_then(Value::as_u64)
        });
        let Some(task_state) = self.tasks.get(&task_id).map(|e| Arc::clone(e.value())) else {
            let resp = JsonRpcResponse::error(JsonRpcError::task_not_found(&task_id), request.id);
            self.send_response(&peer, corr_id, &resp).await;
            return;
        };
        if task_state.owner != peer {
            let resp = JsonRpcResponse::error(
                JsonRpcError::unauthorized("subscriber does not own this task"),
                request.id,
            );
            self.send_response(&peer, corr_id, &resp).await;
            return;
        }

        // Live tap first: subscribe before snapshotting buffered events.
        let sig_rx = task_state.notify.subscribe();
        let start_seq = after_seq.map_or(0, |s| s.saturating_add(1));
        let (replay, terminal, terminal_error, next_seq) = {
            let Ok(data) = task_state.inner.lock() else {
                let resp = JsonRpcResponse::error(
                    JsonRpcError::internal("task state poisoned"),
                    request.id,
                );
                self.send_response(&peer, corr_id, &resp).await;
                return;
            };
            let replay: Vec<(u64, Value)> = data
                .events
                .iter()
                .filter(|(seq, _)| *seq >= start_seq)
                .cloned()
                .collect();
            (
                replay,
                data.terminal,
                data.terminal_error.clone(),
                data.next_seq,
            )
        };

        let cancel = CancellationToken::new();
        self.active_server_streams
            .insert(corr_id.clone(), (peer, cancel.clone()));

        let mut expected_next = start_seq;
        for (seq, ev) in replay {
            if cancel.is_cancelled() {
                self.active_server_streams.remove(&corr_id);
                return;
            }
            if self
                .send_stream_event(&peer, &corr_id, &task_id, seq, &request.id, ev)
                .await
                .is_err()
            {
                self.active_server_streams.remove(&corr_id);
                return;
            }
            expected_next = seq.saturating_add(1);
        }

        if terminal {
            self.send_stream_end(
                &peer,
                &corr_id,
                &task_id,
                next_seq,
                &request.id,
                terminal_error,
            )
            .await;
            self.active_server_streams.remove(&corr_id);
            return;
        }

        self.run_stream_feeder(
            peer,
            corr_id,
            task_id,
            request.id,
            sig_rx,
            expected_next,
            cancel,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_stream_feeder(
        &self,
        peer: AgentId,
        corr_id: String,
        task_id: String,
        jsonrpc_id: Value,
        mut sig_rx: broadcast::Receiver<TaskSignal>,
        mut expected_next: u64,
        cancel: CancellationToken,
    ) {
        loop {
            let signal = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    break;
                }
                res = sig_rx.recv() => match res {
                    Ok(sig) => sig,
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        let err = JsonRpcError::internal(format!("stream lagged by {skipped} events"));
                        self.send_stream_end(&peer, &corr_id, &task_id, expected_next, &jsonrpc_id, Some(err)).await;
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        self.send_stream_end(&peer, &corr_id, &task_id, expected_next, &jsonrpc_id, None).await;
                        break;
                    }
                }
            };
            match signal {
                TaskSignal::Event(seq, event) => {
                    if seq < expected_next {
                        continue;
                    }
                    if self
                        .send_stream_event(&peer, &corr_id, &task_id, seq, &jsonrpc_id, event)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    expected_next = seq.saturating_add(1);
                }
                TaskSignal::End(end_seq, error) => {
                    self.send_stream_end(&peer, &corr_id, &task_id, end_seq, &jsonrpc_id, error)
                        .await;
                    break;
                }
            }
        }
        self.active_server_streams.remove(&corr_id);
    }

    fn resolve_owned_task(
        &self,
        peer: AgentId,
        verified: bool,
        envelope_task_id: Option<String>,
        request: &JsonRpcRequest,
    ) -> Result<Arc<TaskStreamState>, JsonRpcError> {
        if !verified {
            return Err(JsonRpcError::unauthorized(
                "verified sender identity required",
            ));
        }
        let Some(task_id) = request
            .params
            .as_ref()
            .and_then(extract_task_id_from_params)
            .or(envelope_task_id)
        else {
            return Err(JsonRpcError::invalid_params("missing task id"));
        };
        let Some(task) = self.tasks.get(&task_id).map(|e| Arc::clone(e.value())) else {
            return Err(JsonRpcError::task_not_found(&task_id));
        };
        if task.owner != peer {
            return Err(JsonRpcError::unauthorized(
                "requester does not own this task",
            ));
        }
        Ok(task)
    }

    fn handle_push_config_set(
        &self,
        peer: AgentId,
        verified: bool,
        envelope_task_id: Option<String>,
        request: &JsonRpcRequest,
    ) -> JsonRpcResponse {
        let task = match self.resolve_owned_task(peer, verified, envelope_task_id, request) {
            Ok(task) => task,
            Err(err) => return JsonRpcResponse::error(err, request.id.clone()),
        };
        let Some(raw_cfg) = request
            .params
            .as_ref()
            .and_then(|p| p.get("pushNotificationConfig"))
        else {
            return JsonRpcResponse::error(
                JsonRpcError::invalid_params("missing pushNotificationConfig"),
                request.id.clone(),
            );
        };
        let cfg: PushNotificationConfig = match serde_json::from_value(raw_cfg.clone()) {
            Ok(cfg) => cfg,
            Err(err) => {
                return JsonRpcResponse::error(
                    JsonRpcError::invalid_params(format!("invalid pushNotificationConfig: {err}")),
                    request.id.clone(),
                );
            }
        };
        let validated =
            match validate_push_config(&task.task_id, &peer, &cfg, &self.config.push_policy) {
                Ok(v) => v,
                Err(PushConfigError::UnauthorizedTarget) => {
                    return JsonRpcResponse::error(
                        JsonRpcError::unauthorized(PushConfigError::UnauthorizedTarget.to_string()),
                        request.id.clone(),
                    );
                }
                Err(err) => {
                    return JsonRpcResponse::error(
                        JsonRpcError::invalid_params(err.to_string()),
                        request.id.clone(),
                    );
                }
            };
        {
            let Ok(mut data) = task.inner.lock() else {
                return JsonRpcResponse::error(
                    JsonRpcError::internal("task state poisoned"),
                    request.id.clone(),
                );
            };
            data.push_config = Some(validated);
        }
        JsonRpcResponse::result(
            json!({
                "id": task.task_id,
                "pushNotificationConfig": cfg.redacted(),
            }),
            request.id.clone(),
        )
    }

    fn handle_push_config_get(
        &self,
        peer: AgentId,
        verified: bool,
        envelope_task_id: Option<String>,
        request: &JsonRpcRequest,
    ) -> JsonRpcResponse {
        let task = match self.resolve_owned_task(peer, verified, envelope_task_id, request) {
            Ok(task) => task,
            Err(err) => return JsonRpcResponse::error(err, request.id.clone()),
        };
        let redacted = {
            let Ok(data) = task.inner.lock() else {
                return JsonRpcResponse::error(
                    JsonRpcError::internal("task state poisoned"),
                    request.id.clone(),
                );
            };
            data.push_config.as_ref().map(|c| c.raw.redacted())
        };
        JsonRpcResponse::result(
            json!({
                "id": task.task_id,
                "pushNotificationConfig": redacted,
            }),
            request.id.clone(),
        )
    }

    fn handle_push_config_delete(
        &self,
        peer: AgentId,
        verified: bool,
        envelope_task_id: Option<String>,
        request: &JsonRpcRequest,
    ) -> JsonRpcResponse {
        let task = match self.resolve_owned_task(peer, verified, envelope_task_id, request) {
            Ok(task) => task,
            Err(err) => return JsonRpcResponse::error(err, request.id.clone()),
        };
        {
            let Ok(mut data) = task.inner.lock() else {
                return JsonRpcResponse::error(
                    JsonRpcError::internal("task state poisoned"),
                    request.id.clone(),
                );
            };
            data.push_config = None;
        }
        JsonRpcResponse::result(
            json!({
                "id": task.task_id,
                "deleted": true,
            }),
            request.id.clone(),
        )
    }

    async fn dispatch(&self, request: JsonRpcRequest) -> JsonRpcResponse {
        let handler = self
            .handlers
            .get(&request.method)
            .map(|entry| Arc::clone(entry.value()));
        let Some(handler) = handler else {
            return JsonRpcResponse::error(
                JsonRpcError::method_not_found(&request.method),
                request.id,
            );
        };
        match handler(request.params).await {
            Ok(result) => JsonRpcResponse::result(result, request.id),
            Err(error) => JsonRpcResponse::error(error, request.id),
        }
    }
}

fn deliver_response(
    in_flight: &DashMap<String, InFlightCall>,
    sender: AgentId,
    verified: bool,
    envelope: &BindingEnvelope,
) -> bool {
    let DashEntry::Occupied(entry) = in_flight.entry(envelope.corr_id.clone()) else {
        trace!(
            corr_id = %envelope.corr_id,
            "no in-flight request for A2A response; skipping"
        );
        return false;
    };
    let Some(response) = admit_response(entry.get(), sender, verified, envelope) else {
        return false;
    };
    let call = entry.remove();
    let _ = call.waiter.send(response);
    true
}

fn admit_stream_envelope(
    stream: &InFlightStream,
    sender: AgentId,
    verified: bool,
    envelope: &BindingEnvelope,
) -> Option<JsonRpcResponse> {
    if !verified {
        warn!(corr_id = %envelope.corr_id, "rejecting A2A stream frame with unverified sender");
        return None;
    }
    if sender != stream.expected_peer {
        warn!(corr_id = %envelope.corr_id, "rejecting A2A stream frame from unexpected peer");
        return None;
    }
    if envelope.jsonrpc.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC_2_0) {
        warn!(corr_id = %envelope.corr_id, "rejecting A2A stream frame with wrong jsonrpc version");
        return None;
    }
    if envelope.jsonrpc.get("id") != Some(&stream.expected_jsonrpc_id) {
        warn!(corr_id = %envelope.corr_id, "rejecting A2A stream frame with mismatched id");
        return None;
    }
    let raw_result = envelope.jsonrpc.get("result");
    let raw_error = envelope.jsonrpc.get("error");
    match (raw_result, raw_error) {
        (Some(result), None) => Some(JsonRpcResponse::result(
            result.clone(),
            stream.expected_jsonrpc_id.clone(),
        )),
        (None, Some(raw)) => {
            let Ok(error) = serde_json::from_value::<JsonRpcError>(raw.clone()) else {
                return None;
            };
            Some(JsonRpcResponse::error(
                error,
                stream.expected_jsonrpc_id.clone(),
            ))
        }
        _ => None,
    }
}

fn drain_ordered_stream_items(stream: &mut InFlightStream) -> bool {
    while let Some(item) = stream.reorder_buf.remove(&stream.expected_next_seq) {
        let is_end = matches!(item, StreamDeliveryItem::End(_));
        stream.expected_next_seq = stream.expected_next_seq.saturating_add(1);
        let _ = stream.tx.try_send(Ok(item));
        if is_end {
            return true;
        }
    }
    false
}

fn insert_sequenced_item(
    streams: &DashMap<String, InFlightStream>,
    corr_id: &str,
    seq: u64,
    item: StreamDeliveryItem,
) -> bool {
    let DashEntry::Occupied(mut entry) = streams.entry(corr_id.to_string()) else {
        return false;
    };
    let should_remove = {
        let stream = entry.get_mut();
        if seq < stream.expected_next_seq {
            return false;
        }
        if seq == stream.expected_next_seq {
            let is_end = matches!(item, StreamDeliveryItem::End(_));
            stream.expected_next_seq = stream.expected_next_seq.saturating_add(1);
            let _ = stream.tx.try_send(Ok(item));
            if is_end {
                true
            } else {
                drain_ordered_stream_items(stream)
            }
        } else if seq
            > stream
                .expected_next_seq
                .saturating_add(MAX_REORDER_WINDOW as u64)
            || stream.reorder_buf.len() >= MAX_REORDER_WINDOW
        {
            let _ = stream
                .tx
                .try_send(Err(BindingError::InvalidResponse(format!(
                    "stream sequence gap: expected {}, got {seq}",
                    stream.expected_next_seq
                ))));
            true
        } else {
            stream.reorder_buf.entry(seq).or_insert(item);
            false
        }
    };
    if should_remove {
        entry.remove();
    }
    true
}

fn deliver_stream_frame(
    streams: &DashMap<String, InFlightStream>,
    sender: AgentId,
    verified: bool,
    envelope: &BindingEnvelope,
) -> Option<StreamEvent> {
    let seq = envelope.seq?;
    let event = {
        let entry = streams.get(&envelope.corr_id)?;
        let resp = admit_stream_envelope(entry.value(), sender, verified, envelope)?;
        let data = resp.result?;
        StreamEvent {
            seq,
            task_id: envelope.task_id.clone(),
            data,
        }
    };
    insert_sequenced_item(
        streams,
        &envelope.corr_id,
        seq,
        StreamDeliveryItem::Event(event.clone()),
    )
    .then_some(event)
}

fn deliver_stream_end(
    streams: &DashMap<String, InFlightStream>,
    sender: AgentId,
    verified: bool,
    envelope: &BindingEnvelope,
) -> Option<(u64, Option<JsonRpcError>)> {
    let seq = envelope.seq?;
    let err = {
        let entry = streams.get(&envelope.corr_id)?;
        let resp = admit_stream_envelope(entry.value(), sender, verified, envelope)?;
        resp.error
    };
    insert_sequenced_item(
        streams,
        &envelope.corr_id,
        seq,
        StreamDeliveryItem::End(err.clone()),
    )
    .then_some((seq, err))
}

fn deliver_stream_error_response(
    streams: &DashMap<String, InFlightStream>,
    sender: AgentId,
    verified: bool,
    envelope: &BindingEnvelope,
) -> bool {
    let DashEntry::Occupied(entry) = streams.entry(envelope.corr_id.clone()) else {
        return false;
    };
    let Some(resp) = admit_stream_envelope(entry.get(), sender, verified, envelope) else {
        return false;
    };
    let stream = entry.remove();
    let item = match resp.error {
        Some(err) => Err(BindingError::Remote {
            code: err.code,
            message: err.message,
            data: err.data,
        }),
        None => Err(BindingError::InvalidResponse(
            "expected stream frames or error response, got unary result".to_string(),
        )),
    };
    let _ = stream.tx.try_send(item);
    true
}

fn next_call_token(counter: &AtomicU64) -> Result<u64, BindingError> {
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1)
        })
        .map_err(|_exhausted| BindingError::Closed)
}

fn admit_response(
    call: &InFlightCall,
    sender: AgentId,
    verified: bool,
    envelope: &BindingEnvelope,
) -> Option<JsonRpcResponse> {
    if !verified {
        warn!(
            corr_id = %envelope.corr_id,
            "rejecting A2A response with unverified sender; waiter left in place"
        );
        return None;
    }
    if sender != call.expected_peer {
        warn!(
            corr_id = %envelope.corr_id,
            "rejecting A2A response from a peer this call was not addressed to"
        );
        return None;
    }
    if envelope.jsonrpc.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC_2_0) {
        warn!(corr_id = %envelope.corr_id, "rejecting A2A response with wrong jsonrpc version");
        return None;
    }
    if envelope.jsonrpc.get("id") != Some(&call.expected_jsonrpc_id) {
        warn!(corr_id = %envelope.corr_id, "rejecting A2A response with mismatched id");
        return None;
    }

    let raw_result = envelope.jsonrpc.get("result");
    let raw_error = envelope.jsonrpc.get("error");
    match (raw_result, raw_error) {
        (Some(result), None) => Some(JsonRpcResponse::result(
            result.clone(),
            call.expected_jsonrpc_id.clone(),
        )),
        (None, Some(raw)) => {
            let Ok(error) = serde_json::from_value::<JsonRpcError>(raw.clone()) else {
                warn!(
                    corr_id = %envelope.corr_id,
                    "rejecting A2A response with malformed error object; waiter left in place"
                );
                return None;
            };
            Some(JsonRpcResponse::error(
                error,
                call.expected_jsonrpc_id.clone(),
            ))
        }
        _ => {
            warn!(
                corr_id = %envelope.corr_id,
                "rejecting A2A response without exactly one of result/error"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_request() -> JsonRpcRequest {
        JsonRpcRequest::new(
            "message/send",
            Some(json!({"message": {"parts": [{"kind": "text", "text": "ping"}]}})),
            Value::String("corr-1".to_string()),
        )
    }

    #[test]
    fn default_send_config_dials_for_bounded_raw_quic() {
        let config = BindingConfig::default().send_config;
        assert!(config.prefer_raw_quic_if_connected);
        assert!(config.dial_for_raw_quic);
        assert_eq!(
            config.raw_quic_receive_ack_timeout,
            Some(Duration::from_secs(4))
        );
    }

    #[test]
    fn envelope_round_trips_request() {
        let envelope = BindingEnvelope::new(KIND_REQUEST, "corr-1".to_string(), &sample_request())
            .expect("build envelope");
        assert_eq!(envelope.binding, X0X_BINDING_VERSION);
        let bytes = encode_envelope(&envelope).expect("encode");
        let decoded = decode_envelope(&bytes).expect("decode");
        assert_eq!(decoded, envelope);
        let request: JsonRpcRequest =
            serde_json::from_value(decoded.jsonrpc).expect("parse jsonrpc");
        assert_eq!(request.method, "message/send");
        assert_eq!(request.jsonrpc, "2.0");
    }

    #[test]
    fn envelope_round_trips_error_response() {
        let response = JsonRpcResponse::error(
            JsonRpcError::method_not_found("tasks/resubscribe"),
            Value::String("corr-9".to_string()),
        );
        let envelope = BindingEnvelope::new(KIND_RESPONSE, "corr-9".to_string(), &response)
            .expect("build envelope");
        let decoded =
            decode_envelope(&encode_envelope(&envelope).expect("encode")).expect("decode");
        let parsed: JsonRpcResponse =
            serde_json::from_value(decoded.jsonrpc).expect("parse jsonrpc");
        let error = parsed.error.expect("error object");
        assert_eq!(error.code, JSONRPC_METHOD_NOT_FOUND);
        assert!(parsed.result.is_none());
    }

    #[test]
    fn wire_shape_matches_design_sketch_and_omits_optional_stream_fields() {
        let envelope = BindingEnvelope::new(KIND_REQUEST, "corr-1".to_string(), &sample_request())
            .expect("build envelope");
        let value: Value =
            serde_json::from_slice(&encode_envelope(&envelope).expect("encode")).expect("json");
        assert_eq!(value["x0xBinding"], json!("a2a/1"));
        assert_eq!(value["corrId"], json!("corr-1"));
        assert_eq!(value["kind"], json!("request"));
        assert!(value.get("seq").is_none());
        assert!(value.get("stream").is_none());
        assert!(value.get("taskId").is_none());
        assert_eq!(value["jsonrpc"]["jsonrpc"], json!("2.0"));
        assert_eq!(value["jsonrpc"]["method"], json!("message/send"));
    }

    #[test]
    fn decode_v065_envelope_without_optional_fields() {
        let bytes = br#"{"x0xBinding":"a2a/1","corrId":"legacy-1","kind":"request","jsonrpc":{"jsonrpc":"2.0","method":"tasks/get","id":"legacy-1"}}"#;
        let decoded = decode_envelope(bytes).expect("decode legacy");
        assert_eq!(decoded.corr_id, "legacy-1");
        assert_eq!(decoded.seq, None);
        assert_eq!(decoded.stream, None);
        assert_eq!(decoded.task_id, None);
    }

    #[test]
    fn decode_preserves_unknown_kind_and_members() {
        let bytes = br#"{"x0xBinding":"a2a/1","corrId":"c","kind":"future-kind","seq":7,"extra":true,"jsonrpc":{}}"#;
        let envelope = decode_envelope(bytes).expect("decode");
        assert_eq!(envelope.kind, "future-kind");
        assert_eq!(envelope.corr_id, "c");
        assert_eq!(envelope.seq, Some(7));
    }

    #[test]
    fn decode_rejects_unsupported_version() {
        let bytes = br#"{"x0xBinding":"a2a/2","corrId":"c","kind":"request","jsonrpc":{}}"#;
        let err = decode_envelope(bytes).expect_err("must reject");
        assert!(matches!(err, BindingError::UnsupportedVersion(v) if v == "a2a/2"));
    }

    #[test]
    fn decode_rejects_malformed_payload() {
        let err = decode_envelope(b"not json at all").expect_err("must reject");
        assert!(matches!(err, BindingError::Malformed(_)));
    }

    #[test]
    fn probe_distinguishes_binding_payloads() {
        assert_eq!(probe_binding_version(b"plain-text-dm"), None);
        assert_eq!(probe_binding_version(br#"{"other":"json"}"#), None);
        assert_eq!(
            probe_binding_version(
                br#"{"x0xBinding":"a2a/1","corrId":"c","kind":"request","jsonrpc":{}}"#
            ),
            Some("a2a/1".to_string())
        );
    }

    fn test_agent_id() -> AgentId {
        crate::identity::AgentKeypair::generate()
            .expect("inert keypair")
            .agent_id()
    }

    fn in_flight(
        peer: AgentId,
        corr_id: &str,
        token: u64,
    ) -> (InFlightCall, oneshot::Receiver<JsonRpcResponse>) {
        let (tx, rx) = oneshot::channel();
        (
            InFlightCall {
                expected_peer: peer,
                expected_jsonrpc_id: Value::String(corr_id.to_string()),
                call_token: token,
                waiter: tx,
            },
            rx,
        )
    }

    fn register_stream(
        map: &DashMap<String, InFlightStream>,
        peer: AgentId,
        corr_id: &str,
        token: u64,
        expected_next_seq: u64,
    ) -> mpsc::Receiver<Result<StreamDeliveryItem, BindingError>> {
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        map.insert(
            corr_id.to_string(),
            InFlightStream {
                expected_peer: peer,
                expected_jsonrpc_id: Value::String(corr_id.to_string()),
                call_token: token,
                expected_next_seq,
                reorder_buf: BTreeMap::new(),
                tx,
            },
        );
        rx
    }

    fn stream_env(corr_id: &str, task_id: &str, seq: u64, event: Value) -> BindingEnvelope {
        BindingEnvelope::new_stream_event(
            corr_id.to_string(),
            Some(task_id.to_string()),
            seq,
            &JsonRpcResponse::result(event, Value::String(corr_id.to_string())),
        )
        .expect("stream env")
    }

    fn stream_end_env(corr_id: &str, task_id: &str, seq: u64) -> BindingEnvelope {
        BindingEnvelope::new_stream_end(
            corr_id.to_string(),
            Some(task_id.to_string()),
            seq,
            &JsonRpcResponse::result(json!({"end": true}), Value::String(corr_id.to_string())),
        )
        .expect("stream end env")
    }

    fn response_envelope(corr_id: &str, body: Value) -> BindingEnvelope {
        BindingEnvelope {
            binding: X0X_BINDING_VERSION.to_string(),
            corr_id: corr_id.to_string(),
            kind: KIND_RESPONSE.to_string(),
            seq: None,
            stream: None,
            task_id: None,
            jsonrpc: body,
        }
    }

    fn register(
        map: &DashMap<String, InFlightCall>,
        peer: AgentId,
        corr_id: &str,
        token: u64,
    ) -> oneshot::Receiver<JsonRpcResponse> {
        let (call, rx) = in_flight(peer, corr_id, token);
        map.insert(corr_id.to_string(), call);
        rx
    }

    #[test]
    fn stream_delivery_reorders_dedupes_refuses_bad_sender_and_closes_on_end() {
        let map: DashMap<String, InFlightStream> = DashMap::new();
        let peer = test_agent_id();
        let other = test_agent_id();
        let mut rx = register_stream(&map, peer, "s1", 1, 0);

        // Refused frames must not disturb sequence or remove the stream.
        assert!(deliver_stream_frame(
            &map,
            other,
            true,
            &stream_env("s1", "t1", 0, json!({"n": 99}))
        )
        .is_none());
        assert!(deliver_stream_frame(
            &map,
            peer,
            false,
            &stream_env("s1", "t1", 0, json!({"n": 99}))
        )
        .is_none());
        let bad_id = BindingEnvelope::new_stream_event(
            "s1".to_string(),
            Some("t1".to_string()),
            0,
            &JsonRpcResponse::result(json!({"n": 99}), Value::String("wrong".to_string())),
        )
        .expect("env");
        assert!(deliver_stream_frame(&map, peer, true, &bad_id).is_none());
        assert!(rx.try_recv().is_err());

        // Deliver seq 1 and stream-end (seq 2) before seq 0.
        assert!(deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env("s1", "t1", 1, json!({"n": 1}))
        )
        .is_some());
        assert!(deliver_stream_end(&map, peer, true, &stream_end_env("s1", "t1", 2)).is_some());
        assert!(rx.try_recv().is_err());
        assert!(map.contains_key("s1"));

        // Deliver seq 0 -> flushes 0, 1, and End(2) in order and removes slot.
        assert!(deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env("s1", "t1", 0, json!({"n": 0}))
        )
        .is_some());
        assert!(!map.contains_key("s1"));

        assert!(
            matches!(rx.try_recv(), Ok(Ok(StreamDeliveryItem::Event(e))) if e.seq == 0 && e.data == json!({"n": 0}))
        );
        assert!(
            matches!(rx.try_recv(), Ok(Ok(StreamDeliveryItem::Event(e))) if e.seq == 1 && e.data == json!({"n": 1}))
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(Ok(StreamDeliveryItem::End(None)))
        ));

        // Duplicate late frame after removal is ignored.
        assert!(deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env("s1", "t1", 0, json!({"n": 0}))
        )
        .is_none());
    }

    #[test]
    fn stream_delivery_rejects_excessive_gap() {
        let map: DashMap<String, InFlightStream> = DashMap::new();
        let peer = test_agent_id();
        let mut rx = register_stream(&map, peer, "gap1", 1, 0);

        for seq in 1..=(MAX_REORDER_WINDOW as u64) {
            assert!(deliver_stream_frame(
                &map,
                peer,
                true,
                &stream_env("gap1", "t1", seq, json!({"seq": seq}))
            )
            .is_some());
        }
        assert!(map.contains_key("gap1"));
        deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env(
                "gap1",
                "t1",
                (MAX_REORDER_WINDOW as u64) + 1,
                json!({"seq": 999}),
            ),
        );
        assert!(!map.contains_key("gap1"));
        assert!(matches!(
            rx.try_recv(),
            Ok(Err(BindingError::InvalidResponse(_)))
        ));

        let mut rx_jump = register_stream(&map, peer, "gap2", 2, 0);
        deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env(
                "gap2",
                "t1",
                (MAX_REORDER_WINDOW as u64) + 1,
                json!({"seq": 999}),
            ),
        );
        assert!(!map.contains_key("gap2"));
        assert!(matches!(
            rx_jump.try_recv(),
            Ok(Err(BindingError::InvalidResponse(_)))
        ));
    }

    #[test]
    fn old_peer_method_not_found_terminates_stream_with_fallback_hint() {
        let map: DashMap<String, InFlightStream> = DashMap::new();
        let peer = test_agent_id();
        let mut rx = register_stream(&map, peer, "old1", 1, 0);

        let env = response_envelope(
            "old1",
            json!({"jsonrpc": "2.0", "id": "old1", "error": {"code": -32601, "message": "method not found: message/stream"}}),
        );
        assert!(deliver_stream_error_response(&map, peer, true, &env));
        assert!(!map.contains_key("old1"));
        let err = rx.try_recv().expect("item").expect_err("must be error");
        assert!(err.is_streaming_unsupported());
        assert!(err.should_fallback_to_tasks_get());
    }

    #[test]
    fn call_token_allocator_refuses_exhaustion_without_wrapping() {
        let counter = AtomicU64::new(u64::MAX - 1);
        assert_eq!(next_call_token(&counter).expect("last token"), u64::MAX - 1);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
        for _ in 0..3 {
            assert!(
                matches!(next_call_token(&counter), Err(BindingError::Closed)),
                "exhausted allocator must keep refusing"
            );
            assert_eq!(
                counter.load(Ordering::Relaxed),
                u64::MAX,
                "a refused allocation must not mutate the counter"
            );
        }
    }

    #[test]
    fn refused_responses_preserve_the_entry_and_a_later_valid_null_is_delivered() {
        let map: DashMap<String, InFlightCall> = DashMap::new();
        let peer = test_agent_id();
        let other = test_agent_id();
        let mut rx = register(&map, peer, "k1", 1);

        let refusals = [
            (
                other,
                true,
                json!({"jsonrpc": "2.0", "id": "k1", "result": 1}),
            ),
            (
                peer,
                false,
                json!({"jsonrpc": "2.0", "id": "k1", "result": 1}),
            ),
            (
                peer,
                true,
                json!({"jsonrpc": "2.1", "id": "k1", "result": 1}),
            ),
            (
                peer,
                true,
                json!({"jsonrpc": "2.0", "id": "other", "result": 1}),
            ),
            (
                peer,
                true,
                json!({"jsonrpc": "2.0", "id": "k1", "error": null}),
            ),
            (
                peer,
                true,
                json!({"jsonrpc": "2.0", "id": "k1", "error": {"code": 1}}),
            ),
            (peer, true, json!({"jsonrpc": "2.0", "id": "k1"})),
            (
                peer,
                true,
                json!({"jsonrpc": "2.0", "id": "k1", "result": 1, "error": {"code": 1, "message": "m"}}),
            ),
        ];
        for (from, verified, body) in refusals {
            assert!(
                !deliver_response(&map, from, verified, &response_envelope("k1", body.clone())),
                "must refuse {body}"
            );
            assert!(
                map.contains_key("k1"),
                "refusal must leave the entry: {body}"
            );
            assert!(
                matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
                "refusal must leave the waiter pending: {body}"
            );
        }

        let ok = response_envelope("k1", json!({"jsonrpc": "2.0", "id": "k1", "result": null}));
        assert!(deliver_response(&map, peer, true, &ok));
        assert!(!map.contains_key("k1"), "admission must consume the entry");
        let delivered = rx
            .try_recv()
            .expect("waiter must receive the admitted response");
        assert_eq!(delivered.result, Some(Value::Null));
        assert_eq!(response_into_result(delivered).expect("ok"), Value::Null);

        assert!(!deliver_response(&map, peer, true, &ok));
    }

    #[test]
    fn admitted_error_reaches_the_waiter_and_unknown_corr_id_completes_nothing() {
        let map: DashMap<String, InFlightCall> = DashMap::new();
        let peer = test_agent_id();
        let mut rx = register(&map, peer, "k2", 7);
        let stray = response_envelope("nope", json!({"jsonrpc": "2.0", "id": "nope", "result": 1}));
        assert!(!deliver_response(&map, peer, true, &stray));
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        let err = response_envelope(
            "k2",
            json!({"jsonrpc": "2.0", "id": "k2", "error": {"code": -32601, "message": "nope"}}),
        );
        assert!(deliver_response(&map, peer, true, &err));
        let delivered = rx.try_recv().expect("waiter must receive the error");
        assert!(matches!(
            response_into_result(delivered),
            Err(BindingError::Remote { code, .. }) if code == -32601
        ));
        assert!(!map.contains_key("k2"));
    }

    #[test]
    fn null_result_reaches_the_caller_as_ok_null() {
        let peer = test_agent_id();
        let (call, _rx) = in_flight(peer, "c1", 1);
        let env = response_envelope("c1", json!({"jsonrpc": "2.0", "id": "c1", "result": null}));
        let response = admit_response(&call, peer, true, &env).expect("null result is admissible");
        assert_eq!(response.result, Some(Value::Null));
        assert_eq!(response_into_result(response).expect("ok"), Value::Null);
    }

    #[test]
    fn malformed_errors_leave_the_call_answerable_then_a_valid_one_wins() {
        let peer = test_agent_id();
        let (call, _rx) = in_flight(peer, "c2", 1);
        for bad in [
            json!({"jsonrpc": "2.0", "id": "c2", "error": null}),
            json!({"jsonrpc": "2.0", "id": "c2", "error": "boom"}),
            json!({"jsonrpc": "2.0", "id": "c2", "error": {"message": "no code"}}),
            json!({"jsonrpc": "2.0", "id": "c2", "error": {"code": 1}}),
            json!({"jsonrpc": "2.0", "id": "c2", "error": {"code": "x", "message": "m"}}),
            json!({"jsonrpc": "2.0", "id": "c2", "result": 1, "error": {"code": 1, "message": "m"}}),
            json!({"jsonrpc": "2.0", "id": "c2"}),
        ] {
            assert!(
                admit_response(&call, peer, true, &response_envelope("c2", bad.clone())).is_none(),
                "malformed response must not consume the waiter: {bad}"
            );
        }
        let good = response_envelope(
            "c2",
            json!({"jsonrpc": "2.0", "id": "c2", "error": {"code": -32601, "message": "nope"}}),
        );
        let response = admit_response(&call, peer, true, &good).expect("valid error admitted");
        assert!(matches!(
            response_into_result(response),
            Err(BindingError::Remote { code, .. }) if code == -32601
        ));
    }

    #[test]
    fn verified_wrong_peer_is_refused_and_expected_peer_is_admitted() {
        let expected = test_agent_id();
        let other = test_agent_id();
        assert_ne!(expected, other);
        let (call, _rx) = in_flight(expected, "c3", 1);
        let env = response_envelope("c3", json!({"jsonrpc": "2.0", "id": "c3", "result": 7}));
        assert!(admit_response(&call, other, true, &env).is_none());
        assert!(admit_response(&call, expected, true, &env).is_some());
    }

    #[test]
    fn unverified_claimed_sender_is_refused() {
        let peer = test_agent_id();
        let (call, _rx) = in_flight(peer, "c4", 1);
        let env = response_envelope("c4", json!({"jsonrpc": "2.0", "id": "c4", "result": 7}));
        assert!(admit_response(&call, peer, false, &env).is_none());
        assert!(admit_response(&call, peer, true, &env).is_some());
    }

    #[test]
    fn version_and_id_must_match_exactly() {
        let peer = test_agent_id();
        let (call, _rx) = in_flight(peer, "c5", 1);
        for bad in [
            json!({"jsonrpc": "2.1", "id": "c5", "result": 1}),
            json!({"jsonrpc": 2.0, "id": "c5", "result": 1}),
            json!({"id": "c5", "result": 1}),
            json!({"jsonrpc": "2.0", "id": "c5 ", "result": 1}),
            json!({"jsonrpc": "2.0", "id": 5, "result": 1}),
            json!({"jsonrpc": "2.0", "result": 1}),
        ] {
            assert!(
                admit_response(&call, peer, true, &response_envelope("c5", bad.clone())).is_none(),
                "must reject {bad}"
            );
        }
    }

    #[test]
    fn authenticated_delivery_positives_are_admitted() {
        let peer = test_agent_id();
        let (call, _rx) = in_flight(peer, "c6", 1);
        let ok = response_envelope(
            "c6",
            json!({"jsonrpc": "2.0", "id": "c6", "result": {"a": 1}}),
        );
        assert_eq!(
            response_into_result(admit_response(&call, peer, true, &ok).expect("result admitted"))
                .expect("ok"),
            json!({"a": 1})
        );
        let err = response_envelope(
            "c6",
            json!({"jsonrpc": "2.0", "id": "c6", "error": {"code": -32603, "message": "boom"}}),
        );
        assert!(matches!(
            response_into_result(admit_response(&call, peer, true, &err).expect("error admitted")),
            Err(BindingError::Remote { code, .. }) if code == -32603
        ));
    }

    #[test]
    fn old_cleanup_drop_cannot_erase_a_reused_corr_id() {
        let map: DashMap<String, InFlightCall> = DashMap::new();
        let peer = test_agent_id();
        let (first, _rx1) = in_flight(peer, "reused", 1);
        map.insert("reused".to_string(), first);
        let old_guard = InFlightCleanup {
            in_flight: &map,
            corr_id: "reused".to_string(),
            call_token: 1,
        };
        assert!(map.remove("reused").is_some());
        let (second, _rx2) = in_flight(peer, "reused", 2);
        map.insert("reused".to_string(), second);
        drop(old_guard);
        let survivor = map.get("reused").expect("newer call must survive");
        assert_eq!(survivor.call_token, 2);
    }

    #[test]
    fn cleanup_drop_removes_its_own_entry() {
        let map: DashMap<String, InFlightCall> = DashMap::new();
        let peer = test_agent_id();
        let (call, _rx) = in_flight(peer, "mine", 9);
        map.insert("mine".to_string(), call);
        drop(InFlightCleanup {
            in_flight: &map,
            corr_id: "mine".to_string(),
            call_token: 9,
        });
        assert!(map.get("mine").is_none());
    }

    #[test]
    fn response_into_result_variants() {
        let ok = response_into_result(JsonRpcResponse::result(json!({"ok": true}), Value::Null));
        assert_eq!(ok.expect("result"), json!({"ok": true}));

        let err = response_into_result(JsonRpcResponse::error(
            JsonRpcError::method_not_found("nope"),
            Value::Null,
        ))
        .expect_err("remote error");
        assert!(matches!(
            err,
            BindingError::Remote {
                code: JSONRPC_METHOD_NOT_FOUND,
                ..
            }
        ));

        let both = JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            result: Some(Value::Null),
            error: Some(JsonRpcError::internal("x")),
            id: Value::Null,
        };
        assert!(matches!(
            response_into_result(both),
            Err(BindingError::InvalidResponse(_))
        ));

        let neither = JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            result: None,
            error: None,
            id: Value::Null,
        };
        assert!(matches!(
            response_into_result(neither),
            Err(BindingError::InvalidResponse(_))
        ));
    }

    #[test]
    fn terminal_event_detection() {
        assert!(!event_is_terminal(&json!({"status": {"state": "working"}})));
        assert!(event_is_terminal(
            &json!({"status": {"state": "completed"}})
        ));
        assert!(event_is_terminal(&json!({"status": {"state": "failed"}})));
        assert!(event_is_terminal(&json!({"status": {"state": "canceled"}})));
        assert!(event_is_terminal(&json!({"status": {"state": "rejected"}})));
        assert!(event_is_terminal(&json!({"final": true})));
    }
}
