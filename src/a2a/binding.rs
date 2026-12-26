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
//!   (`stream`, `stream-end`, `stream-cancel`, `push`, `push-receipt`) are
//!   safely skipped by v0.65/v0.66 peers. `kind` is therefore a plain string on the wire, not a
//!   closed enum.
//! - New envelope members (`seq`, `stream`, `taskId`) are optional and omitted
//!   on unary frames so v0.65/v0.66 unary serialization is unchanged.
//! - Unknown JSON members are ignored (serde default).
//!
//! Delivery uses `send_direct_with_config` preferring the `RawQuicAcked`
//! path (design §4 delivery proof), falling back per `DmSendConfig`
//! policy when no live raw connection exists.

use crate::a2a::push::{
    admit_push, current_unix_millis, deliver_push, dm_error_is_permanent, new_push_corr_id,
    send_push_receipt, validate_push_config, PushAdmission, PushConfigError, PushNotification,
    PushNotificationConfig, PushPolicy, PushReplayGuard, PushTarget, RetainedPushes,
    SignedPushPayload, SignedPushReceipt, ValidatedPushConfig, WebhookClient,
};
use crate::dm::{DmError, DmSendConfig};
use crate::identity::AgentId;
use crate::network::NetworkEvent;
use crate::Agent;
use dashmap::mapref::entry::{Entry as DashEntry, OccupiedEntry};
use dashmap::DashMap;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{broadcast, mpsc, oneshot, Notify, Semaphore};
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
/// Envelope `kind` carrying a [`SignedPushReceipt`] for one DM push.
pub const KIND_PUSH_RECEIPT: &str = "push-receipt";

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

/// Buffer of peer-activity wakes for push workers; an overrun also wakes.
const PEER_ACTIVITY_CAPACITY: usize = 64;

/// Maximum push receipts being sent at one time.
pub(crate) const MAX_CONCURRENT_PUSH_RECEIPTS: usize = 64;

/// Longest peer-chosen id (`corrId` and `taskId` of a push, `corrId` and
/// JSON-RPC `id` of a stream request) that a receiver stores, in bytes. A longer one is refused.
pub const MAX_PEER_ID_BYTES: usize = 256;

/// Maximum `stream-cancel` replies being sent at one time for streams that
/// nothing on this agent has open.
pub(crate) const MAX_CONCURRENT_ORPHAN_CANCELS: usize = 64;

/// How long a `stream-cancel` waits for the request it overtook.
const EARLY_CANCEL_TTL: Duration = Duration::from_secs(60);

/// Maximum early cancels held per peer.
const MAX_EARLY_CANCELS_PER_PEER: usize = 64;

/// Maximum early cancels held for all peers.
const MAX_EARLY_CANCELS: usize = 1024;

/// Maximum concurrent tasks spawned solely to reply "server busy".
const MAX_CONCURRENT_BUSY_REPLIES: usize = 16;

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
    /// `stream-cancel` / `push` / `push-receipt`; unknown kinds decode and are skipped.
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

    /// Build a `stream` envelope without `seq`, which carries no event.
    ///
    /// A receiver that has `corr_id` open ignores it. One that does not answers
    /// `stream-cancel`, so an idle server stream learns its subscriber is gone.
    #[must_use]
    pub fn new_stream_probe(corr_id: String) -> Self {
        Self {
            binding: X0X_BINDING_VERSION.to_string(),
            corr_id,
            kind: KIND_STREAM.to_string(),
            seq: None,
            stream: None,
            task_id: None,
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
    if bytes.len() > crate::direct::MAX_DIRECT_QUIC_PAYLOAD_BYTES {
        return Err(BindingError::PayloadTooLarge {
            len: bytes.len(),
            max: crate::direct::MAX_DIRECT_QUIC_PAYLOAD_BYTES,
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

/// Return `true` if a task update JSON object ends its task.
///
/// `"final": true` on an `input-required` or `auth-required` status ends only
/// the current stream: the task continues once the client has answered.
#[must_use]
pub fn event_is_terminal(event: &Value) -> bool {
    match event_state(event) {
        Some(state) if is_terminal_task_state(state) => true,
        Some("input-required" | "auth-required") => false,
        _ => event_is_final(event),
    }
}

fn event_state(event: &Value) -> Option<&str> {
    event.get("status")?.get("state")?.as_str()
}

fn event_is_final(event: &Value) -> bool {
    event.get("final").and_then(Value::as_bool) == Some(true)
}

fn event_ends_stream(event: &Value) -> bool {
    event_is_final(event) || event_is_terminal(event)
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

    /// `-32005` — caller is not verified, or a push target is not the task owner.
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
    ///
    /// Only explicit unsupported-operation errors (`-32601` / `-32004`) qualify;
    /// timeouts can happen on slow tasks served by streaming-capable peers.
    #[must_use]
    pub fn should_fallback_to_tasks_get(&self) -> bool {
        self.is_streaming_unsupported()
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
        /// Incarnation of the task stream; see [`SignedPushPayload::epoch`].
        epoch: u64,
        /// Monotonic sequence number within `epoch`.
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
    subscriber_gone: CancellationToken,
}

impl StreamRequestContext {
    /// Resolve once the stream that opened this task has no subscriber: the
    /// peer cancelled, received `stream-end`, no longer has the stream open
    /// after a reconnect, or stayed unreachable for
    /// [`PushPolicy::retry_deadline`].
    ///
    /// The task itself stays open so its owner can use `tasks/resubscribe`. A
    /// handler that does not support detached work should `select!` on this
    /// and return, which releases the task's slot under the task caps.
    pub async fn subscriber_gone(&self) {
        self.subscriber_gone.cancelled().await;
    }

    /// Return `true` once [`Self::subscriber_gone`] would resolve.
    #[must_use]
    pub fn is_subscriber_gone(&self) -> bool {
        self.subscriber_gone.is_cancelled()
    }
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
    /// Optional idle timeout awaiting the next event on an open [`A2aEventStream`].
    ///
    /// Defaults to `None` so long-running push/wake tasks do not degrade into
    /// resubscribe polling.
    pub stream_idle_timeout: Option<Duration>,
    /// Grace period to retain terminal tasks for `tasks/resubscribe` before eviction.
    pub task_retention_after_terminal: Duration,
    /// Maximum number of retained tasks per authenticated owner. At the cap,
    /// the owner's oldest terminal task is evicted to admit a new one.
    pub max_tasks_per_owner: usize,
    /// Maximum number of retained tasks across the whole session.
    pub max_total_tasks: usize,
    /// Maximum number of active server-side stream feeders per peer.
    pub max_streams_per_peer: usize,
    /// Maximum number of active server-side stream feeders across the whole session.
    pub max_total_streams: usize,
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
            stream_idle_timeout: None,
            task_retention_after_terminal: Duration::from_secs(300),
            max_tasks_per_owner: 64,
            max_total_tasks: 1024,
            max_streams_per_peer: 16,
            max_total_streams: 256,
            push_policy: PushPolicy::default(),
        }
    }
}

#[derive(Debug, Clone)]
enum TaskSignal {
    Event(u64, Value),
    End(u64, Option<JsonRpcError>),
}

struct PendingPush {
    seq: u64,
    event: Arc<Value>,
    deadline: Instant,
}

struct TaskStreamData {
    events: VecDeque<(u64, Value)>,
    next_seq: u64,
    terminal: bool,
    terminal_at: Option<Instant>,
    terminal_error: Option<JsonRpcError>,
    push_config: Option<ValidatedPushConfig>,
    pending_pushes: VecDeque<PendingPush>,
    push_worker_running: bool,
    /// Set when the push target host/agent changed so the retry worker may reset backoff.
    push_host_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PushTargetHost {
    X0xAgent(AgentId),
    Webhook(String),
}

fn push_target_host(config: Option<&ValidatedPushConfig>) -> Option<PushTargetHost> {
    let cfg = config?;
    match &cfg.target {
        PushTarget::X0xAgent(peer) => Some(PushTargetHost::X0xAgent(*peer)),
        PushTarget::Webhook(url) => Some(PushTargetHost::Webhook(
            url.host_str().unwrap_or_default().to_ascii_lowercase(),
        )),
    }
}

impl TaskStreamData {
    fn finish_push(&mut self, seq: u64) {
        // The queue cap may already have dropped this entry.
        if self.pending_pushes.front().is_some_and(|p| p.seq == seq) {
            self.pending_pushes.pop_front();
        }
    }
}

struct TaskStreamState {
    task_id: String,
    owner: AgentId,
    epoch: u64,
    inner: Mutex<TaskStreamData>,
    notify: broadcast::Sender<TaskSignal>,
    evicted: CancellationToken,
    /// Wakes a push worker that waits to retry against the old push config.
    push_config_changed: Notify,
}

impl TaskStreamState {
    /// Replace the push config, waking a waiting worker if it changed. Without
    /// a config, undelivered pushes are dropped at once so that they no longer
    /// keep a terminal task from being evicted.
    fn set_push_config(&self, config: Option<ValidatedPushConfig>) -> Result<(), JsonRpcError> {
        let mut data = self
            .inner
            .lock()
            .map_err(|_| JsonRpcError::internal("task state poisoned"))?;
        let host_changed =
            push_target_host(data.push_config.as_ref()) != push_target_host(config.as_ref());
        let cleared = config.is_none();
        if cleared {
            data.pending_pushes.clear();
        }
        data.push_config = config;
        if host_changed {
            data.push_host_changed = true;
        }
        if (host_changed || cleared) && data.push_worker_running {
            self.push_config_changed.notify_one();
        }
        Ok(())
    }

    fn take_push_host_changed(&self) -> bool {
        self.inner
            .lock()
            .map(|mut data| std::mem::take(&mut data.push_host_changed))
            .unwrap_or(false)
    }

    /// Oldest undelivered push and the current target. Clears the worker flag
    /// when there is none, under the lock that `emit` uses to set it.
    fn next_push(&self) -> Option<(u64, Arc<Value>, Instant, ValidatedPushConfig)> {
        let mut data = self.inner.lock().ok()?;
        let config = data.push_config.clone();
        if config.is_none() || self.evicted.is_cancelled() {
            data.pending_pushes.clear();
        }
        let next = data
            .pending_pushes
            .front()
            .map(|push| (push.seq, Arc::clone(&push.event), push.deadline))
            .zip(config)
            .map(|((seq, event, deadline), config)| (seq, event, deadline, config));
        data.push_worker_running = next.is_some();
        next
    }

    fn finish_push(&self, seq: u64) {
        if let Ok(mut data) = self.inner.lock() {
            data.finish_push(seq);
        }
    }

    /// Drop a push that `tried` refused for good. Keeps it and returns `false`
    /// when the owner has replaced `tried` since the attempt began.
    fn finish_refused_push(&self, seq: u64, tried: &ValidatedPushConfig) -> bool {
        let Ok(mut data) = self.inner.lock() else {
            return true;
        };
        let replaced = data
            .push_config
            .as_ref()
            .is_some_and(|current| current.raw != tried.raw);
        if !replaced {
            data.finish_push(seq);
        }
        !replaced
    }
}

/// Server-side handle for emitting ordered task updates to subscribers and push targets.
#[derive(Clone)]
pub struct TaskEventSink {
    shared: Arc<SinkShared>,
}

/// State shared by all clones of one [`TaskEventSink`].
///
/// `Arc` runs this `Drop` exactly once, after the last clone is gone, even
/// when clones are dropped concurrently.
struct SinkShared {
    session: Arc<SessionInner>,
    task: Arc<TaskStreamState>,
}

impl SinkShared {
    fn terminate(&self, error: Option<JsonRpcError>) {
        {
            let Ok(mut data) = self.task.inner.lock() else {
                return;
            };
            if data.terminal {
                return;
            }
            data.terminal = true;
            data.terminal_at = Some(Instant::now());
            data.terminal_error = error.clone();
            let _ = self.task.notify.send(TaskSignal::End(data.next_seq, error));
        }
        self.session
            .schedule_task_eviction(self.task.task_id.clone());
    }
}

impl Drop for SinkShared {
    fn drop(&mut self) {
        self.terminate(None);
    }
}

impl TaskEventSink {
    fn new(session: Arc<SessionInner>, task: Arc<TaskStreamState>) -> Self {
        Self {
            shared: Arc::new(SinkShared { session, task }),
        }
    }

    /// Identifier of the task this sink writes to.
    #[must_use]
    pub fn task_id(&self) -> &str {
        &self.shared.task.task_id
    }

    /// Authenticated agent that originated this task.
    #[must_use]
    pub fn owner(&self) -> AgentId {
        self.shared.task.owner
    }

    /// Append one task update event, fan it out to live subscribers, and
    /// queue an authenticated push notification when configured.
    ///
    /// Notifications for one task are delivered in order, one at a time, and
    /// retried per [`PushPolicy`].
    ///
    /// A terminal event (see [`event_is_terminal`]) ends the task and closes
    /// its streams with a `stream-end` envelope after the event. An event with
    /// `"final": true` and state `input-required` or `auth-required` closes the
    /// open streams only; later events reach streams opened after it.
    ///
    /// # Errors
    ///
    /// Returns [`BindingError::Closed`] if the task has already terminated or
    /// its internal state lock is poisoned.
    pub async fn emit(&self, event: Value) -> Result<u64, BindingError> {
        let SinkShared { session, task } = &*self.shared;
        let is_term = event_is_terminal(&event);
        let ends_stream = event_ends_stream(&event);
        let (seq, start_push_worker) = {
            let mut data = task.inner.lock().map_err(|_| BindingError::Closed)?;
            if data.terminal {
                return Err(BindingError::Closed);
            }
            let seq = data.next_seq;
            data.next_seq = data.next_seq.saturating_add(1);
            data.events.push_back((seq, event.clone()));
            while data.events.len() > session.config.stream_event_buffer.max(1) {
                data.events.pop_front();
            }
            // Broadcast while holding the state mutex so concurrent clones cannot reorder seqs.
            let _ = task.notify.send(TaskSignal::Event(seq, event.clone()));
            if is_term {
                data.terminal = true;
                data.terminal_at = Some(Instant::now());
            }
            if ends_stream {
                let _ = task.notify.send(TaskSignal::End(data.next_seq, None));
            }
            let start_push_worker = data.push_config.is_some()
                && {
                    let policy = &session.config.push_policy;
                    data.pending_pushes.push_back(PendingPush {
                        seq,
                        event: Arc::new(event),
                        deadline: Instant::now() + policy.retry_deadline,
                    });
                    while data.pending_pushes.len() > policy.max_pending_per_task.max(1) {
                        if let Some(dropped) = data.pending_pushes.pop_front() {
                            warn!(task_id = %task.task_id, seq = dropped.seq, "A2A push queue full; dropping oldest notification");
                        }
                    }
                    !std::mem::replace(&mut data.push_worker_running, true)
                };
            (seq, start_push_worker)
        };

        if is_term {
            session.schedule_task_eviction(task.task_id.clone());
        }
        if start_push_worker {
            let worker = Arc::clone(session).run_push_worker(Arc::clone(task));
            if !session.spawn_session_task(worker) {
                if let Ok(mut data) = task.inner.lock() {
                    data.push_worker_running = false;
                }
            }
        }

        Ok(seq)
    }

    /// Close the task stream cleanly without emitting another event.
    ///
    /// Sends no push notification: emit a terminal event to notify a
    /// disconnected owner.
    ///
    /// # Errors
    ///
    /// Currently always returns `Ok(())`.
    pub async fn finish(&self) -> Result<(), BindingError> {
        self.shared.terminate(None);
        Ok(())
    }

    /// Close the task stream with a JSON-RPC error reported in `stream-end`.
    ///
    /// Sends no push notification: emit a terminal event to notify a
    /// disconnected owner.
    ///
    /// # Errors
    ///
    /// Currently always returns `Ok(())`.
    pub async fn fail(&self, error: JsonRpcError) -> Result<(), BindingError> {
        self.shared.terminate(Some(error));
        Ok(())
    }
}

struct WebhookConcurrencyLimiter {
    global: Arc<Semaphore>,
    per_peer: Mutex<std::collections::HashMap<AgentId, std::sync::Weak<Semaphore>>>,
    max_per_peer: usize,
}

impl WebhookConcurrencyLimiter {
    fn new(max_global: usize, max_per_peer: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_global.max(1))),
            per_peer: Mutex::new(std::collections::HashMap::new()),
            max_per_peer: max_per_peer.max(1),
        }
    }

    fn peer_semaphore(&self, peer: AgentId) -> Arc<Semaphore> {
        let Ok(mut map) = self.per_peer.lock() else {
            return Arc::new(Semaphore::new(self.max_per_peer));
        };
        if let Some(sem) = map.get(&peer).and_then(std::sync::Weak::upgrade) {
            return sem;
        }
        if map.len() >= 64 {
            map.retain(|_, weak| weak.strong_count() > 0);
        }
        let sem = Arc::new(Semaphore::new(self.max_per_peer));
        map.insert(peer, Arc::downgrade(&sem));
        sem
    }

    async fn acquire(
        &self,
        peer: AgentId,
    ) -> Result<
        (
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        ),
        PushConfigError,
    > {
        let peer_sem = self.peer_semaphore(peer);
        let peer_permit = peer_sem
            .acquire_owned()
            .await
            .map_err(|_| PushConfigError::DeliveryFailed("webhook limiter closed".to_string()))?;
        let global_permit = Arc::clone(&self.global)
            .acquire_owned()
            .await
            .map_err(|_| PushConfigError::DeliveryFailed("webhook limiter closed".to_string()))?;
        Ok((peer_permit, global_permit))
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
    /// Serializes task eviction + per-owner/total cap checks during insertion.
    task_insert_lock: Mutex<()>,
    /// (subscriber, corrId) → the server stream that currently holds that key.
    active_server_streams: DashMap<(AgentId, String), ActiveServerStream>,
    /// Cancels that came before their request. The lock also serializes stream
    /// reservation (including its cap checks) with cancellation.
    early_cancels: Mutex<EarlyCancels>,
    /// Peers whose streams are being probed.
    probing: DashMap<AgentId, ()>,
    /// Bounds spawned tasks cancelling streams that nothing here has open.
    orphan_cancel_semaphore: Arc<Semaphore>,
    /// Backpressure cap on concurrently running inbound unary/setup handlers.
    handler_semaphore: Arc<Semaphore>,
    /// Bounds spawned tasks sending "server busy" rejections.
    busy_reply_semaphore: Arc<Semaphore>,
    /// Bounds spawned tasks sending push receipts.
    receipt_semaphore: Arc<Semaphore>,
    /// corrId → the push attempt waiting for its receipt.
    pending_receipts: DashMap<String, PendingReceipt>,
    /// Replay/sequence guard for inbound signed push payloads.
    push_replay_guard: PushReplayGuard,
    /// Last verified push per task, for subscribers that attach late or lag.
    retained_pushes: RetainedPushes<A2aLocalEvent>,
    /// Monotonic per-session source of call/stream tokens.
    call_tokens: AtomicU64,
    /// Newest task epoch handed out; see [`SignedPushPayload::epoch`].
    last_task_epoch: AtomicU64,
    /// Built on the first webhook config.
    webhook_client: OnceLock<WebhookClient>,
    /// Global + per-peer concurrency cap for outbound HTTP(S) webhook deliveries.
    webhook_limiter: WebhookConcurrencyLimiter,
    /// Verified senders of inbound binding traffic; wakes waiting push workers.
    peer_activity: broadcast::Sender<AgentId>,
    /// Runtime the session was started on.
    runtime: Handle,
    /// Cancelled on `BindingSession::drop`; stops every task spawned by the session.
    shutdown: CancellationToken,
    /// Cancelled once no more DMs are received: with `shutdown`, or when the
    /// receive loop ends on its own.
    receive_ended: CancellationToken,
    /// Broadcast channel exposing verified stream/push events locally.
    local_events_tx: broadcast::Sender<A2aLocalEvent>,
    config: BindingConfig,
    /// Number of upcoming [`Self::send_frame`] calls that must fail.
    #[cfg(test)]
    failing_frames: std::sync::atomic::AtomicU32,
}

impl SessionInner {
    fn spawn_session_task<F>(&self, fut: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.shutdown.is_cancelled() {
            return false;
        }
        // Reached from `Drop` impls, which may run on a thread with no runtime.
        let handle = Handle::try_current().unwrap_or_else(|_| self.runtime.clone());
        let shutdown = self.shutdown.clone();
        handle.spawn(async move {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {}
                () = fut => {}
            }
        });
        true
    }

    fn next_task_epoch(&self) -> u64 {
        // Wall-clock based so epochs also increase across restarts.
        let now_ms = current_unix_millis();
        let next = |last: u64| now_ms.max(last.saturating_add(1));
        self.last_task_epoch
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                Some(next(last))
            })
            .map_or(now_ms, next)
    }

    fn webhook_client(&self) -> Result<WebhookClient, PushConfigError> {
        if let Some(client) = self.webhook_client.get() {
            return Ok(client.clone());
        }
        let client = WebhookClient::new(&self.config.push_policy)?;
        Ok(self.webhook_client.get_or_init(|| client).clone())
    }

    /// Deliver one task's queued pushes in order, retrying each until it is
    /// accepted, refused permanently, or past its deadline.
    async fn run_push_worker(self: Arc<Self>, task: Arc<TaskStreamState>) {
        let task_id = &task.task_id;
        let policy = &self.config.push_policy;
        let mut failures: u32 = 0;
        while let Some((seq, event, deadline, config)) = task.next_push() {
            if Instant::now() >= deadline {
                warn!(%task_id, seq, "dropping A2A push notification: retry deadline passed");
                task.finish_push(seq);
                failures = 0;
                continue;
            }
            // Subscribed before the attempt so a reconnect during it is not missed.
            // The owner being reachable says nothing about its webhook.
            let reachable = matches!(config.target, PushTarget::X0xAgent(_))
                .then(|| PeerReachable::subscribe(&self, task.owner));
            let notification = PushNotification {
                task_id,
                epoch: task.epoch,
                seq,
                event: &event,
            };
            let outcome = tokio::select! {
                biased;
                () = task.evicted.cancelled() => continue,
                outcome = self.attempt_push(task.owner, &config, &notification) => outcome,
            };
            let err = match outcome {
                Ok(()) => {
                    task.finish_push(seq);
                    failures = 0;
                    continue;
                }
                Err(err) => err,
            };
            if !err.is_retryable() {
                if task.finish_refused_push(seq, &config) {
                    warn!(%task_id, seq, %err, "dropping undeliverable A2A push notification");
                } else {
                    debug!(%task_id, seq, %err, "A2A push refused by a replaced target; trying the new one");
                }
                failures = 0;
                continue;
            }
            failures = failures.saturating_add(1);
            debug!(%task_id, seq, failures, %err, "A2A push delivery failed; will retry");
            let backoff = policy.retry_delay(failures);
            let wait = async {
                let delay = match (err, reachable) {
                    // The owner is reachable, so its traffic is no reason to retry early.
                    (
                        PushConfigError::Deferred {
                            retry_after_secs, ..
                        },
                        _,
                    ) => Duration::from_secs(retry_after_secs.unwrap_or(0)).max(backoff),
                    (_, Some(reachable)) => {
                        return self.wait_before_retry(reachable, failures, deadline).await;
                    }
                    (_, None) => backoff,
                };
                let left = deadline.saturating_duration_since(Instant::now());
                tokio::time::sleep(delay.min(left)).await;
            };
            tokio::select! {
                () = task.evicted.cancelled() => {}
                () = wait => {}
                () = task.push_config_changed.notified() => {
                    if task.take_push_host_changed() {
                        failures = 0;
                        tokio::time::sleep(policy.retry_initial_backoff).await;
                    }
                }
            }
        }
        self.tasks
            .remove_if(task_id, |_, state| self.is_task_expired(state));
    }

    /// Wait out the backoff after `failures` failed sends to a peer, or less
    /// when the peer shows signs of being back. Ends by `deadline`.
    async fn wait_before_retry(
        &self,
        mut reachable: PeerReachable,
        failures: u32,
        deadline: Instant,
    ) {
        let policy = &self.config.push_policy;
        let failed_at = Instant::now();
        let retry_at = (failed_at + policy.retry_delay(failures)).min(deadline);
        let earliest_retry = (failed_at + policy.retry_initial_backoff).min(retry_at);
        tokio::select! {
            () = tokio::time::sleep_until(retry_at.into()) => {}
            () = async {
                reachable.wait().await;
                tokio::time::sleep_until(earliest_retry.into()).await;
            } => {}
        }
    }

    /// Make one attempt to deliver a push. For a DM target, `Ok` means the
    /// owner's receipt accepted it, or that no receipt came in time.
    async fn attempt_push(
        &self,
        owner: AgentId,
        config: &ValidatedPushConfig,
        notification: &PushNotification<'_>,
    ) -> Result<(), PushConfigError> {
        let _webhook_permits = match &config.target {
            PushTarget::Webhook(_) => Some(self.webhook_limiter.acquire(owner).await?),
            PushTarget::X0xAgent(_) => None,
        };
        let corr_id = new_push_corr_id(notification.seq);
        let receipt = match &config.target {
            PushTarget::X0xAgent(peer) => {
                Some(ReceiptWait::register(self, &corr_id, *peer, notification))
            }
            PushTarget::Webhook(_) => None,
        };
        deliver_push(
            &self.agent,
            &self.config.send_config,
            || self.webhook_client(),
            config,
            notification,
            corr_id,
        )
        .await?;
        let Some(mut receipt) = receipt else {
            return Ok(());
        };
        let timeout = self.config.push_policy.receipt_timeout;
        match tokio::time::timeout(timeout, &mut receipt.rx).await {
            Ok(Ok(receipt)) => receipt.into_result(),
            _ => {
                warn!(
                    task_id = notification.task_id,
                    seq = notification.seq,
                    "no receipt for an A2A push the owner's transport acknowledged; not retrying"
                );
                Ok(())
            }
        }
    }

    fn accept_push_receipt(&self, sender: AgentId, envelope: BindingEnvelope) {
        let corr_id = envelope.corr_id;
        if !self
            .pending_receipts
            .get(&corr_id)
            .is_some_and(|pending| pending.peer == sender)
        {
            debug!(%corr_id, "ignoring A2A push receipt that no attempt waits for");
            return;
        }
        let receipt = match serde_json::from_value::<SignedPushReceipt>(envelope.jsonrpc) {
            Ok(receipt) => receipt,
            Err(err) => {
                warn!(%corr_id, %err, "dropping malformed A2A push receipt");
                return;
            }
        };
        if let Err(err) = receipt.verify(&sender) {
            warn!(%corr_id, %err, "dropping A2A push receipt that failed verification");
            return;
        }
        let matched = self.pending_receipts.remove_if(&corr_id, |_, pending| {
            pending.peer == sender
                && receipt.corr_id == corr_id
                && receipt.task_id == pending.task_id
                && (receipt.epoch, receipt.seq) == pending.position
        });
        match matched {
            Some((_, pending)) => {
                let _ = pending.tx.send(receipt);
            }
            None => warn!(%corr_id, "dropping A2A push receipt for a different push"),
        }
    }

    fn spawn_push_receipt(
        &self,
        peer: AgentId,
        corr_id: String,
        payload: SignedPushPayload,
        admission: PushAdmission,
    ) {
        let Ok(permit) = Arc::clone(&self.receipt_semaphore).try_acquire_owned() else {
            warn!(%corr_id, ?admission, "push receipt limit reached; dropping a receipt");
            return;
        };
        let agent = Arc::clone(&self.agent);
        let send_config = self.config.send_config.clone();
        self.spawn_session_task(async move {
            let _permit = permit;
            send_push_receipt(&agent, send_config, peer, corr_id, &payload, admission).await;
        });
    }

    fn is_task_expired(&self, state: &TaskStreamState) -> bool {
        let Ok(data) = state.inner.lock() else {
            return false;
        };
        if !data.terminal {
            return false;
        }
        let Some(at) = data.terminal_at else {
            return false;
        };
        if data.pending_pushes.is_empty() {
            at.elapsed() >= self.config.task_retention_after_terminal
        } else {
            // Never allow pending pushes to pin a terminal task past the retry deadline.
            let max_pin = self
                .config
                .task_retention_after_terminal
                .max(self.config.push_policy.retry_deadline);
            at.elapsed() >= max_pin
        }
    }

    fn evict_expired_tasks(&self) {
        self.tasks.retain(|_, state| !self.is_task_expired(state));
    }

    fn evict_if_expired(&self, task_id: &str, state: &TaskStreamState) -> bool {
        if self.is_task_expired(state) {
            self.tasks
                .remove_if(task_id, |_, current| self.is_task_expired(current));
            return true;
        }
        false
    }

    fn schedule_task_eviction(self: &Arc<Self>, task_id: String) {
        let retention = self.config.task_retention_after_terminal;
        if retention.is_zero() {
            self.tasks
                .remove_if(&task_id, |_, state| self.is_task_expired(state));
            return;
        }
        let weak = Arc::downgrade(self);
        self.spawn_session_task(async move {
            tokio::time::sleep(retention).await;
            if let Some(inner) = weak.upgrade() {
                inner
                    .tasks
                    .remove_if(&task_id, |_, state| inner.is_task_expired(state));
            }
        });
    }

    /// Evict the oldest terminal task among those `eligible`, preferring tasks
    /// with no undelivered push.
    fn evict_oldest_terminal(&self, eligible: impl Fn(&TaskStreamState, bool) -> bool) -> bool {
        let oldest = self
            .tasks
            .iter()
            .filter_map(|entry| {
                let data = entry.value().inner.lock().ok()?;
                let has_pending = !data.pending_pushes.is_empty();
                let terminal_at = data.terminal_at?;
                eligible(entry.value(), has_pending)
                    .then(|| (has_pending, terminal_at, entry.key().clone()))
            })
            .min();
        let Some((_, _, task_id)) = oldest else {
            return false;
        };
        if let Some((_, task)) = self.tasks.remove(&task_id) {
            task.evicted.cancel();
        }
        true
    }

    fn try_insert_task(
        &self,
        task_id: String,
        owner: AgentId,
    ) -> Result<Arc<TaskStreamState>, TaskInsertError> {
        let _guard = self
            .task_insert_lock
            .lock()
            .map_err(|_| TaskInsertError::LimitReached)?;
        self.evict_expired_tasks();

        if let Some(existing) = self.tasks.get(&task_id) {
            return Err(TaskInsertError::AlreadyExists {
                same_owner: existing.owner == owner,
            });
        }
        let owner_count = self
            .tasks
            .iter()
            .filter(|entry| entry.value().owner == owner)
            .count();
        if owner_count >= self.config.max_tasks_per_owner.max(1)
            && !self.evict_oldest_terminal(|task, _| task.owner == owner)
        {
            return Err(TaskInsertError::LimitReached);
        }
        // Prefer evicting same-owner or non-pending terminal tasks first, but fall
        // back to evicting the oldest push-pinned terminal task across owners so
        // 24h retry queues cannot permanently starve the global task table.
        if self.tasks.len() >= self.config.max_total_tasks.max(1)
            && !self.evict_oldest_terminal(|task, has_pending| task.owner == owner || !has_pending)
            && !self.evict_oldest_terminal(|_, _| true)
        {
            return Err(TaskInsertError::LimitReached);
        }

        let buf_cap = self.config.stream_event_buffer.max(1);
        let (notify, _) = broadcast::channel(buf_cap.saturating_mul(2).max(16));
        let state = Arc::new(TaskStreamState {
            task_id: task_id.clone(),
            owner,
            epoch: self.next_task_epoch(),
            inner: Mutex::new(TaskStreamData {
                events: VecDeque::new(),
                next_seq: 0,
                terminal: false,
                terminal_at: None,
                terminal_error: None,
                push_config: None,
                pending_pushes: VecDeque::new(),
                push_worker_running: false,
                push_host_changed: false,
            }),
            notify,
            evicted: CancellationToken::new(),
            push_config_changed: Notify::new(),
        });
        match self.tasks.entry(task_id) {
            DashEntry::Occupied(existing) => Err(TaskInsertError::AlreadyExists {
                same_owner: existing.get().owner == owner,
            }),
            DashEntry::Vacant(slot) => {
                slot.insert(Arc::clone(&state));
                Ok(state)
            }
        }
    }

    fn try_reserve_stream(
        self: &Arc<Self>,
        peer: AgentId,
        corr_id: String,
    ) -> Result<ActiveStreamGuard, StreamRefusal> {
        if corr_id.len() > MAX_PEER_ID_BYTES {
            return Err(StreamRefusal::IdTooLong);
        }
        let key = (peer, corr_id);
        let mut early_cancels = self
            .early_cancels
            .lock()
            .map_err(|_| StreamRefusal::LimitReached)?;
        if early_cancels.take(&key, Instant::now()) {
            return Err(StreamRefusal::Cancelled);
        }
        if self.active_server_streams.len() >= self.config.max_total_streams.max(1) {
            return Err(StreamRefusal::LimitReached);
        }
        let peer_count = self
            .active_server_streams
            .iter()
            .filter(|entry| entry.key().0 == peer)
            .count();
        if peer_count >= self.config.max_streams_per_peer.max(1) {
            return Err(StreamRefusal::LimitReached);
        }
        let stream_token =
            next_call_token(&self.call_tokens).map_err(|_| StreamRefusal::LimitReached)?;
        let cancel = CancellationToken::new();
        match self.active_server_streams.entry(key.clone()) {
            DashEntry::Occupied(_) => Err(StreamRefusal::LimitReached),
            DashEntry::Vacant(slot) => {
                slot.insert(ActiveServerStream {
                    stream_token,
                    cancel: cancel.clone(),
                });
                Ok(ActiveStreamGuard {
                    session: Arc::clone(self),
                    key,
                    stream_token,
                    cancel,
                })
            }
        }
    }

    /// Reserve a stream for a request from `peer`, or say why not.
    fn open_server_stream(
        self: &Arc<Self>,
        peer: AgentId,
        corr_id: &str,
        jsonrpc_id: &Value,
    ) -> Result<ActiveStreamGuard, JsonRpcError> {
        let id_fits = match jsonrpc_id {
            Value::String(id) => id.len() <= MAX_PEER_ID_BYTES,
            Value::Number(_) | Value::Null => true,
            _ => false,
        };
        let reserved = if id_fits {
            self.try_reserve_stream(peer, corr_id.to_string())
        } else {
            Err(StreamRefusal::IdTooLong)
        };
        reserved.map_err(|refusal| match refusal {
            StreamRefusal::IdTooLong => JsonRpcError::invalid_request(format!(
                "corrId and id of a stream request are limited to {MAX_PEER_ID_BYTES} bytes"
            )),
            StreamRefusal::Cancelled => JsonRpcError::internal("stream was cancelled"),
            StreamRefusal::LimitReached => {
                // Streams whose subscriber is gone answer with a cancel, which
                // makes room for the peer's next request.
                self.probe_server_streams(peer);
                JsonRpcError::internal("stream limit reached")
            }
        })
    }

    fn cancel_server_stream(&self, peer: AgentId, corr_id: String) {
        let Ok(mut early_cancels) = self.early_cancels.lock() else {
            return;
        };
        let key = (peer, corr_id);
        if let Some((_, stream)) = self.active_server_streams.remove(&key) {
            stream.cancel.cancel();
        } else if key.1.len() <= MAX_PEER_ID_BYTES {
            early_cancels.record(key, Instant::now());
        }
    }

    /// Ask `peer` to cancel those of its streams that it no longer has open.
    fn probe_server_streams(self: &Arc<Self>, peer: AgentId) {
        let corr_ids: Vec<String> = self
            .active_server_streams
            .iter()
            .filter(|entry| entry.key().0 == peer)
            .map(|entry| entry.key().1.clone())
            .collect();
        if corr_ids.is_empty() || self.probing.insert(peer, ()).is_some() {
            return;
        }
        let session = Arc::clone(self);
        self.spawn_session_task(async move {
            for corr_id in corr_ids {
                let Ok(bytes) = encode_envelope(&BindingEnvelope::new_stream_probe(corr_id)) else {
                    continue;
                };
                if let Err(err) = session.send_frame(&peer, bytes).await {
                    debug!(%err, "A2A stream probe failed");
                    break;
                }
            }
            session.probing.remove(&peer);
        });
    }

    /// Probe a peer's streams each time it reconnects. It may have restarted,
    /// and an idle stream has no frame to find that out with.
    async fn probe_streams_on_reconnect(
        self: Arc<Self>,
        mut events: broadcast::Receiver<NetworkEvent>,
    ) {
        loop {
            let connected = match events.recv().await {
                Ok(NetworkEvent::PeerConnected { peer_id, .. }) => Some(peer_id),
                Ok(_) => continue,
                Err(broadcast::error::RecvError::Lagged(_)) => None,
                Err(broadcast::error::RecvError::Closed) => return,
            };
            let peers: HashSet<AgentId> = self
                .active_server_streams
                .iter()
                .map(|entry| entry.key().0)
                .collect();
            for peer in peers {
                let machine = self.agent.cached_machine_id(&peer).await;
                if machine.is_some_and(|machine| connected.is_none_or(|id| id == machine.0)) {
                    self.probe_server_streams(peer);
                }
            }
        }
    }

    /// Cancel a stream that `peer` still sends but nothing on this agent has
    /// open, as after a restart or a lost `stream-cancel`.
    fn cancel_orphan_stream(&self, peer: AgentId, corr_id: String) {
        if corr_id.len() > MAX_PEER_ID_BYTES
            || self.agent.a2a_stream_owners().any_owns(&peer, &corr_id)
        {
            return;
        }
        // Without a permit the next frame of that stream tries again.
        let Ok(permit) = Arc::clone(&self.orphan_cancel_semaphore).try_acquire_owned() else {
            return;
        };
        let agent = Arc::clone(&self.agent);
        let send_config = self.config.send_config.clone();
        self.spawn_session_task(async move {
            let _permit = permit;
            send_stream_cancel(&agent, send_config, peer, corr_id, None).await;
        });
    }

    fn spawn_stream_cancel(&self, peer: AgentId, corr_id: String, task_id: Option<String>) {
        let agent = Arc::clone(&self.agent);
        let send_config = self.config.send_config.clone();
        self.spawn_session_task(async move {
            send_stream_cancel(&agent, send_config, peer, corr_id, task_id).await;
        });
    }
}

pub(crate) async fn send_stream_cancel(
    agent: &Agent,
    send_config: DmSendConfig,
    peer: AgentId,
    corr_id: String,
    task_id: Option<String>,
) {
    let env = BindingEnvelope::new_stream_cancel(corr_id, task_id);
    if let Ok(bytes) = encode_envelope(&env) {
        let _ = agent
            .send_direct_with_config(&peer, bytes, send_config)
            .await;
    }
}

/// Something on an agent that opens client streams.
pub(crate) trait StreamOwner: Send + Sync {
    /// Whether the stream `corr_id` from `peer` is open here.
    fn owns_stream(&self, peer: &AgentId, corr_id: &str) -> bool;
}

impl StreamOwner for SessionInner {
    fn owns_stream(&self, peer: &AgentId, corr_id: &str) -> bool {
        !self.receive_ended.is_cancelled()
            && self
                .in_flight_streams
                .get(corr_id)
                .is_some_and(|stream| stream.expected_peer == *peer)
    }
}

/// Every [`StreamOwner`] of one agent.
///
/// All of them see all inbound DMs, so none may cancel a stream that it does
/// not know without asking the others.
#[derive(Default)]
pub(crate) struct StreamOwners(Mutex<Vec<Weak<dyn StreamOwner>>>);

impl StreamOwners {
    pub(crate) fn register(&self, owner: Weak<dyn StreamOwner>) {
        if let Ok(mut owners) = self.0.lock() {
            owners.retain(|owner| owner.strong_count() > 0);
            owners.push(owner);
        }
    }

    pub(crate) fn any_owns(&self, peer: &AgentId, corr_id: &str) -> bool {
        let owners: Vec<_> = match self.0.lock() {
            Ok(owners) => owners.iter().filter_map(Weak::upgrade).collect(),
            Err(_) => return true,
        };
        owners.iter().any(|owner| owner.owns_stream(peer, corr_id))
    }
}

/// `stream-cancel`s for streams that were not open, oldest first.
///
/// A cancel is handled in the receive loop and its request in a spawned task,
/// so the cancel can win.
#[derive(Default)]
struct EarlyCancels(VecDeque<(Instant, (AgentId, String))>);

impl EarlyCancels {
    fn expire(&mut self, now: Instant) {
        while self
            .0
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) >= EARLY_CANCEL_TTL)
        {
            self.0.pop_front();
        }
    }

    fn record(&mut self, key: (AgentId, String), now: Instant) {
        self.expire(now);
        if self.0.iter().any(|(_, held)| *held == key) {
            return;
        }
        let same_peer = |(_, held): &(Instant, (AgentId, String))| held.0 == key.0;
        if self.0.iter().filter(|held| same_peer(held)).count() >= MAX_EARLY_CANCELS_PER_PEER {
            if let Some(oldest) = self.0.iter().position(same_peer) {
                self.0.remove(oldest);
            }
        } else if self.0.len() >= MAX_EARLY_CANCELS {
            self.0.pop_front();
        }
        self.0.push_back((now, key));
    }

    fn take(&mut self, key: &(AgentId, String), now: Instant) -> bool {
        self.expire(now);
        let held = self.0.iter().position(|(_, held)| held == key);
        held.and_then(|index| self.0.remove(index)).is_some()
    }
}

enum TaskInsertError {
    AlreadyExists { same_owner: bool },
    LimitReached,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamRefusal {
    IdTooLong,
    Cancelled,
    LimitReached,
}

/// Wakes a waiting sender when its peer may have come back.
struct PeerReachable {
    session: Arc<SessionInner>,
    owner: AgentId,
    activity: broadcast::Receiver<AgentId>,
    network: Option<broadcast::Receiver<NetworkEvent>>,
}

impl PeerReachable {
    fn subscribe(session: &Arc<SessionInner>, owner: AgentId) -> Self {
        Self {
            session: Arc::clone(session),
            owner,
            activity: session.peer_activity.subscribe(),
            network: session.agent.network().map(|network| network.subscribe()),
        }
    }

    /// Resolve on a message from the owner or a new connection to its machine.
    /// Traffic and connections of other peers must not cut a backoff short.
    async fn wait(&mut self) {
        let mut connected = self.owner_connected().await;
        loop {
            let network_event = async {
                match self.network.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                activity = self.activity.recv() => match activity {
                    Ok(peer) if peer != self.owner => continue,
                    Ok(_) | Err(broadcast::error::RecvError::Closed) => return,
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                },
                event = network_event => match event {
                    Ok(NetworkEvent::PeerConnected { peer_id, .. }) => {
                        let machine = self.session.agent.cached_machine_id(&self.owner).await;
                        if machine.is_some_and(|machine| machine.0 == peer_id) {
                            return;
                        }
                        continue;
                    }
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => {
                        self.network = None;
                        continue;
                    }
                },
            }
            // The lag may have hidden the owner's return.
            let was_connected = std::mem::replace(&mut connected, self.owner_connected().await);
            if connected && !was_connected {
                return;
            }
        }
    }

    async fn owner_connected(&self) -> bool {
        self.session.agent.is_agent_connected(&self.owner).await
    }
}

struct PendingReceipt {
    peer: AgentId,
    task_id: String,
    position: (u64, u64),
    tx: oneshot::Sender<SignedPushReceipt>,
}

struct ReceiptWait<'a> {
    pending: &'a DashMap<String, PendingReceipt>,
    corr_id: String,
    rx: oneshot::Receiver<SignedPushReceipt>,
}

impl<'a> ReceiptWait<'a> {
    fn register(
        session: &'a SessionInner,
        corr_id: &str,
        peer: AgentId,
        notification: &PushNotification<'_>,
    ) -> Self {
        let (tx, rx) = oneshot::channel();
        session.pending_receipts.insert(
            corr_id.to_string(),
            PendingReceipt {
                peer,
                task_id: notification.task_id.to_string(),
                position: (notification.epoch, notification.seq),
                tx,
            },
        );
        Self {
            pending: &session.pending_receipts,
            corr_id: corr_id.to_string(),
            rx,
        }
    }
}

impl Drop for ReceiptWait<'_> {
    fn drop(&mut self) {
        self.pending.remove(&self.corr_id);
    }
}

struct ActiveServerStream {
    stream_token: u64,
    cancel: CancellationToken,
}

struct ActiveStreamGuard {
    session: Arc<SessionInner>,
    key: (AgentId, String),
    stream_token: u64,
    cancel: CancellationToken,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        // After a cancel, the peer may already have opened a new stream with this key.
        self.session
            .active_server_streams
            .remove_if(&self.key, |_, stream| {
                stream.stream_token == self.stream_token
            });
        self.cancel.cancel();
    }
}

enum FrameFailure {
    Cancelled,
    Unreachable,
    Permanent(BindingError),
}

/// Sends one task's events to one subscriber.
struct StreamFeeder {
    guard: ActiveStreamGuard,
    task_id: String,
    jsonrpc_id: Value,
}

impl StreamFeeder {
    /// Send one frame, retrying while the subscriber is unreachable.
    ///
    /// The subscriber has no other sign that a frame is missing. It drops a
    /// repeated `seq`, so a retry after a lost ACK is harmless.
    async fn send(
        &self,
        envelope: Result<BindingEnvelope, BindingError>,
    ) -> Result<(), FrameFailure> {
        let session = &self.guard.session;
        let (peer, corr_id) = &self.guard.key;
        let bytes = envelope
            .and_then(|envelope| encode_envelope(&envelope))
            .map_err(FrameFailure::Permanent)?;
        let mut failures: u32 = 0;
        let mut deadline = None;
        loop {
            // Subscribed before the attempt so a reconnect during it is not missed.
            let reachable = PeerReachable::subscribe(session, *peer);
            let sent = tokio::select! {
                biased;
                () = self.guard.cancel.cancelled() => return Err(FrameFailure::Cancelled),
                sent = session.send_frame(peer, bytes.clone()) => sent,
            };
            let Err(err) = sent else {
                return Ok(());
            };
            if dm_error_is_permanent(&err) {
                return Err(FrameFailure::Permanent(BindingError::Send(err)));
            }
            failures = failures.saturating_add(1);
            let deadline = *deadline
                .get_or_insert_with(|| Instant::now() + session.config.push_policy.retry_deadline);
            if Instant::now() >= deadline {
                warn!(%corr_id, task_id = %self.task_id, %err, "A2A subscriber stayed unreachable; ending its stream");
                return Err(FrameFailure::Unreachable);
            }
            debug!(%corr_id, task_id = %self.task_id, failures, %err, "A2A stream frame failed; will retry");
            tokio::select! {
                () = self.guard.cancel.cancelled() => return Err(FrameFailure::Cancelled),
                () = session.wait_before_retry(reachable, failures, deadline) => {}
            }
        }
    }

    /// Send one event. Returns `false` when the stream is over.
    async fn send_event(&self, seq: u64, event: Value) -> bool {
        let envelope = BindingEnvelope::new_stream_event(
            self.guard.key.1.clone(),
            Some(self.task_id.clone()),
            seq,
            &JsonRpcResponse::result(event, self.jsonrpc_id.clone()),
        );
        match self.send(envelope).await {
            Ok(()) => true,
            Err(FrameFailure::Permanent(err)) => {
                warn!(corr_id = %self.guard.key.1, task_id = %self.task_id, seq, %err, "cannot send A2A stream event");
                let error = JsonRpcError::internal(format!("event {seq} cannot be sent: {err}"));
                self.send_end(seq, Some(error)).await;
                false
            }
            Err(FrameFailure::Cancelled | FrameFailure::Unreachable) => false,
        }
    }

    async fn send_end(&self, seq: u64, error: Option<JsonRpcError>) {
        let response = match error {
            Some(err) => JsonRpcResponse::error(err, self.jsonrpc_id.clone()),
            None => JsonRpcResponse::result(json!({"end": true}), self.jsonrpc_id.clone()),
        };
        let envelope = BindingEnvelope::new_stream_end(
            self.guard.key.1.clone(),
            Some(self.task_id.clone()),
            seq,
            &response,
        );
        if let Err(FrameFailure::Permanent(err)) = self.send(envelope).await {
            warn!(corr_id = %self.guard.key.1, task_id = %self.task_id, %err, "failed to send A2A stream-end");
        }
    }

    /// Send live events from `expected_next` on, until the stream ends.
    async fn run(self, mut live: broadcast::Receiver<TaskSignal>, mut expected_next: u64) {
        loop {
            let signal = tokio::select! {
                biased;
                () = self.guard.cancel.cancelled() => return,
                signal = live.recv() => signal,
            };
            match signal {
                Ok(TaskSignal::Event(seq, _)) if seq < expected_next => {}
                Ok(TaskSignal::Event(seq, event)) => {
                    if !self.send_event(seq, event).await {
                        return;
                    }
                    expected_next = seq.saturating_add(1);
                }
                Ok(TaskSignal::End(seq, error)) => return self.send_end(seq, error).await,
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    let error =
                        JsonRpcError::internal(format!("stream lagged by {skipped} events"));
                    return self.send_end(expected_next, Some(error)).await;
                }
                Err(broadcast::error::RecvError::Closed) => {
                    return self.send_end(expected_next, None).await;
                }
            }
        }
    }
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
    terminal_error: Arc<Mutex<Option<BindingError>>>,
    buffered_first: Option<StreamEvent>,
    idle_timeout: Option<Duration>,
    ended: bool,
    received_stream_end: bool,
    cancel_sent: bool,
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

    fn send_cancel(&mut self) {
        if !self.received_stream_end && !self.cancel_sent {
            self.cancel_sent = true;
            self.inner
                .spawn_stream_cancel(self.peer, self.corr_id.clone(), self.task_id.clone());
        }
    }

    fn take_terminal_error(&self) -> Option<BindingError> {
        self.terminal_error.lock().ok().and_then(|mut s| s.take())
    }

    /// Await the next ordered event, returning `None` once the stream ends cleanly.
    ///
    /// Yields [`BindingError::Closed`] after the events already received when
    /// the [`BindingSession`] is dropped or stops receiving.
    pub async fn next(&mut self) -> Option<Result<StreamEvent, BindingError>> {
        if let Some(ev) = self.buffered_first.take() {
            return Some(Ok(ev));
        }
        if self.ended {
            return None;
        }
        let recv = async {
            tokio::select! {
                biased;
                item = self.rx.recv() => item,
                // An item may have arrived just before the receive loop ended.
                () = self.inner.receive_ended.cancelled() => match self.rx.try_recv() {
                    Ok(item) => Some(item),
                    Err(mpsc::error::TryRecvError::Empty) => Some(Err(BindingError::Closed)),
                    Err(mpsc::error::TryRecvError::Disconnected) => None,
                },
            }
        };
        let received = match self.idle_timeout {
            Some(dur) => tokio::time::timeout(dur, recv).await.map_err(|_| dur),
            None => Ok(recv.await),
        };
        match received {
            Ok(Some(Ok(StreamDeliveryItem::Event(ev)))) => {
                if self.task_id.is_none() {
                    self.task_id = ev.task_id.clone();
                }
                Some(Ok(ev))
            }
            Ok(Some(Ok(StreamDeliveryItem::End(_, None)))) => {
                self.ended = true;
                self.received_stream_end = true;
                None
            }
            Ok(Some(Ok(StreamDeliveryItem::End(_, Some(err))))) => {
                self.ended = true;
                self.received_stream_end = true;
                Some(Err(BindingError::Remote {
                    code: err.code,
                    message: err.message,
                    data: err.data,
                }))
            }
            Ok(Some(Err(err))) => {
                self.ended = true;
                if matches!(err, BindingError::Remote { .. }) {
                    self.received_stream_end = true;
                } else {
                    self.send_cancel();
                }
                Some(Err(err))
            }
            Ok(None) => {
                self.ended = true;
                if let Some(err) = self.take_terminal_error() {
                    if matches!(err, BindingError::Remote { .. }) {
                        self.received_stream_end = true;
                    } else {
                        self.send_cancel();
                    }
                    Some(Err(err))
                } else {
                    None
                }
            }
            Err(dur) => {
                self.ended = true;
                self.send_cancel();
                Some(Err(BindingError::Timeout(dur)))
            }
        }
    }
}

impl Drop for A2aEventStream {
    fn drop(&mut self) {
        self.inner
            .in_flight_streams
            .remove_if(&self.corr_id, |_, s| s.call_token == self.call_token);
        self.send_cancel();
    }
}

impl BindingSession {
    /// Start a session on `agent`, spawning the DM receive loop.
    ///
    /// # Panics
    ///
    /// Panics when called outside a Tokio runtime.
    #[must_use]
    pub fn start(agent: Arc<Agent>, config: BindingConfig) -> Self {
        let cap = config.max_concurrent_handlers.max(1);
        let (local_events_tx, _) = broadcast::channel(LOCAL_EVENT_BROADCAST_CAPACITY);
        let shutdown = CancellationToken::new();
        let inner = Arc::new(SessionInner {
            agent,
            handlers: DashMap::new(),
            stream_handlers: DashMap::new(),
            in_flight: DashMap::new(),
            in_flight_streams: DashMap::new(),
            tasks: DashMap::new(),
            task_insert_lock: Mutex::new(()),
            active_server_streams: DashMap::new(),
            early_cancels: Mutex::new(EarlyCancels::default()),
            probing: DashMap::new(),
            orphan_cancel_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_ORPHAN_CANCELS)),
            handler_semaphore: Arc::new(Semaphore::new(cap)),
            busy_reply_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_BUSY_REPLIES)),
            receipt_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_PUSH_RECEIPTS)),
            pending_receipts: DashMap::new(),
            push_replay_guard: PushReplayGuard::new(),
            retained_pushes: RetainedPushes::new(),
            call_tokens: AtomicU64::new(1),
            last_task_epoch: AtomicU64::new(0),
            webhook_client: OnceLock::new(),
            webhook_limiter: WebhookConcurrencyLimiter::new(
                config.push_policy.max_concurrent_webhooks,
                config.push_policy.max_concurrent_webhooks_per_peer,
            ),
            peer_activity: broadcast::channel(PEER_ACTIVITY_CAPACITY).0,
            runtime: Handle::current(),
            receive_ended: shutdown.child_token(),
            shutdown,
            local_events_tx,
            config,
            #[cfg(test)]
            failing_frames: std::sync::atomic::AtomicU32::new(0),
        });
        let owner: Weak<dyn StreamOwner> = Arc::<SessionInner>::downgrade(&inner);
        inner.agent.a2a_stream_owners().register(owner);
        if let Some(network) = inner.agent.network() {
            let events = network.subscribe();
            inner.spawn_session_task(Arc::clone(&inner).probe_streams_on_reconnect(events));
        }
        let rx = inner.agent.subscribe_direct();
        let loop_inner = Arc::clone(&inner);
        let receive_task = tokio::spawn(async move { receive_loop(loop_inner, rx).await });
        Self {
            inner,
            receive_task: Mutex::new(Some(receive_task)),
        }
    }

    /// Subscribe to verified stream and push events delivered to this session.
    ///
    /// The receiver sees only events that arrive after this call. After
    /// subscribing, and again on `RecvError::Lagged`, read
    /// [`Self::retained_pushes`] for the pushes it did not see.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<A2aLocalEvent> {
        self.inner.local_events_tx.subscribe()
    }

    /// The last verified push of each task, oldest first.
    ///
    /// Bounded and in memory. A push may also arrive on the receiver from
    /// [`Self::subscribe_events`]; dedupe on `(peer, task_id, epoch, seq)`.
    #[must_use]
    pub fn retained_pushes(&self) -> Vec<A2aLocalEvent> {
        self.inner
            .retained_pushes
            .snapshot()
            .into_iter()
            .map(|(_, event)| event)
            .collect()
    }

    /// Register `handler` for a unary A2A method (e.g. `message/send`).
    ///
    /// Registered unary handlers take precedence over built-in handlers for
    /// `tasks/resubscribe` and `tasks/pushNotificationConfig/*` so existing
    /// applications are never silently shadowed.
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
    ///
    /// Serves only requests marked `"stream": true`, for which it takes
    /// precedence over unary handlers and built-in methods of the same name. A
    /// unary request for `method` goes to the unary handler, or gets `-32601`
    /// when there is none.
    ///
    /// The stream stays open while any clone of the [`TaskEventSink`] is alive.
    /// Dropping the last clone ends it cleanly, even before the first event, so
    /// the returned future must own the sink: `async move` captures it only if
    /// the block uses it.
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
    ///
    /// # Errors
    ///
    /// Returns [`BindingError::InvalidResponse`] if `task_id` already exists or
    /// is longer than [`MAX_PEER_ID_BYTES`], or the session/owner task cap has
    /// been reached.
    pub fn create_task_stream(
        &self,
        task_id: impl Into<String>,
        owner: AgentId,
    ) -> Result<TaskEventSink, BindingError> {
        let task_id = task_id.into();
        if task_id.len() > MAX_PEER_ID_BYTES {
            return Err(BindingError::InvalidResponse(format!(
                "task id is longer than {MAX_PEER_ID_BYTES} bytes"
            )));
        }
        let state = match self.inner.try_insert_task(task_id, owner) {
            Ok(state) => state,
            Err(TaskInsertError::AlreadyExists { .. }) => {
                return Err(BindingError::InvalidResponse(
                    "task stream already exists".to_string(),
                ));
            }
            Err(TaskInsertError::LimitReached) => {
                return Err(BindingError::InvalidResponse(
                    "task limit reached".to_string(),
                ));
            }
        };
        Ok(TaskEventSink::new(Arc::clone(&self.inner), state))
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

    /// Number of retained server-side tasks (active or within terminal grace period).
    #[must_use]
    pub fn tasks_len(&self) -> usize {
        self.inner.tasks.len()
    }

    /// Number of active server-side stream feeders.
    #[must_use]
    pub fn active_server_streams_len(&self) -> usize {
        self.inner.active_server_streams.len()
    }

    /// Call a unary A2A method on `peer` and await its correlated response.
    ///
    /// # Errors
    ///
    /// Returns [`BindingError`] on encode failure, payload cap overflow,
    /// direct-message send failure, timeout, remote JSON-RPC error, malformed
    /// response, or closed session (including call-token exhaustion).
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

        // Registered before the send so a fast response always finds its waiter.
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
    /// Task IDs are assigned by the server and exposed on [`A2aEventStream::task_id`]
    /// once the first frame arrives. If the remote peer returns `-32601` or
    /// `-32004` (e.g. a v0.65/v0.66 peer), callers can check
    /// [`BindingError::should_fallback_to_tasks_get`].
    ///
    /// # Errors
    ///
    /// Returns [`BindingError`] on encode/send failure, timeout awaiting the
    /// first frame, remote error, malformed frame, or closed session.
    pub async fn stream_call(
        &self,
        peer: &AgentId,
        method: &str,
        params: Option<Value>,
    ) -> Result<A2aEventStream, BindingError> {
        self.open_stream(peer, method, params, None, 0).await
    }

    /// Resubscribe to an existing task stream on `peer`, resuming strictly after
    /// `after_seq` when supplied.
    ///
    /// # Errors
    ///
    /// Returns [`BindingError`] on encode/send failure, timeout awaiting the
    /// first frame, remote error (including evicted sequence history or
    /// unauthorized access), malformed frame, or closed session.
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
        let terminal_error = Arc::new(Mutex::new(None));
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
                    terminal_error: Arc::clone(&terminal_error),
                });
            }
        }

        let mut cleanup = InFlightStreamCleanup {
            inner: &self.inner,
            peer: *peer,
            corr_id: corr_id.clone(),
            task_id: task_id.clone(),
            call_token,
            active: true,
            // A failed or dropped send may still have reached the peer.
            send_cancel_on_drop: true,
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
            Ok(None) => {
                let err = terminal_error
                    .lock()
                    .ok()
                    .and_then(|mut s| s.take())
                    .unwrap_or(BindingError::Closed);
                if matches!(err, BindingError::Remote { .. }) {
                    cleanup.send_cancel_on_drop = false;
                }
                return Err(err);
            }
            Err(_elapsed) => {
                return Err(BindingError::Timeout(self.inner.config.request_timeout));
            }
        };

        let (buffered_first, ended, received_stream_end, resolved_task_id) = match first {
            Ok(StreamDeliveryItem::Event(ev)) => {
                let tid = task_id.or_else(|| ev.task_id.clone());
                (Some(ev), false, false, tid)
            }
            Ok(StreamDeliveryItem::End(_, None)) => {
                cleanup.send_cancel_on_drop = false;
                (None, true, true, task_id)
            }
            Ok(StreamDeliveryItem::End(_, Some(err))) => {
                cleanup.send_cancel_on_drop = false;
                return Err(BindingError::Remote {
                    code: err.code,
                    message: err.message,
                    data: err.data,
                });
            }
            Err(err) => {
                if matches!(err, BindingError::Remote { .. }) {
                    cleanup.send_cancel_on_drop = false;
                }
                return Err(err);
            }
        };

        cleanup.active = false;
        cleanup.send_cancel_on_drop = false;
        Ok(A2aEventStream {
            rx,
            terminal_error,
            buffered_first,
            idle_timeout: self.inner.config.stream_idle_timeout,
            ended,
            received_stream_end,
            cancel_sent: false,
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
        self.inner.shutdown.cancel();
        if let Ok(Some(task)) = self.receive_task.lock().map(|mut slot| slot.take()) {
            task.abort();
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
        // Guarded by call_token so a stale drop cannot remove a newer call reusing corr_id.
        self.in_flight
            .remove_if(&self.corr_id, |_, call| call.call_token == self.call_token);
    }
}

struct InFlightStreamCleanup<'a> {
    inner: &'a Arc<SessionInner>,
    peer: AgentId,
    corr_id: String,
    task_id: Option<String>,
    call_token: u64,
    active: bool,
    send_cancel_on_drop: bool,
}

impl Drop for InFlightStreamCleanup<'_> {
    fn drop(&mut self) {
        if self.active {
            // Guarded by call_token so a stale drop cannot remove a newer stream reusing corr_id.
            self.inner
                .in_flight_streams
                .remove_if(&self.corr_id, |_, s| s.call_token == self.call_token);
            if self.send_cancel_on_drop {
                self.inner.spawn_stream_cancel(
                    self.peer,
                    self.corr_id.clone(),
                    self.task_id.clone(),
                );
            }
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
    End(u64, Option<JsonRpcError>),
}

struct StreamDeliveryOutcome {
    delivered: Vec<StreamDeliveryItem>,
    needs_cancel: bool,
}

struct InFlightStream {
    expected_peer: AgentId,
    expected_jsonrpc_id: Value,
    call_token: u64,
    expected_next_seq: u64,
    reorder_buf: BTreeMap<u64, StreamDeliveryItem>,
    tx: mpsc::Sender<Result<StreamDeliveryItem, BindingError>>,
    terminal_error: Arc<Mutex<Option<BindingError>>>,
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
    let _ended = inner.receive_ended.clone().drop_guard();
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
        if msg.verified {
            let _ = inner.peer_activity.send(msg.sender);
        }
        match envelope.kind.as_str() {
            KIND_REQUEST => {
                let Ok(permit) = Arc::clone(&inner.handler_semaphore).try_acquire_owned() else {
                    warn!(corr_id = %envelope.corr_id, "handler concurrency limit reached; rejecting");
                    let Ok(busy_permit) =
                        Arc::clone(&inner.busy_reply_semaphore).try_acquire_owned()
                    else {
                        warn!(corr_id = %envelope.corr_id, "busy reply limit reached; dropping rejection");
                        continue;
                    };
                    let err_resp = JsonRpcResponse::error(
                        JsonRpcError::internal("server busy"),
                        envelope.jsonrpc.get("id").cloned().unwrap_or(Value::Null),
                    );
                    let sender = msg.sender;
                    let busy_inner = Arc::clone(&inner);
                    let corr_id = envelope.corr_id;
                    inner.spawn_session_task(async move {
                        let _busy_permit = busy_permit;
                        busy_inner.send_response(&sender, corr_id, &err_resp).await;
                    });
                    continue;
                };
                let handler_inner = Arc::clone(&inner);
                let sender = msg.sender;
                let verified = msg.verified;
                inner.spawn_session_task(async move {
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
                if let Some(outcome) = deliver_stream_frame(
                    &inner.in_flight_streams,
                    msg.sender,
                    msg.verified,
                    &envelope,
                ) {
                    for item in outcome.delivered {
                        emit_local_stream_item(
                            &inner.local_events_tx,
                            msg.sender,
                            &envelope.corr_id,
                            envelope.task_id.as_deref(),
                            item,
                        );
                    }
                    if outcome.needs_cancel {
                        inner.spawn_stream_cancel(msg.sender, envelope.corr_id, envelope.task_id);
                    }
                } else if msg.verified {
                    inner.cancel_orphan_stream(msg.sender, envelope.corr_id);
                }
            }
            KIND_STREAM_END => {
                if let Some(outcome) = deliver_stream_end(
                    &inner.in_flight_streams,
                    msg.sender,
                    msg.verified,
                    &envelope,
                ) {
                    for item in outcome.delivered {
                        emit_local_stream_item(
                            &inner.local_events_tx,
                            msg.sender,
                            &envelope.corr_id,
                            envelope.task_id.as_deref(),
                            item,
                        );
                    }
                    if outcome.needs_cancel {
                        inner.spawn_stream_cancel(msg.sender, envelope.corr_id, envelope.task_id);
                    }
                }
            }
            KIND_STREAM_CANCEL => {
                if msg.verified {
                    inner.cancel_server_stream(msg.sender, envelope.corr_id);
                }
            }
            KIND_PUSH => {
                if !msg.verified {
                    continue;
                }
                let Ok(signed) = serde_json::from_value::<SignedPushPayload>(envelope.jsonrpc)
                else {
                    warn!(sender = %hex::encode(msg.sender.0), "dropping malformed A2A push payload");
                    continue;
                };
                let admission = admit_push(
                    &inner.push_replay_guard,
                    &inner.retained_pushes,
                    msg.sender,
                    &envelope.corr_id,
                    &signed,
                    msg.payload.len(),
                    |_| A2aLocalEvent::Push {
                        peer: msg.sender,
                        task_id: signed.task_id.clone(),
                        epoch: signed.epoch,
                        seq: signed.seq,
                        event: signed.event.clone(),
                        token: signed.token.clone(),
                    },
                    |event| {
                        let _ = inner.local_events_tx.send(event);
                    },
                );
                if let Ok(admission) = admission {
                    inner.spawn_push_receipt(msg.sender, envelope.corr_id, signed, admission);
                }
            }
            KIND_PUSH_RECEIPT => {
                if msg.verified {
                    inner.accept_push_receipt(msg.sender, envelope);
                }
            }
            other => {
                trace!(kind = %other, "skipping unknown A2A binding envelope kind");
            }
        }
    }
    debug!("a2a binding receive loop ended (DM channel closed)");
}

fn emit_local_stream_item(
    tx: &broadcast::Sender<A2aLocalEvent>,
    peer: AgentId,
    corr_id: &str,
    fallback_task_id: Option<&str>,
    item: StreamDeliveryItem,
) {
    match item {
        StreamDeliveryItem::Event(ev) => {
            let _ = tx.send(A2aLocalEvent::Stream {
                peer,
                corr_id: corr_id.to_string(),
                task_id: ev.task_id.or_else(|| fallback_task_id.map(str::to_string)),
                seq: ev.seq,
                event: ev.data,
            });
        }
        StreamDeliveryItem::End(seq, err) => {
            let _ = tx.send(A2aLocalEvent::StreamEnd {
                peer,
                corr_id: corr_id.to_string(),
                task_id: fallback_task_id.map(str::to_string),
                seq,
                error: err,
            });
        }
    }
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

    async fn send_frame(&self, peer: &AgentId, bytes: Vec<u8>) -> Result<(), DmError> {
        #[cfg(test)]
        if self
            .failing_frames
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            return Err(DmError::PeerDisconnected {
                reason: "injected".to_string(),
            });
        }
        self.agent
            .send_direct_with_config(peer, bytes, self.config.send_config.clone())
            .await
            .map(|_receipt| ())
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

        // A v0.65/v0.66 caller cannot decode stream frames and would wait out
        // its timeout, so a request without the marker is answered as unary.
        let wants_stream = envelope.stream == Some(true);
        if let Some(stream_handler) = self
            .stream_handlers
            .get(&request.method)
            .filter(|_| wants_stream)
            .map(|entry| Arc::clone(entry.value()))
        {
            self.handle_stream_request(peer, verified, envelope.corr_id, request, stream_handler)
                .await;
            return;
        }

        // Registered unary handlers take precedence over built-ins so v0.66 apps are not shadowed.
        if let Some(handler) = self
            .handlers
            .get(&request.method)
            .map(|entry| Arc::clone(entry.value()))
        {
            let response = match handler(request.params).await {
                Ok(result) => JsonRpcResponse::result(result, request.id),
                Err(error) => JsonRpcResponse::error(error, request.id),
            };
            self.send_response(&peer, envelope.corr_id, &response).await;
            return;
        }

        match request.method.as_str() {
            "tasks/resubscribe" if wants_stream => {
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

        let response =
            JsonRpcResponse::error(JsonRpcError::method_not_found(&request.method), request.id);
        self.send_response(&peer, envelope.corr_id, &response).await;
    }

    async fn handle_stream_request(
        self: Arc<Self>,
        peer: AgentId,
        verified: bool,
        corr_id: String,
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

        let guard = match self.open_server_stream(peer, &corr_id, &request.id) {
            Ok(guard) => guard,
            Err(err) => {
                let resp = JsonRpcResponse::error(err, request.id);
                self.send_response(&peer, corr_id, &resp).await;
                return;
            }
        };

        let task_id = format!("task-{}", Uuid::new_v4());
        let task_state = match self.try_insert_task(task_id.clone(), peer) {
            Ok(state) => state,
            Err(TaskInsertError::AlreadyExists { same_owner }) => {
                let err = if same_owner {
                    JsonRpcError::invalid_params(format!("task already exists: {task_id}"))
                } else {
                    JsonRpcError::unauthorized("task belongs to another agent")
                };
                let resp = JsonRpcResponse::error(err, request.id);
                self.send_response(&peer, corr_id, &resp).await;
                return;
            }
            Err(TaskInsertError::LimitReached) => {
                let resp = JsonRpcResponse::error(
                    JsonRpcError::internal("task limit reached"),
                    request.id,
                );
                self.send_response(&peer, corr_id, &resp).await;
                return;
            }
        };

        // Subscribe before spawning handler so no emitted event can race the live tap.
        let sig_rx = task_state.notify.subscribe();

        let sink = TaskEventSink::new(Arc::clone(&self), Arc::clone(&task_state));
        let ctx = StreamRequestContext {
            peer,
            corr_id,
            task_id: task_id.clone(),
            params: request.params,
            subscriber_gone: guard.cancel.clone(),
        };
        if !self.spawn_session_task(async move {
            handler(ctx, sink).await;
        }) {
            return;
        }

        let feeder = StreamFeeder {
            guard,
            task_id,
            jsonrpc_id: request.id,
        };
        self.spawn_session_task(feeder.run(sig_rx, 0));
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
        if self.evict_if_expired(&task_id, &task_state) || task_state.owner != peer {
            let resp = JsonRpcResponse::error(JsonRpcError::task_not_found(&task_id), request.id);
            self.send_response(&peer, corr_id, &resp).await;
            return;
        }

        let start_seq = after_seq.map_or(0, |s| s.saturating_add(1));
        let snapshot = match task_state.inner.lock() {
            Ok(data) => {
                let earliest_seq = data
                    .events
                    .front()
                    .map(|(s, _)| *s)
                    .or_else(|| (data.next_seq > 0).then_some(data.next_seq));
                let evicted_err = earliest_seq
                    .filter(|earliest| start_seq < *earliest && start_seq < data.next_seq)
                    .map(|earliest| {
                        let mut err = JsonRpcError::invalid_params(format!(
                            "requested sequence {start_seq} was evicted; earliest retained sequence is {earliest}"
                        ));
                        err.data = Some(json!({
                            "evicted": true,
                            "requestedStartSeq": start_seq,
                            "earliestAvailableSeq": earliest,
                        }));
                        err
                    });
                if let Some(err) = evicted_err {
                    Err(err)
                } else if start_seq > data.next_seq {
                    let mut err = JsonRpcError::invalid_params(format!(
                        "afterSeq is ahead of this task; the next sequence is {}",
                        data.next_seq
                    ));
                    err.data = Some(json!({ "nextSeq": data.next_seq }));
                    Err(err)
                } else {
                    let replay: Vec<(u64, Value)> = data
                        .events
                        .iter()
                        .filter(|(seq, _)| *seq >= start_seq)
                        .cloned()
                        .collect();
                    let ended = data.terminal
                        || replay
                            .last()
                            .is_some_and(|(_, event)| event_ends_stream(event));
                    let end = ended.then(|| (data.next_seq, data.terminal_error.clone()));
                    // Subscribed under the lock that `emit` holds, so the replay and
                    // the live events neither overlap nor leave a gap.
                    Ok((replay, end, task_state.notify.subscribe()))
                }
            }
            Err(_) => Err(JsonRpcError::internal("task state poisoned")),
        };
        let (replay, end, live) = match snapshot {
            Ok(snap) => snap,
            Err(err) => {
                let resp = JsonRpcResponse::error(err, request.id);
                self.send_response(&peer, corr_id, &resp).await;
                return;
            }
        };

        let guard = match self.open_server_stream(peer, &corr_id, &request.id) {
            Ok(guard) => guard,
            Err(err) => {
                let resp = JsonRpcResponse::error(err, request.id);
                self.send_response(&peer, corr_id, &resp).await;
                return;
            }
        };
        let feeder = StreamFeeder {
            guard,
            task_id,
            jsonrpc_id: request.id,
        };
        self.spawn_session_task(async move {
            let mut expected_next = start_seq;
            for (seq, event) in replay {
                if !feeder.send_event(seq, event).await {
                    return;
                }
                expected_next = seq.saturating_add(1);
            }
            match end {
                Some((seq, error)) => feeder.send_end(seq, error).await,
                None => feeder.run(live, expected_next).await,
            }
        });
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
        // A foreign task answers like a missing one, so ids cannot be probed.
        if self.evict_if_expired(&task_id, &task) || task.owner != peer {
            return Err(JsonRpcError::task_not_found(&task_id));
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
        let validated = match validate_push_config(&peer, &cfg, &self.config.push_policy) {
            Ok(v) => v,
            Err(PushConfigError::UnauthorizedTarget) => {
                return JsonRpcResponse::error(
                    JsonRpcError::unauthorized(PushConfigError::UnauthorizedTarget.to_string()),
                    request.id.clone(),
                );
            }
            Err(PushConfigError::WebhooksDisabled) => {
                return JsonRpcResponse::error(
                    JsonRpcError::new(
                        A2A_PUSH_NOTIFICATION_NOT_SUPPORTED,
                        PushConfigError::WebhooksDisabled.to_string(),
                    ),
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
        if matches!(validated.target, PushTarget::Webhook(_)) {
            if let Err(err) = self.webhook_client() {
                return JsonRpcResponse::error(
                    JsonRpcError::internal(err.to_string()),
                    request.id.clone(),
                );
            }
        }
        if let Err(err) = task.set_push_config(Some(validated)) {
            return JsonRpcResponse::error(err, request.id.clone());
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
        if let Err(err) = task.set_push_config(None) {
            return JsonRpcResponse::error(err, request.id.clone());
        }
        JsonRpcResponse::result(
            json!({
                "id": task.task_id,
                "deleted": true,
            }),
            request.id.clone(),
        )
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
    // Refused responses must leave the entry in place so a later authentic reply can still win.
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

fn record_stream_terminal_error(stream: &InFlightStream, err: BindingError) {
    if let Ok(mut slot) = stream.terminal_error.lock() {
        if slot.is_none() {
            *slot = Some(err);
        }
    }
}

fn push_stream_item_or_overflow(
    stream: &InFlightStream,
    item: StreamDeliveryItem,
) -> Result<(), BindingError> {
    match stream.tx.try_send(Ok(item)) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(_)) => {
            let err =
                BindingError::InvalidResponse("stream consumer overflow: channel full".to_string());
            record_stream_terminal_error(
                stream,
                BindingError::InvalidResponse("stream consumer overflow: channel full".to_string()),
            );
            Err(err)
        }
        Err(TrySendError::Closed(_)) => Err(BindingError::Closed),
    }
}

fn send_stream_error_or_record(stream: &InFlightStream, err: BindingError) {
    match stream.tx.try_send(Err(err)) {
        Ok(()) => {}
        Err(TrySendError::Full(Err(returned))) | Err(TrySendError::Closed(Err(returned))) => {
            record_stream_terminal_error(stream, returned);
        }
        Err(TrySendError::Full(Ok(_)) | TrySendError::Closed(Ok(_))) => {}
    }
}

fn drain_ordered_stream_items(
    stream: &mut InFlightStream,
    delivered: &mut Vec<StreamDeliveryItem>,
) -> (bool, bool) {
    while let Some(item) = stream.reorder_buf.remove(&stream.expected_next_seq) {
        let is_end = matches!(item, StreamDeliveryItem::End(_, _));
        stream.expected_next_seq = stream.expected_next_seq.saturating_add(1);
        if push_stream_item_or_overflow(stream, item.clone()).is_err() {
            return (true, true);
        }
        delivered.push(item);
        if is_end {
            return (true, false);
        }
    }
    (false, false)
}

fn insert_sequenced_item(
    mut entry: OccupiedEntry<'_, String, InFlightStream>,
    seq: u64,
    item: StreamDeliveryItem,
) -> Option<StreamDeliveryOutcome> {
    let mut delivered = Vec::new();
    let (should_remove, needs_cancel) = {
        let stream = entry.get_mut();
        if seq < stream.expected_next_seq || stream.reorder_buf.contains_key(&seq) {
            return None;
        }
        if seq == stream.expected_next_seq {
            let is_end = matches!(item, StreamDeliveryItem::End(_, _));
            stream.expected_next_seq = stream.expected_next_seq.saturating_add(1);
            if push_stream_item_or_overflow(stream, item.clone()).is_err() {
                (true, true)
            } else {
                delivered.push(item);
                if is_end {
                    (true, false)
                } else {
                    drain_ordered_stream_items(stream, &mut delivered)
                }
            }
        } else if seq
            > stream
                .expected_next_seq
                .saturating_add(MAX_REORDER_WINDOW as u64)
            || stream.reorder_buf.len() >= MAX_REORDER_WINDOW
        {
            send_stream_error_or_record(
                stream,
                BindingError::InvalidResponse(format!(
                    "stream sequence gap: expected {}, got {seq}",
                    stream.expected_next_seq
                )),
            );
            (true, true)
        } else {
            stream.reorder_buf.insert(seq, item);
            (false, false)
        }
    };
    if should_remove {
        entry.remove();
    }
    Some(StreamDeliveryOutcome {
        delivered,
        needs_cancel,
    })
}

fn deliver_stream_frame(
    streams: &DashMap<String, InFlightStream>,
    sender: AgentId,
    verified: bool,
    envelope: &BindingEnvelope,
) -> Option<StreamDeliveryOutcome> {
    let seq = envelope.seq?;
    let DashEntry::Occupied(entry) = streams.entry(envelope.corr_id.clone()) else {
        return None;
    };
    let data = admit_stream_envelope(entry.get(), sender, verified, envelope)?.result?;
    let event = StreamEvent {
        seq,
        task_id: envelope.task_id.clone(),
        data,
    };
    insert_sequenced_item(entry, seq, StreamDeliveryItem::Event(event))
}

fn deliver_stream_end(
    streams: &DashMap<String, InFlightStream>,
    sender: AgentId,
    verified: bool,
    envelope: &BindingEnvelope,
) -> Option<StreamDeliveryOutcome> {
    let seq = envelope.seq?;
    let DashEntry::Occupied(entry) = streams.entry(envelope.corr_id.clone()) else {
        return None;
    };
    let error = admit_stream_envelope(entry.get(), sender, verified, envelope)?.error;
    insert_sequenced_item(entry, seq, StreamDeliveryItem::End(seq, error))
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
    let err = match resp.error {
        Some(err) => BindingError::Remote {
            code: err.code,
            message: err.message,
            data: err.data,
        },
        None => BindingError::InvalidResponse(
            "expected stream frames or error response, got unary result".to_string(),
        ),
    };
    send_stream_error_or_record(&stream, err);
    true
}

fn next_call_token(counter: &AtomicU64) -> Result<u64, BindingError> {
    // Refuse to wrap past u64::MAX so a reused token can never alias an older call's cleanup guard.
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
    use crate::a2a::push::current_unix_secs;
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

    type StreamTestHandle = (
        mpsc::Receiver<Result<StreamDeliveryItem, BindingError>>,
        Arc<Mutex<Option<BindingError>>>,
    );

    fn register_stream(
        map: &DashMap<String, InFlightStream>,
        peer: AgentId,
        corr_id: &str,
        token: u64,
        expected_next_seq: u64,
    ) -> StreamTestHandle {
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let terminal_error = Arc::new(Mutex::new(None));
        map.insert(
            corr_id.to_string(),
            InFlightStream {
                expected_peer: peer,
                expected_jsonrpc_id: Value::String(corr_id.to_string()),
                call_token: token,
                expected_next_seq,
                reorder_buf: BTreeMap::new(),
                tx,
                terminal_error: Arc::clone(&terminal_error),
            },
        );
        (rx, terminal_error)
    }

    fn register_stream_with_capacity(
        map: &DashMap<String, InFlightStream>,
        peer: AgentId,
        corr_id: &str,
        token: u64,
        expected_next_seq: u64,
        capacity: usize,
    ) -> StreamTestHandle {
        let (tx, rx) = mpsc::channel(capacity);
        let terminal_error = Arc::new(Mutex::new(None));
        map.insert(
            corr_id.to_string(),
            InFlightStream {
                expected_peer: peer,
                expected_jsonrpc_id: Value::String(corr_id.to_string()),
                call_token: token,
                expected_next_seq,
                reorder_buf: BTreeMap::new(),
                tx,
                terminal_error: Arc::clone(&terminal_error),
            },
        );
        (rx, terminal_error)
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
        let (mut rx, _err) = register_stream(&map, peer, "s1", 1, 0);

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

        // Out-of-order frames are buffered without emitting local events yet.
        let buffered_1 = deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env("s1", "t1", 1, json!({"n": 1})),
        )
        .expect("buffered seq 1");
        assert!(buffered_1.delivered.is_empty());
        assert!(!buffered_1.needs_cancel);
        let buffered_end = deliver_stream_end(&map, peer, true, &stream_end_env("s1", "t1", 2))
            .expect("buffered end");
        assert!(buffered_end.delivered.is_empty());
        assert!(!buffered_end.needs_cancel);
        assert!(rx.try_recv().is_err());
        assert!(map.contains_key("s1"));

        // Deliver seq 0 -> flushes 0, 1, and End(2) in order and removes slot.
        let flushed = deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env("s1", "t1", 0, json!({"n": 0})),
        )
        .expect("flushed");
        assert_eq!(flushed.delivered.len(), 3);
        assert!(!flushed.needs_cancel);
        assert!(matches!(
            &flushed.delivered[0],
            StreamDeliveryItem::Event(e) if e.seq == 0 && e.data == json!({"n": 0})
        ));
        assert!(matches!(
            &flushed.delivered[1],
            StreamDeliveryItem::Event(e) if e.seq == 1 && e.data == json!({"n": 1})
        ));
        assert!(matches!(
            &flushed.delivered[2],
            StreamDeliveryItem::End(2, None)
        ));
        assert!(!map.contains_key("s1"));

        assert!(
            matches!(rx.try_recv(), Ok(Ok(StreamDeliveryItem::Event(e))) if e.seq == 0 && e.data == json!({"n": 0}))
        );
        assert!(
            matches!(rx.try_recv(), Ok(Ok(StreamDeliveryItem::Event(e))) if e.seq == 1 && e.data == json!({"n": 1}))
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(Ok(StreamDeliveryItem::End(2, None)))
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
        let (mut rx, _err) = register_stream(&map, peer, "gap1", 1, 0);

        for seq in 1..=(MAX_REORDER_WINDOW as u64) {
            let outcome = deliver_stream_frame(
                &map,
                peer,
                true,
                &stream_env("gap1", "t1", seq, json!({"seq": seq})),
            )
            .expect("buffered");
            assert!(outcome.delivered.is_empty());
        }
        assert!(map.contains_key("gap1"));
        let gap_outcome = deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env(
                "gap1",
                "t1",
                (MAX_REORDER_WINDOW as u64) + 1,
                json!({"seq": 999}),
            ),
        )
        .expect("gap outcome");
        assert!(gap_outcome.delivered.is_empty());
        assert!(gap_outcome.needs_cancel);
        assert!(!map.contains_key("gap1"));
        assert!(matches!(
            rx.try_recv(),
            Ok(Err(BindingError::InvalidResponse(_)))
        ));

        let (mut rx_jump, _err2) = register_stream(&map, peer, "gap2", 2, 0);
        let jump_outcome = deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env(
                "gap2",
                "t1",
                (MAX_REORDER_WINDOW as u64) + 1,
                json!({"seq": 999}),
            ),
        )
        .expect("jump outcome");
        assert!(jump_outcome.delivered.is_empty());
        assert!(jump_outcome.needs_cancel);
        assert!(!map.contains_key("gap2"));
        assert!(matches!(
            rx_jump.try_recv(),
            Ok(Err(BindingError::InvalidResponse(_)))
        ));
    }

    #[test]
    fn retried_frame_is_a_duplicate_even_when_the_reorder_buffer_is_full() {
        let map: DashMap<String, InFlightStream> = DashMap::new();
        let peer = test_agent_id();
        let (mut rx, _err) = register_stream(&map, peer, "s", 1, 0);
        let window = MAX_REORDER_WINDOW as u64;
        let deliver =
            |seq| deliver_stream_frame(&map, peer, true, &stream_env("s", "t", seq, json!(seq)));
        for seq in 1..window {
            assert!(deliver(seq).expect("buffered").delivered.is_empty());
        }
        let end = stream_end_env("s", "t", window);
        assert!(deliver_stream_end(&map, peer, true, &end).is_some());

        for seq in [1, window / 2, window - 1] {
            assert!(deliver(seq).is_none(), "retry of {seq}");
        }
        assert!(deliver_stream_end(&map, peer, true, &end).is_none());
        assert!(map.contains_key("s"));

        let flushed = deliver(0).expect("gap filled");
        assert!(!flushed.needs_cancel);
        for seq in 0..window {
            assert!(matches!(
                rx.try_recv(),
                Ok(Ok(StreamDeliveryItem::Event(e))) if e.seq == seq
            ));
        }
        assert!(matches!(
            rx.try_recv(),
            Ok(Ok(StreamDeliveryItem::End(seq, None))) if seq == window
        ));
    }

    #[test]
    fn stream_overflow_surfaces_error_and_closes_stream() {
        let map: DashMap<String, InFlightStream> = DashMap::new();
        let peer = test_agent_id();

        let (mut rx_ev, err_ev) = register_stream_with_capacity(&map, peer, "ov1", 1, 0, 1);
        let first = deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env("ov1", "t1", 0, json!({"n": 0})),
        )
        .expect("first delivered");
        assert_eq!(first.delivered.len(), 1);
        assert!(!first.needs_cancel);

        let second = deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env("ov1", "t1", 1, json!({"n": 1})),
        )
        .expect("second overflows");
        assert!(second.delivered.is_empty());
        assert!(second.needs_cancel);
        assert!(!map.contains_key("ov1"));
        let stored = err_ev
            .lock()
            .expect("lock")
            .take()
            .expect("overflow error recorded");
        assert!(matches!(stored, BindingError::InvalidResponse(ref m) if m.contains("overflow")));
        assert!(matches!(
            rx_ev.try_recv(),
            Ok(Ok(StreamDeliveryItem::Event(e))) if e.seq == 0
        ));

        let (mut rx_end, err_end) = register_stream_with_capacity(&map, peer, "ov2", 2, 0, 1);
        assert!(deliver_stream_frame(
            &map,
            peer,
            true,
            &stream_env("ov2", "t1", 0, json!({"n": 0}))
        )
        .is_some());
        let end_overflow = deliver_stream_end(&map, peer, true, &stream_end_env("ov2", "t1", 1))
            .expect("end overflows");
        assert!(end_overflow.delivered.is_empty());
        assert!(end_overflow.needs_cancel);
        assert!(!map.contains_key("ov2"));
        let stored_end = err_end
            .lock()
            .expect("lock")
            .take()
            .expect("end overflow error recorded");
        assert!(
            matches!(stored_end, BindingError::InvalidResponse(ref m) if m.contains("overflow"))
        );
        assert!(matches!(
            rx_end.try_recv(),
            Ok(Ok(StreamDeliveryItem::Event(e))) if e.seq == 0
        ));
    }

    #[test]
    fn old_peer_method_not_found_terminates_stream_with_fallback_hint() {
        let map: DashMap<String, InFlightStream> = DashMap::new();
        let peer = test_agent_id();
        let (mut rx, _err) = register_stream(&map, peer, "old1", 1, 0);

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
    fn should_fallback_to_tasks_get_rejects_timeout() {
        assert!(!BindingError::Timeout(Duration::from_secs(5)).should_fallback_to_tasks_get());
        assert!(BindingError::Remote {
            code: JSONRPC_METHOD_NOT_FOUND,
            message: "missing".to_string(),
            data: None,
        }
        .should_fallback_to_tasks_get());
        assert!(BindingError::Remote {
            code: A2A_UNSUPPORTED_OPERATION,
            message: "unsupported".to_string(),
            data: None,
        }
        .should_fallback_to_tasks_get());
    }

    #[test]
    fn frozen_v066_decoder_reads_unary_and_skips_new_kinds() {
        #[derive(Debug, Deserialize, PartialEq)]
        struct LegacyBindingEnvelope {
            #[serde(rename = "x0xBinding")]
            binding: String,
            #[serde(rename = "corrId")]
            corr_id: String,
            kind: String,
            jsonrpc: Value,
        }

        let unary = BindingEnvelope::new(KIND_REQUEST, "legacy-u1".to_string(), &sample_request())
            .expect("unary");
        let unary_bytes = encode_envelope(&unary).expect("encode unary");
        let decoded_unary: LegacyBindingEnvelope =
            serde_json::from_slice(&unary_bytes).expect("v0.66 decodes unary");
        assert_eq!(decoded_unary.binding, X0X_BINDING_VERSION);
        assert_eq!(decoded_unary.corr_id, "legacy-u1");
        assert_eq!(decoded_unary.kind, KIND_REQUEST);

        for env in [
            stream_env("s1", "t1", 0, json!({"status": {"state": "working"}})),
            stream_end_env("s1", "t1", 1),
            BindingEnvelope::new_stream_cancel("s1".to_string(), Some("t1".to_string())),
            BindingEnvelope::new_push("p1".to_string(), "t1".to_string(), 0, &json!({"ok": true}))
                .expect("push"),
            BindingEnvelope::new_stream_probe("s1".to_string()),
            BindingEnvelope::new(KIND_PUSH_RECEIPT, "p1".to_string(), &json!({"ok": true}))
                .expect("push receipt"),
        ] {
            let bytes = encode_envelope(&env).expect("encode new kind");
            let decoded: LegacyBindingEnvelope =
                serde_json::from_slice(&bytes).expect("v0.66 decodes unknown kind");
            assert_eq!(decoded.binding, X0X_BINDING_VERSION);
            assert!(!matches!(
                decoded.kind.as_str(),
                KIND_REQUEST | KIND_RESPONSE
            ));
        }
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
        for state in ["input-required", "auth-required"] {
            let event = json!({"final": true, "status": {"state": state}});
            assert!(!event_is_terminal(&event));
            assert!(event_ends_stream(&event));
            assert!(!event_ends_stream(&json!({"status": {"state": state}})));
        }
    }

    async fn offline_agent(dir: &tempfile::TempDir) -> Arc<Agent> {
        let agent = Agent::builder()
            .with_identity_dir(dir.path())
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key(crate::identity::AgentKeypair::generate().expect("keypair"))
            .with_peer_cache_disabled()
            .with_contact_store_path(dir.path().join("contacts.json"))
            .build()
            .await
            .expect("agent");
        Arc::new(agent)
    }

    fn fast_retry_config() -> BindingConfig {
        BindingConfig {
            task_retention_after_terminal: Duration::from_millis(1),
            push_policy: PushPolicy {
                allow_webhook_targets: true,
                allow_insecure_loopback: true,
                delivery_timeout: Duration::from_secs(5),
                retry_initial_backoff: Duration::from_millis(20),
                retry_max_backoff: Duration::from_millis(50),
                ..PushPolicy::default()
            },
            ..BindingConfig::default()
        }
    }

    fn set_push_target(session: &BindingSession, task_id: &str, owner: AgentId, url: String) {
        let request = JsonRpcRequest::new(
            "tasks/pushNotificationConfig/set",
            Some(json!({"id": task_id, "pushNotificationConfig": {"url": url}})),
            Value::Null,
        );
        let response = session
            .inner
            .handle_push_config_set(owner, true, None, &request);
        assert!(response.error.is_none(), "set refused: {response:?}");
    }

    fn agent_url(agent: AgentId) -> String {
        format!("x0x://agent/{}", hex::encode(agent.0))
    }

    fn completed() -> Value {
        json!({"status": {"state": "completed"}})
    }

    async fn wait_until(what: &str, condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Webhook answering each request with the next status from `script`, then 200.
    async fn scripted_webhook(
        script: Vec<u16>,
    ) -> (String, mpsc::UnboundedReceiver<(u16, SignedPushPayload)>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let script = Arc::new(Mutex::new(VecDeque::from(script)));
        let app = axum::Router::new().route(
            "/hook",
            axum::routing::post(move |axum::Json(push): axum::Json<SignedPushPayload>| {
                let status = script.lock().expect("lock").pop_front().unwrap_or(200);
                let _ = tx.send((status, push));
                async move { axum::http::StatusCode::from_u16(status).expect("status") }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/hook", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        (url, rx)
    }

    #[tokio::test]
    async fn concurrent_last_clone_drops_always_terminate_the_task() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = BindingSession::start(offline_agent(&dir).await, BindingConfig::default());
        for i in 0..300 {
            let sink = session
                .create_task_stream(format!("race-{i}"), AgentId([1; 32]))
                .expect("task");
            let task = Arc::clone(&sink.shared.task);
            let mut signals = task.notify.subscribe();
            let barrier = Arc::new(std::sync::Barrier::new(4));
            let threads: Vec<_> = (0..4)
                .map(|_| {
                    let (sink, barrier) = (sink.clone(), Arc::clone(&barrier));
                    std::thread::spawn(move || {
                        barrier.wait();
                        drop(sink);
                    })
                })
                .collect();
            drop(sink);
            for thread in threads {
                thread.join().expect("drop must not panic");
            }
            assert!(task.inner.lock().expect("lock").terminal, "race {i}");
            assert!(matches!(signals.try_recv(), Ok(TaskSignal::End(0, None))));
            assert!(signals.try_recv().is_err(), "exactly one End");
        }
    }

    #[test]
    fn drops_outside_or_after_the_runtime_do_not_panic() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let (session, sinks, streams) = runtime.block_on(async {
            let session =
                BindingSession::start(offline_agent(&dir).await, BindingConfig::default());
            let sinks = ["a", "b"].map(|id| {
                session
                    .create_task_stream(id, AgentId([1; 32]))
                    .expect("task")
            });
            let streams = ["s1", "s2"].map(|corr_id| {
                let (_tx, rx) = mpsc::channel(1);
                A2aEventStream {
                    rx,
                    terminal_error: Arc::new(Mutex::new(None)),
                    buffered_first: None,
                    idle_timeout: None,
                    ended: false,
                    received_stream_end: false,
                    cancel_sent: false,
                    inner: Arc::clone(&session.inner),
                    peer: AgentId([2; 32]),
                    corr_id: corr_id.to_string(),
                    task_id: None,
                    call_token: 1,
                }
            });
            (session, sinks, streams)
        });
        let [sink_live, sink_after] = sinks;
        let [stream_live, stream_after] = streams;
        assert!(Handle::try_current().is_err());
        drop(sink_live);
        drop(stream_live);
        drop(runtime);
        drop(sink_after);
        drop(stream_after);
        assert!(session
            .inner
            .tasks
            .iter()
            .all(|task| task.inner.lock().expect("lock").terminal));
    }

    #[tokio::test]
    async fn pushes_arrive_in_order_across_transient_failures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = BindingSession::start(offline_agent(&dir).await, fast_retry_config());
        let owner = AgentId([1; 32]);
        let (url, mut received) = scripted_webhook(vec![503, 429, 200, 500]).await;
        let sink = session.create_task_stream("t", owner).expect("task");
        set_push_target(&session, "t", owner, url);

        for i in 0..20 {
            sink.emit(json!({"i": i})).await.expect("emit");
        }
        sink.emit(completed()).await.expect("emit terminal");

        let guard = PushReplayGuard::new();
        let mut accepted = Vec::new();
        while accepted.len() < 21 {
            let (status, push) = tokio::time::timeout(Duration::from_secs(10), received.recv())
                .await
                .expect("push delivered")
                .expect("webhook open");
            if status == 200 {
                assert_eq!(
                    guard.check_and_record(AgentId([9; 32]), &push, push.timestamp, || {
                        PushAdmission::Accepted
                    }),
                    PushAdmission::Accepted
                );
                accepted.push(push.seq);
            }
        }
        assert_eq!(accepted, (0..21).collect::<Vec<u64>>());
        wait_until("delivered task evicted", || session.tasks_len() == 0).await;
    }

    #[tokio::test]
    async fn permanently_refused_push_does_not_block_the_next_one() {
        for refusal in [410, 302] {
            let dir = tempfile::tempdir().expect("tempdir");
            let session = BindingSession::start(offline_agent(&dir).await, fast_retry_config());
            let owner = AgentId([1; 32]);
            let (url, mut received) = scripted_webhook(vec![refusal]).await;
            let sink = session.create_task_stream("t", owner).expect("task");
            set_push_target(&session, "t", owner, url);
            sink.emit(json!({})).await.expect("emit");
            sink.emit(completed()).await.expect("emit terminal");

            let mut seen = Vec::new();
            for _ in 0..2 {
                let (status, push) = received.recv().await.expect("request");
                seen.push((status, push.seq));
            }
            assert_eq!(seen, [(refusal, 0), (200, 1)]);
        }
    }

    #[tokio::test]
    async fn server_streams_with_one_corr_id_are_separate_per_peer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = BindingSession::start(offline_agent(&dir).await, BindingConfig::default());
        let reserve = |peer: u8| {
            session
                .inner
                .try_reserve_stream(AgentId([peer; 32]), "same".to_string())
        };
        let first = reserve(1);
        let second = reserve(2);
        assert!(first.is_ok() && second.is_ok());
        assert!(reserve(1).is_err());
        assert_eq!(session.active_server_streams_len(), 2);
    }

    #[tokio::test]
    async fn a_cancelled_stream_does_not_remove_its_successor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = BindingConfig {
            max_streams_per_peer: 1,
            ..BindingConfig::default()
        };
        let session = BindingSession::start(offline_agent(&dir).await, config);
        let peer = AgentId([1; 32]);
        let reserve = |corr_id: &str| session.inner.try_reserve_stream(peer, corr_id.to_string());

        let old = reserve("same").expect("first stream");
        session.inner.cancel_server_stream(peer, "same".to_string());
        assert!(old.cancel.is_cancelled());
        let new = reserve("same").expect("reopened stream");
        drop(old);

        assert_eq!(session.active_server_streams_len(), 1);
        assert!(reserve("other").is_err(), "the new stream still counts");
        assert!(!new.cancel.is_cancelled());
        session.inner.cancel_server_stream(peer, "same".to_string());
        assert!(new.cancel.is_cancelled(), "the new stream can be cancelled");
        assert_eq!(session.active_server_streams_len(), 0);
    }

    async fn next_event(stream: &mut A2aEventStream) -> Option<Result<StreamEvent, BindingError>> {
        tokio::time::timeout(Duration::from_secs(10), stream.next())
            .await
            .expect("stream makes progress")
    }

    #[tokio::test]
    async fn open_streams_fail_with_closed_once_the_session_stops_receiving() {
        for drop_session in [true, false] {
            let dir = tempfile::tempdir().expect("tempdir");
            let agent = offline_agent(&dir).await;
            let me = agent.agent_id();
            let session = BindingSession::start(Arc::clone(&agent), fast_retry_config());
            session.register_stream_handler("message/stream", |ctx, sink| async move {
                for step in 0..3 {
                    let _ = sink.emit(json!({ "step": step })).await;
                }
                ctx.subscriber_gone().await;
            });
            let mut events = session.subscribe_events();
            let mut stream = session
                .stream_call(&me, "message/stream", None)
                .await
                .expect("open");
            for _ in 0..3 {
                tokio::time::timeout(Duration::from_secs(10), events.recv())
                    .await
                    .expect("frame received")
                    .expect("event");
            }
            assert!(session.inner.owns_stream(&me, stream.corr_id()));
            let inner = Arc::clone(&session.inner);

            let session = if drop_session {
                drop(session);
                None
            } else {
                let task = session.receive_task.lock().expect("lock").take();
                task.expect("receive loop").abort();
                Some(session)
            };
            for seq in 0..3 {
                let event = next_event(&mut stream).await.expect("open").expect("event");
                assert_eq!(event.seq, seq, "received events are not lost");
            }
            assert!(matches!(
                next_event(&mut stream).await,
                Some(Err(BindingError::Closed))
            ));
            assert!(next_event(&mut stream).await.is_none());
            assert!(!inner.owns_stream(&me, stream.corr_id()));
            assert_eq!(inner.shutdown.is_cancelled(), session.is_none());
        }
    }

    #[tokio::test]
    async fn waiting_stream_reader_is_woken_when_the_session_is_dropped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let session = BindingSession::start(Arc::clone(&agent), fast_retry_config());
        session.register_stream_handler("message/stream", |ctx, sink| async move {
            let _ = sink.emit(json!({})).await;
            ctx.subscriber_gone().await;
        });
        let mut stream = session
            .stream_call(&agent.agent_id(), "message/stream", None)
            .await
            .expect("open");
        next_event(&mut stream).await.expect("open").expect("event");
        let reader = tokio::spawn(async move { next_event(&mut stream).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!reader.is_finished());
        drop(session);
        assert!(matches!(
            reader.await.expect("reader"),
            Some(Err(BindingError::Closed))
        ));
    }

    #[tokio::test]
    async fn push_with_an_oversized_corr_id_gets_no_event_and_no_receipt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let me = agent.agent_id();
        let session = BindingSession::start(Arc::clone(&agent), fast_retry_config());
        let mut events = session.subscribe_events();
        let mut wire = agent.subscribe_direct();
        let push = |task_id: &str, corr_id: String| {
            let event = json!({});
            let note = PushNotification {
                task_id,
                epoch: 1,
                seq: 0,
                event: &event,
            };
            let keypair = agent.identity().agent_keypair();
            let signed =
                crate::a2a::push::sign_push_payload(keypair, &note, None, current_unix_secs())
                    .expect("sign");
            let envelope = BindingEnvelope::new_push(corr_id, task_id.to_string(), 0, &signed)
                .expect("envelope");
            encode_envelope(&envelope).expect("encode")
        };
        let fits = "c".repeat(MAX_PEER_ID_BYTES);
        for bytes in [push("long", format!("{fits}c")), push("fits", fits.clone())] {
            let send_config = session.inner.config.send_config.clone();
            agent
                .send_direct_with_config(&me, bytes, send_config)
                .await
                .expect("send");
        }

        let event = tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("push delivered")
            .expect("event");
        assert!(matches!(&event, A2aLocalEvent::Push { task_id, .. } if task_id == "fits"));
        assert_eq!(session.retained_pushes().len(), 1);
        let receipt = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let msg = wire.recv().await.expect("open");
                let envelope = decode_envelope(&msg.payload).expect("envelope");
                if envelope.kind == KIND_PUSH_RECEIPT {
                    break envelope;
                }
            }
        })
        .await
        .expect("receipt sent");
        assert_eq!(receipt.corr_id, fits);
    }

    #[tokio::test]
    async fn stream_frames_and_stream_end_survive_failed_sends() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let session = BindingSession::start(Arc::clone(&agent), fast_retry_config());
        session.register_stream_handler("message/stream", |ctx, sink| async move {
            for step in 0..3 {
                let _ = sink.emit(json!({ "step": step })).await;
            }
            ctx.subscriber_gone().await;
        });

        session.inner.failing_frames.store(3, Ordering::SeqCst);
        let mut stream = session
            .stream_call(&agent.agent_id(), "message/stream", None)
            .await
            .expect("open");
        for step in 0..3 {
            let event = next_event(&mut stream).await.expect("open").expect("event");
            assert_eq!((event.seq, &event.data["step"]), (step, &json!(step)));
        }
        assert_eq!(session.inner.failing_frames.load(Ordering::SeqCst), 0);

        let task_id = stream.task_id().expect("task id").to_string();
        let task = Arc::clone(session.inner.tasks.get(&task_id).expect("task").value());
        session.inner.failing_frames.store(2, Ordering::SeqCst);
        SinkShared {
            session: Arc::clone(&session.inner),
            task,
        }
        .terminate(None);
        assert!(next_event(&mut stream).await.is_none());
        assert!(stream.received_stream_end);
        assert_eq!(session.inner.failing_frames.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn feeder_gives_up_on_an_unreachable_subscriber_at_the_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = fast_retry_config();
        config.push_policy.retry_deadline = Duration::from_millis(200);
        let session = BindingSession::start(offline_agent(&dir).await, config);
        let gone = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&gone);
        session.register_stream_handler("message/stream", move |ctx, sink| {
            let counter = Arc::clone(&counter);
            async move {
                let _ = sink.emit(json!({})).await;
                ctx.subscriber_gone().await;
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        session
            .inner
            .failing_frames
            .store(u32::MAX, Ordering::SeqCst);
        let request = JsonRpcRequest::new("message/stream", None, json!("c"));
        let envelope =
            BindingEnvelope::new_stream_request("c".to_string(), None, &request).expect("envelope");
        Arc::clone(&session.inner)
            .handle_request(AgentId([1; 32]), true, envelope)
            .await;
        assert_eq!(session.active_server_streams_len(), 1);
        wait_until("stream released", || {
            gone.load(Ordering::SeqCst) == 1 && session.active_server_streams_len() == 0
        })
        .await;
    }

    #[tokio::test]
    async fn an_event_too_large_to_send_ends_the_stream_with_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let session = BindingSession::start(Arc::clone(&agent), fast_retry_config());
        session.register_stream_handler("message/stream", |ctx, sink| async move {
            let _ = sink.emit(json!({})).await;
            let blob = "x".repeat(crate::direct::MAX_DIRECT_QUIC_PAYLOAD_BYTES);
            let _ = sink.emit(json!({ "blob": blob })).await;
            ctx.subscriber_gone().await;
        });
        let mut stream = session
            .stream_call(&agent.agent_id(), "message/stream", None)
            .await
            .expect("open");
        assert!(matches!(next_event(&mut stream).await, Some(Ok(_))));
        assert!(matches!(
            next_event(&mut stream).await,
            Some(Err(BindingError::Remote {
                code: JSONRPC_INTERNAL_ERROR,
                ..
            }))
        ));
    }

    #[tokio::test]
    async fn final_on_input_required_ends_the_stream_but_not_the_task() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let me = agent.agent_id();
        let session = BindingSession::start(Arc::clone(&agent), BindingConfig::default());
        let sink = session.create_task_stream("t", me).expect("task");
        sink.emit(json!({"status": {"state": "working"}}))
            .await
            .expect("emit");
        let mut live = session.resubscribe(&me, "t", None).await.expect("open");
        assert!(matches!(next_event(&mut live).await, Some(Ok(_))));

        let question = json!({"final": true, "status": {"state": "input-required"}});
        sink.emit(question.clone()).await.expect("emit question");
        let asked = next_event(&mut live).await.expect("open").expect("event");
        assert_eq!((asked.seq, &asked.data), (1, &question));
        assert!(next_event(&mut live).await.is_none());

        let mut replayed = session.resubscribe(&me, "t", Some(0)).await.expect("open");
        let again = next_event(&mut replayed)
            .await
            .expect("open")
            .expect("event");
        assert_eq!(again, asked);
        assert!(next_event(&mut replayed).await.is_none());

        let (resumed, emitted) = tokio::join!(session.resubscribe(&me, "t", Some(1)), async {
            wait_until("resubscribed", || session.active_server_streams_len() == 1).await;
            sink.emit(completed()).await
        });
        assert_eq!(emitted.expect("the task is still open"), 2);
        let mut resumed = resumed.expect("open");
        let done = next_event(&mut resumed)
            .await
            .expect("open")
            .expect("event");
        assert_eq!((done.seq, done.data), (2, completed()));
        assert!(next_event(&mut resumed).await.is_none());
    }

    #[tokio::test]
    async fn resubscribe_ahead_of_the_task_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let me = agent.agent_id();
        let session = BindingSession::start(Arc::clone(&agent), BindingConfig::default());
        let sink = session.create_task_stream("t", me).expect("task");
        for after_seq in [0, 1, u64::MAX] {
            let refused = session.resubscribe(&me, "t", Some(after_seq)).await;
            assert!(
                matches!(
                    refused,
                    Err(BindingError::Remote {
                        code: JSONRPC_INVALID_PARAMS,
                        ..
                    })
                ),
                "afterSeq {after_seq}"
            );
        }
        sink.emit(completed()).await.expect("emit");
        let mut stream = session.resubscribe(&me, "t", Some(0)).await.expect("open");
        assert!(next_event(&mut stream).await.is_none());
        assert!(session.resubscribe(&me, "t", Some(1)).await.is_err());
    }

    /// The owner has seen a higher epoch for this task, as after a server
    /// restart that moved its clock back.
    #[tokio::test]
    async fn push_refused_by_the_owner_is_delivered_once_it_can_be_accepted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let me = agent.agent_id();
        let session = BindingSession::start(Arc::clone(&agent), fast_retry_config());
        let mut events = session.subscribe_events();
        let seen_at =
            current_unix_secs() - 2 * crate::a2a::push::DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS + 2;
        let previous = crate::a2a::push::sign_push_payload(
            agent.identity().agent_keypair(),
            &PushNotification {
                task_id: "t",
                epoch: u64::MAX,
                seq: 0,
                event: &json!({}),
            },
            None,
            seen_at,
        )
        .expect("sign");
        let recorded =
            session
                .inner
                .push_replay_guard
                .check_and_record(me, &previous, seen_at, || PushAdmission::Accepted);
        assert_eq!(recorded, PushAdmission::Accepted);

        let sink = session.create_task_stream("t", me).expect("task");
        set_push_target(&session, "t", me, agent_url(me));
        sink.emit(completed()).await.expect("emit");

        let event = tokio::time::timeout(Duration::from_secs(20), events.recv())
            .await
            .expect("push delivered after the refusal")
            .expect("event");
        assert!(matches!(event, A2aLocalEvent::Push { seq: 0, .. }));
        assert!(
            current_unix_secs() > seen_at + 2 * crate::a2a::push::DEFAULT_PUSH_MAX_CLOCK_SKEW_SECS,
            "accepted before the replay window passed"
        );
        wait_until("accepted push leaves the queue", || {
            session.tasks_len() == 0
        })
        .await;
        assert!(session.inner.pending_receipts.is_empty());
    }

    #[tokio::test]
    async fn receipts_settle_only_the_push_they_answer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let me = agent.agent_id();
        let session = BindingSession::start(Arc::clone(&agent), fast_retry_config());
        let keypair = agent.identity().agent_keypair();
        let event = json!({});
        let note = |seq| PushNotification {
            task_id: "t",
            epoch: 1,
            seq,
            event: &event,
        };
        let receipt_for = |seq| {
            let push =
                crate::a2a::push::sign_push_payload(keypair, &note(seq), None, 0).expect("sign");
            let receipt =
                SignedPushReceipt::sign(keypair, "c".to_string(), &push, PushAdmission::Accepted)
                    .expect("sign");
            BindingEnvelope::new(KIND_PUSH_RECEIPT, "c".to_string(), &receipt).expect("envelope")
        };
        let mut wait = ReceiptWait::register(&session.inner, "c", me, &note(1));

        session
            .inner
            .accept_push_receipt(AgentId([9; 32]), receipt_for(1));
        session.inner.accept_push_receipt(me, receipt_for(2));
        let mut forged = receipt_for(1);
        forged.jsonrpc["accepted"] = json!(false);
        session.inner.accept_push_receipt(me, forged);
        assert!(wait.rx.try_recv().is_err());

        session.inner.accept_push_receipt(me, receipt_for(1));
        assert!(wait.rx.try_recv().expect("receipt").accepted);
    }

    #[tokio::test]
    async fn undelivered_terminal_push_keeps_the_task_until_its_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = fast_retry_config();
        config.push_policy.retry_deadline = Duration::from_millis(800);
        let session = BindingSession::start(offline_agent(&dir).await, config);
        let owner = AgentId([1; 32]);
        let sink = session.create_task_stream("t", owner).expect("task");
        set_push_target(&session, "t", owner, agent_url(owner));
        sink.emit(completed()).await.expect("emit");

        tokio::time::sleep(Duration::from_millis(200)).await;
        session.inner.evict_expired_tasks();
        assert_eq!(
            session.tasks_len(),
            1,
            "retention must not drop an undelivered terminal event"
        );
        wait_until("deadline drops the push", || session.tasks_len() == 0).await;
    }

    #[tokio::test]
    async fn owner_activity_wakes_a_waiting_push_worker() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = fast_retry_config();
        config.push_policy.retry_max_backoff = Duration::from_secs(3600);
        config.push_policy.retry_initial_backoff = Duration::from_secs(1);
        let session = BindingSession::start(offline_agent(&dir).await, config);
        let owner = AgentId([1; 32]);
        let mut reachable = PeerReachable::subscribe(&session.inner, owner);
        let _ = session.inner.peer_activity.send(AgentId([2; 32]));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), reachable.wait())
                .await
                .is_err(),
            "another peer must not wake the worker"
        );
        let _ = session.inner.peer_activity.send(owner);
        tokio::time::timeout(Duration::from_secs(5), reachable.wait())
            .await
            .expect("owner activity wakes the worker");
    }

    #[tokio::test]
    async fn only_the_owners_connection_wakes_a_waiting_sender() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let session = BindingSession::start(Arc::clone(&agent), fast_retry_config());
        let (owner, machine) = (AgentId([1; 32]), [7; 32]);
        agent
            .insert_discovered_agent_for_testing(crate::DiscoveredAgent {
                self_name: None,
                cert_digest: None,
                agent_id: owner,
                machine_id: crate::identity::MachineId(machine),
                user_id: None,
                addresses: Vec::new(),
                announced_at: current_unix_secs(),
                last_seen: current_unix_secs(),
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
        assert_eq!(
            agent.cached_machine_id(&owner).await.map(|m| m.0),
            Some(machine)
        );
        let (network, network_rx) = broadcast::channel(2);
        let connected = |peer_id| NetworkEvent::PeerConnected {
            peer_id,
            address: std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
        };
        let mut reachable = PeerReachable::subscribe(&session.inner, owner);
        reachable.network = Some(network_rx);

        for peer in 10..15 {
            let _ = network.send(connected([peer; 32]));
        }
        for _ in 0..2 * PEER_ACTIVITY_CAPACITY {
            let _ = session.inner.peer_activity.send(AgentId([2; 32]));
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), reachable.wait())
                .await
                .is_err(),
            "other peers must not wake the sender, even when they cause a lag"
        );
        let _ = network.send(connected(machine));
        tokio::time::timeout(Duration::from_secs(5), reachable.wait())
            .await
            .expect("the owner's connection wakes the sender");
    }

    #[tokio::test]
    async fn push_refused_by_a_replaced_target_goes_to_the_new_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = BindingSession::start(offline_agent(&dir).await, fast_retry_config());
        let owner = AgentId([1; 32]);
        let (hit_tx, mut hit) = mpsc::unbounded_channel();
        let release = Arc::new(Notify::new());
        let gate = Arc::clone(&release);
        let app = axum::Router::new().route(
            "/hook",
            axum::routing::post(move || {
                let _ = hit_tx.send(());
                let gate = Arc::clone(&gate);
                async move {
                    gate.notified().await;
                    axum::http::StatusCode::NOT_FOUND
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let old = format!("http://{}/hook", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        let (new, mut received) = scripted_webhook(Vec::new()).await;

        let sink = session.create_task_stream("t", owner).expect("task");
        set_push_target(&session, "t", owner, old);
        sink.emit(completed()).await.expect("emit");
        hit.recv().await.expect("attempt on the old target");
        set_push_target(&session, "t", owner, new);
        release.notify_one();

        let (status, push) = tokio::time::timeout(Duration::from_secs(10), received.recv())
            .await
            .expect("push reaches the new target")
            .expect("open");
        assert_eq!((status, push.seq), (200, 0));
        assert!(hit.try_recv().is_err(), "one attempt on the old target");
    }

    #[tokio::test]
    async fn agent_pushes_do_not_build_a_webhook_client() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let me = agent.agent_id();
        let session = BindingSession::start(Arc::clone(&agent), fast_retry_config());
        let mut events = session.subscribe_events();
        let sink = session.create_task_stream("t", me).expect("task");
        set_push_target(&session, "t", me, agent_url(me));
        sink.emit(completed()).await.expect("emit");
        tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("push delivered")
            .expect("event");
        assert!(session.inner.webhook_client.get().is_none());
    }

    #[tokio::test]
    async fn push_queue_is_bounded_and_keeps_the_terminal_event() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = fast_retry_config();
        config.push_policy.max_pending_per_task = 3;
        config.push_policy.retry_initial_backoff = Duration::from_secs(3600);
        config.push_policy.retry_max_backoff = Duration::from_secs(3600);
        let session = BindingSession::start(offline_agent(&dir).await, config);
        let owner = AgentId([1; 32]);
        let sink = session.create_task_stream("t", owner).expect("task");
        set_push_target(&session, "t", owner, agent_url(owner));
        for _ in 0..9 {
            sink.emit(json!({})).await.expect("emit");
        }
        sink.emit(completed()).await.expect("emit");
        let data = sink.shared.task.inner.lock().expect("lock");
        let pending: Vec<u64> = data.pending_pushes.iter().map(|p| p.seq).collect();
        assert_eq!(pending, [7, 8, 9]);
    }

    #[tokio::test]
    async fn caps_evict_terminal_tasks_but_not_another_owners_undelivered_push() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = fast_retry_config();
        config.task_retention_after_terminal = Duration::from_secs(300);
        config.max_tasks_per_owner = 2;
        config.max_total_tasks = 3;
        let session = BindingSession::start(offline_agent(&dir).await, config);
        let (alice, bob) = (AgentId([1; 32]), AgentId([2; 32]));

        let undelivered = session.create_task_stream("bob-1", bob).expect("bob-1");
        set_push_target(&session, "bob-1", bob, agent_url(bob));
        undelivered.emit(completed()).await.expect("emit");

        let first = session.create_task_stream("alice-1", alice).expect("a1");
        let _live = session.create_task_stream("alice-2", alice).expect("a2");
        first.finish().await.expect("finish");
        let third = session.create_task_stream("alice-3", alice).expect("a3");
        assert!(!session.inner.tasks.contains_key("alice-1"));
        assert!(session.create_task_stream("alice-4", alice).is_err());

        let carol = AgentId([3; 32]);
        // When a non-pending terminal task (alice-3) is available, evict it first and preserve bob-1.
        third.finish().await.expect("finish");
        let carol1 = session
            .create_task_stream("carol-1", carol)
            .expect("carol-1");
        assert!(session.inner.tasks.contains_key("bob-1"));
        assert!(session.inner.tasks.contains_key("alice-2"));
        assert!(!session.inner.tasks.contains_key("alice-3"));

        // When the global table is full and the only terminal task left is another
        // owner's push-pinned task (bob-1), cross-owner eviction succeeds so pinned
        // pushes cannot starve the table.
        let dave = AgentId([4; 32]);
        let _dave1 = session
            .create_task_stream("dave-1", dave)
            .expect("cross-owner eviction of push-pinned terminal task");
        assert!(!session.inner.tasks.contains_key("bob-1"));
        assert!(session.inner.tasks.contains_key("alice-2"));
        drop(carol1);
    }

    #[tokio::test]
    async fn webhook_push_config_rejected_with_not_supported_by_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = BindingSession::start(offline_agent(&dir).await, BindingConfig::default());
        let peer = AgentId([7; 32]);
        let _sink = session
            .create_task_stream("task-webhook-default", peer)
            .expect("task");

        let req = JsonRpcRequest::new(
            "tasks/pushNotificationConfig/set",
            Some(json!({
                "id": "task-webhook-default",
                "pushNotificationConfig": { "url": "https://example.com/hook" }
            })),
            json!(1),
        );
        let resp = session.inner.handle_push_config_set(peer, true, None, &req);
        let err = resp
            .error
            .expect("expected A2A_PUSH_NOTIFICATION_NOT_SUPPORTED error");
        assert_eq!(err.code, A2A_PUSH_NOTIFICATION_NOT_SUPPORTED);

        // x0x://agent/ target still succeeds under the default policy.
        let dm_req = JsonRpcRequest::new(
            "tasks/pushNotificationConfig/set",
            Some(json!({
                "id": "task-webhook-default",
                "pushNotificationConfig": { "url": agent_url(peer) }
            })),
            json!(2),
        );
        let dm_resp = session
            .inner
            .handle_push_config_set(peer, true, None, &dm_req);
        assert!(
            dm_resp.error.is_none(),
            "x0x://agent/ should succeed by default"
        );
    }

    #[tokio::test]
    async fn same_host_push_config_change_does_not_reset_backoff() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = fast_retry_config();
        config.push_policy.allow_webhook_targets = true;
        config.push_policy.allow_insecure_loopback = false;
        let session = BindingSession::start(offline_agent(&dir).await, config);
        let peer = AgentId([9; 32]);
        let _sink = session
            .create_task_stream("task-host-backoff", peer)
            .expect("task");
        let task = session
            .inner
            .tasks
            .get("task-host-backoff")
            .expect("task")
            .clone();

        let policy = &session.inner.config.push_policy;
        let cfg1 = validate_push_config(
            &peer,
            &PushNotificationConfig {
                url: "https://example.com/hook-a".to_string(),
                token: Some("tok-1".to_string()),
                authentication: None,
            },
            policy,
        )
        .expect("cfg1");
        task.set_push_config(Some(cfg1)).expect("set cfg1");
        assert!(
            task.take_push_host_changed(),
            "initial config sets host_changed"
        );

        // Changing path and token on the SAME host must NOT mark host_changed.
        let cfg2 = validate_push_config(
            &peer,
            &PushNotificationConfig {
                url: "https://EXAMPLE.COM/hook-b".to_string(),
                token: Some("tok-2".to_string()),
                authentication: None,
            },
            policy,
        )
        .expect("cfg2");
        task.set_push_config(Some(cfg2)).expect("set cfg2");
        assert!(
            !task.take_push_host_changed(),
            "same-host config edit must not reset retry backoff"
        );

        // Changing to a DIFFERENT host MUST mark host_changed.
        let cfg3 = validate_push_config(
            &peer,
            &PushNotificationConfig {
                url: "https://other.example/hook".to_string(),
                token: Some("tok-2".to_string()),
                authentication: None,
            },
            policy,
        )
        .expect("cfg3");
        task.set_push_config(Some(cfg3)).expect("set cfg3");
        assert!(
            task.take_push_host_changed(),
            "different-host config edit should reset retry backoff"
        );
    }

    #[tokio::test]
    async fn webhook_concurrency_limiter_enforces_per_peer_and_global_caps() {
        let limiter = WebhookConcurrencyLimiter::new(3, 2);
        let alice = AgentId([1; 32]);
        let bob = AgentId([2; 32]);

        let p1 = limiter.acquire(alice).await.expect("alice 1");
        let p2 = limiter.acquire(alice).await.expect("alice 2");
        // Alice is at her per-peer cap of 2; a 3rd permit must block.
        assert!(
            tokio::time::timeout(Duration::from_millis(30), limiter.acquire(alice))
                .await
                .is_err(),
            "per-peer cap must block 3rd concurrent webhook for alice"
        );
        // Bob can still take the 3rd global slot.
        let p3 = limiter.acquire(bob).await.expect("bob 1");
        // Global cap of 3 is now reached; Bob's 2nd permit must block.
        assert!(
            tokio::time::timeout(Duration::from_millis(30), limiter.acquire(bob))
                .await
                .is_err(),
            "global cap must block 4th concurrent webhook"
        );
        drop(p1);
        let _p4 = tokio::time::timeout(Duration::from_millis(100), limiter.acquire(alice))
            .await
            .expect("slot freed")
            .expect("acquire");
        drop((p2, p3));
    }

    #[tokio::test]
    async fn reused_task_id_gets_a_higher_epoch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = fast_retry_config();
        config.task_retention_after_terminal = Duration::ZERO;
        let session = BindingSession::start(offline_agent(&dir).await, config);
        let mut last = 0;
        for _ in 0..5 {
            let sink = session
                .create_task_stream("reused", AgentId([1; 32]))
                .expect("task");
            assert!(sink.shared.task.epoch > last);
            last = sink.shared.task.epoch;
            sink.finish().await.expect("finish");
        }
    }

    #[tokio::test]
    async fn streaming_requires_a_verified_sender_and_the_stream_marker() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = BindingSession::start(offline_agent(&dir).await, BindingConfig::default());
        let started = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&started);
        session.register_stream_handler("message/stream", move |_ctx, sink| {
            counter.fetch_add(1, Ordering::SeqCst);
            async move {
                let _open = sink;
                std::future::pending::<()>().await;
            }
        });
        let peer = AgentId([1; 32]);
        let request = JsonRpcRequest::new("message/stream", None, json!("c"));
        let streaming =
            BindingEnvelope::new_stream_request("c".to_string(), None, &request).expect("envelope");
        let mut unary = streaming.clone();
        unary.stream = None;
        let mut explicit_false = streaming.clone();
        explicit_false.stream = Some(false);

        for (verified, envelope) in [
            (false, streaming.clone()),
            (true, unary),
            (true, explicit_false),
        ] {
            Arc::clone(&session.inner)
                .handle_request(peer, verified, envelope)
                .await;
            assert_eq!(session.tasks_len(), 0);
            assert_eq!(session.active_server_streams_len(), 0);
        }

        Arc::clone(&session.inner)
            .handle_request(peer, true, streaming)
            .await;
        assert_eq!(session.tasks_len(), 1);
        wait_until("handler started", || started.load(Ordering::SeqCst) == 1).await;
    }

    fn stream_request(corr_id: &str, id: Value) -> BindingEnvelope {
        let request = JsonRpcRequest::new("message/stream", None, id);
        BindingEnvelope::new_stream_request(corr_id.to_string(), None, &request).expect("envelope")
    }

    async fn deliver(agent: &Agent, envelope: &BindingEnvelope) {
        let bytes = encode_envelope(envelope).expect("encode");
        agent
            .send_direct_with_config(&agent.agent_id(), bytes, DmSendConfig::default())
            .await
            .expect("send to self");
    }

    #[tokio::test]
    async fn a_cancel_that_overtakes_its_request_stops_the_stream() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = BindingSession::start(offline_agent(&dir).await, BindingConfig::default());
        let started = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&started);
        session.register_stream_handler("message/stream", move |ctx, _sink| {
            counter.fetch_add(1, Ordering::SeqCst);
            async move { ctx.subscriber_gone().await }
        });
        let (peer, other) = (AgentId([1; 32]), AgentId([2; 32]));
        session.inner.cancel_server_stream(peer, "c".to_string());

        let open = |peer| {
            Arc::clone(&session.inner).handle_request(peer, true, stream_request("c", json!("c")))
        };
        open(peer).await;
        assert_eq!(
            (session.tasks_len(), session.active_server_streams_len()),
            (0, 0)
        );
        assert_eq!(started.load(Ordering::SeqCst), 0);

        open(other).await;
        assert_eq!(
            session.active_server_streams_len(),
            1,
            "only that peer's stream"
        );
        open(peer).await;
        assert_eq!(
            session.active_server_streams_len(),
            2,
            "one cancel stops one request"
        );
    }

    #[test]
    fn early_cancels_are_bounded_per_peer_and_expire() {
        let mut cancels = EarlyCancels::default();
        let now = Instant::now();
        let key = |peer: u8, n: usize| (AgentId([peer; 32]), n.to_string());
        cancels.record(key(1, 0), now);
        for n in 0..=MAX_EARLY_CANCELS_PER_PEER {
            cancels.record(key(2, n), now);
        }
        assert_eq!(cancels.0.len(), MAX_EARLY_CANCELS_PER_PEER + 1);
        assert!(
            !cancels.take(&key(2, 0), now),
            "a peer's own oldest goes first"
        );
        assert!(cancels.take(&key(1, 0), now));

        for peer in 3..=u8::MAX {
            for n in 0..MAX_EARLY_CANCELS_PER_PEER {
                cancels.record(key(peer, n), now);
            }
        }
        assert_eq!(cancels.0.len(), MAX_EARLY_CANCELS);
        assert!(cancels.take(&key(u8::MAX, 0), now));
        assert!(!cancels.take(&key(u8::MAX, 1), now + EARLY_CANCEL_TTL));
        assert!(cancels.0.is_empty());
    }

    #[tokio::test]
    async fn oversized_stream_ids_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = BindingSession::start(offline_agent(&dir).await, BindingConfig::default());
        let peer = AgentId([1; 32]);
        let fits = "x".repeat(MAX_PEER_ID_BYTES);
        let long = "x".repeat(MAX_PEER_ID_BYTES + 1);
        let open = |corr_id: &str, id: Value| {
            session
                .inner
                .open_server_stream(peer, corr_id, &id)
                .map(drop)
                .map_err(|err| err.code)
        };
        assert_eq!(open(&fits, json!(fits)), Ok(()));
        assert_eq!(open(&long, json!("c")), Err(JSONRPC_INVALID_REQUEST));
        assert_eq!(open("c", json!(long)), Err(JSONRPC_INVALID_REQUEST));
        assert_eq!(open("c", json!([1])), Err(JSONRPC_INVALID_REQUEST));

        session.inner.cancel_server_stream(peer, long.clone());
        assert!(session
            .inner
            .early_cancels
            .lock()
            .expect("lock")
            .0
            .is_empty());
        assert!(session.create_task_stream(long, peer).is_err());
        assert!(session.create_task_stream(fits, peer).is_ok());
    }

    #[tokio::test]
    async fn a_probe_releases_only_streams_that_no_session_has_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let me = agent.agent_id();
        let server = BindingSession::start(Arc::clone(&agent), BindingConfig::default());
        let client = BindingSession::start(Arc::clone(&agent), BindingConfig::default());
        let _live_rx = register_stream(&client.inner.in_flight_streams, me, "live", 1, 0);
        let reserve = |corr_id: &str| {
            server
                .inner
                .try_reserve_stream(me, corr_id.to_string())
                .expect("reserve")
        };
        let (live, orphan) = (reserve("live"), reserve("orphan"));

        server.inner.probe_server_streams(me);
        tokio::time::timeout(Duration::from_secs(10), orphan.cancel.cancelled())
            .await
            .expect("the orphan is cancelled");
        wait_until("probe finished", || server.inner.probing.is_empty()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !live.cancel.is_cancelled(),
            "a stream that another session has open must survive"
        );
    }

    #[tokio::test]
    async fn an_event_for_an_unknown_stream_is_answered_with_a_cancel() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = offline_agent(&dir).await;
        let session = BindingSession::start(Arc::clone(&agent), BindingConfig::default());
        let orphan = session
            .inner
            .try_reserve_stream(agent.agent_id(), "orphan".to_string())
            .expect("reserve");
        deliver(&agent, &stream_env("orphan", "t", 0, json!({}))).await;
        tokio::time::timeout(Duration::from_secs(10), orphan.cancel.cancelled())
            .await
            .expect("cancelled");
    }

    #[tokio::test]
    async fn owner_activity_does_not_shorten_webhook_backoff() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = fast_retry_config();
        config.push_policy.retry_initial_backoff = Duration::from_millis(400);
        config.push_policy.retry_max_backoff = Duration::from_secs(3600);
        let session = BindingSession::start(offline_agent(&dir).await, config);
        let owner = AgentId([1; 32]);
        let sink = session.create_task_stream("t", owner).expect("task");
        let (url, mut hits) = scripted_webhook(vec![503; 8]).await;
        set_push_target(&session, "t", owner, url.clone());
        sink.emit(json!({})).await.expect("emit");

        hits.recv().await.expect("first attempt");
        hits.recv().await.expect("first retry");
        let second = Instant::now();
        let busy_owner = async {
            loop {
                let _ = session.inner.peer_activity.send(owner);
                set_push_target(&session, "t", owner, url.clone());
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            () = busy_owner => {}
            hit = hits.recv() => { hit.expect("second retry"); }
        }
        assert!(
            second.elapsed() >= Duration::from_millis(700),
            "retried after {:?}, before the doubled backoff",
            second.elapsed()
        );
    }

    #[tokio::test]
    async fn a_changed_push_config_wakes_a_waiting_worker() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = fast_retry_config();
        config.push_policy.retry_initial_backoff = Duration::from_millis(50);
        config.push_policy.retry_max_backoff = Duration::from_secs(3600);
        let session = BindingSession::start(offline_agent(&dir).await, config);
        let owner = AgentId([1; 32]);
        let (broken, mut broken_hits) = scripted_webhook(vec![503; 64]).await;
        let (fixed, mut fixed_hits) = scripted_webhook(Vec::new()).await;
        let sink = session.create_task_stream("t", owner).expect("task");
        set_push_target(&session, "t", owner, broken);
        sink.emit(json!({})).await.expect("emit");
        for _ in 0..6 {
            broken_hits.recv().await.expect("failed attempt");
        }
        // Only a change of target host resets the backoff; the scripted servers
        // both bind 127.0.0.1, so address the new one as `localhost` (a
        // different host, allowed by this test's loopback policy).
        let fixed = fixed.replacen("127.0.0.1", "localhost", 1);
        assert!(fixed.starts_with("http://localhost:"));
        set_push_target(&session, "t", owner, fixed);
        let (status, push) = tokio::time::timeout(Duration::from_secs(1), fixed_hits.recv())
            .await
            .expect("woken before the 1.6 s backoff")
            .expect("hit");
        assert_eq!((status, push.seq), (200, 0));
    }

    #[tokio::test]
    async fn deleting_the_push_config_releases_a_terminal_task() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = fast_retry_config();
        config.push_policy.retry_initial_backoff = Duration::from_millis(50);
        config.push_policy.retry_max_backoff = Duration::from_secs(3600);
        let session = BindingSession::start(offline_agent(&dir).await, config);
        let owner = AgentId([1; 32]);
        let (url, mut hits) = scripted_webhook(vec![503; 64]).await;
        let sink = session.create_task_stream("t", owner).expect("task");
        set_push_target(&session, "t", owner, url);
        sink.emit(completed()).await.expect("emit");
        for _ in 0..3 {
            hits.recv().await.expect("failed attempt");
        }
        let request = JsonRpcRequest::new(
            "tasks/pushNotificationConfig/delete",
            Some(json!({"id": "t"})),
            Value::Null,
        );
        let response = session
            .inner
            .handle_push_config_delete(owner, true, None, &request);
        assert!(response.error.is_none());
        let task = &sink.shared.task;
        assert!(task.inner.lock().expect("lock").pending_pushes.is_empty());
        wait_until("task released", || session.tasks_len() == 0).await;
    }

    #[tokio::test]
    async fn a_foreign_task_answers_like_a_missing_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = BindingSession::start(offline_agent(&dir).await, BindingConfig::default());
        let _sink = session
            .create_task_stream("t", AgentId([1; 32]))
            .expect("task");
        let request =
            JsonRpcRequest::new("tasks/resubscribe", Some(json!({"id": "t"})), Value::Null);
        let resolve = |peer| {
            session
                .inner
                .resolve_owned_task(AgentId([peer; 32]), true, None, &request)
                .map(|task| task.task_id.clone())
        };
        assert_eq!(resolve(1), Ok("t".to_string()));
        assert_eq!(resolve(2), Err(JsonRpcError::task_not_found("t")));
    }
}
