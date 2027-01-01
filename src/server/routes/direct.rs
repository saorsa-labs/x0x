//! Route handlers (`category: "direct"` in `src/api/mod.rs`).
//!
//! Extracted verbatim from `src/server/mod.rs` as part of the #125 / WS1.4
//! server decomposition. The router registrations stay in the parent module.

use super::super::state::AppState;
use super::super::{
    api_error, decode_base64_payload, forbidden, parse_agent_id_hex, parse_machine_id_hex,
};
use crate as x0x;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use x0x::contacts::{IdentityType, TrustLevel};

use super::direct_outbox::{
    is_retryable, now_unix_ms, CancelOutcome, DirectSendObligation, DirectSendOptions,
    DirectSendOutbox, DirectSendReceipt, EnqueueOutcome, LedgerReceipt, SyncSend,
    DIRECT_SEND_MAX_HORIZON_MS,
};

pub(in crate::server) const DIRECT_REQUEST_ACCEPTED_EVENT: &str = "direct.request.accepted";
pub(in crate::server) const DIRECT_REQUEST_DROPPED_EVENT: &str = "direct.request.dropped";

pub(in crate::server) fn direct_message_send_config() -> x0x::dm::DmSendConfig {
    // Generic daemon/UI DMs should only return success after the inbox path
    // observes the recipient ACK. Callers that intentionally want
    // fire-and-forget gossip can pass `require_gossip_ack: false`.
    //
    // The raw-QUIC fallback (taken whenever the recipient's gossip-inbox
    // capability advert has not converged yet — always the case in the first
    // seconds after boot) must use ant-quic's receive-pipeline ACK. A
    // fire-and-forget raw send into a connection that is being superseded
    // reports Ok while the bytes are lost, the retry machinery never fires,
    // and the recipient's app never sees the message (the dogfood
    // group_join / hop-DM 25s-timeout black hole).
    x0x::dm::DmSendConfig {
        timeout_per_attempt: Duration::from_secs(8),
        prefer_raw_quic_if_connected: true,
        // #2187: the product path keeps its pre-#2187 dial for the preferred
        // raw attempt, bounded by the receive-ACK timeout below.
        dial_for_raw_quic: true,
        raw_quic_receive_ack_timeout: Some(x0x::dm::DEFAULT_RAW_QUIC_RECEIVE_ACK_TIMEOUT),
        ..x0x::dm::DmSendConfig::default()
    }
}

/// Raw-QUIC-only send config for TreeKEM catch-up requests.
///
/// Any raw-QUIC error is terminal before the gossip-inbox / DM-bus stage so
/// catch-up polling never falls back to `x0x/dm/v1/bus`.
pub(in crate::server) fn treekem_catchup_send_config() -> x0x::dm::DmSendConfig {
    x0x::dm::DmSendConfig {
        stop_fallback_on_raw_error: true,
        ..direct_message_send_config()
    }
}

/// POST /agents/connect request body.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct ConnectAgentRequest {
    /// Agent ID as 64-character hex string.
    agent_id: String,
    /// Optional bounded reactive wait window (seconds) for the target agent
    /// to be discovered and become reachable before returning. Values above
    /// 300 are clamped to 300; 0 is the same as no field.
    #[serde(default)]
    wait_secs: Option<u64>,
}

/// POST /machines/connect request body.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct ConnectMachineRequest {
    /// Machine ID as 64-character hex string.
    machine_id: String,
}

/// POST /direct/send request body.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct DirectSendRequest {
    /// Target agent ID as 64-character hex string.
    pub(in crate::server) agent_id: String,
    /// Base64-encoded payload.
    pub(in crate::server) payload: String,
    /// Prefer the raw-QUIC path when a live direct connection exists.
    ///
    /// Ignored by a durable send: raw QUIC yields a transport receipt, which
    /// can never certify the recipient's durable commit (see
    /// `require_durable_app_ack`).
    #[serde(default)]
    pub(in crate::server) prefer_raw_quic_if_connected: Option<bool>,
    /// Optional raw-QUIC receive-pipeline ACK timeout for the message itself.
    #[serde(default)]
    pub(in crate::server) raw_quic_receive_ack_ms: Option<u64>,
    /// If true, do not fall back to gossip-inbox after a preferred raw-QUIC
    /// failure.
    #[serde(default)]
    pub(in crate::server) stop_fallback_on_raw_error: bool,
    /// If true, require gossip-inbox delivery and reject recipients without a
    /// gossip DM capability.
    #[serde(default)]
    pub(in crate::server) require_gossip: bool,
    /// **Removed** (ADR 0030 §4). Setting this field in any form is a 400.
    ///
    /// Typed as a raw value rather than `Option<bool>` deliberately: the
    /// contract is "this field is gone", so `"require_gossip_ack": "maybe"`
    /// must answer the same documented 400 as `false` does, not an opaque
    /// deserialization rejection from the JSON extractor.
    #[serde(default)]
    pub(in crate::server) require_gossip_ack: Option<serde_json::Value>,
    /// Optional opt-in: after the DM path accepts the message, probe the
    /// recipient's ant-quic receive pipeline for liveness with this timeout.
    /// This does not force the message itself onto raw-QUIC receive-ACK.
    #[serde(default)]
    pub(in crate::server) require_ack_ms: Option<u64>,
    /// ADR 0030 §4 opt-out. This product surface is durable-by-default:
    /// omitting the field selects `true`, so `ok: true` means the recipient
    /// durably committed the message and completed local dispatch. Pass
    /// `false` for v1 semantics (`ok: true` means "accepted for delivery"),
    /// which is what a caller does when reaching a peer that has not upgraded
    /// matters more than the stronger receipt.
    #[serde(default)]
    pub(in crate::server) require_durable_app_ack: Option<bool>,
    /// Caller-supplied idempotency key for this logical send (ADR 0030 §4).
    ///
    /// 1–128 chars of `[a-z0-9]`, `-`, `_`, `.`, `:`. Resending the same token
    /// to the same recipient is *the same request*: the recipient re-ACKs the
    /// original commit instead of storing a second copy. Reusing it for
    /// different bytes is a 409 `idempotency_conflict`.
    #[serde(default)]
    pub(in crate::server) logical_id: Option<String>,
    /// #1109: deliver durably until this unix-ms deadline. When set, the
    /// route stores the send and answers 202 `outcome: "queued"`; a worker
    /// sends it (and holds a cold recipient) until the recipient's durable
    /// ACK, an error a retry cannot repair, or the deadline. Requires
    /// durable semantics and a `logical_id`; at most 24 h ahead.
    #[serde(default)]
    pub(in crate::server) deliver_until_ms: Option<u64>,
    /// #2378: per-attempt ACK timeout for this send only, clamped to
    /// 2000..=20000 ms. Not `require_ack_ms`, which is the post-send
    /// liveness probe. Refused with `deliver_until_ms`: the queued worker
    /// owns its attempt budget.
    #[serde(default)]
    pub(in crate::server) ack_timeout_ms: Option<u64>,
    /// Durable sends (`require_durable_app_ack` true/omitted) without
    /// `deliver_until_ms` default to [`DIRECT_SEND_MAX_HORIZON_MS`] (24 h):
    /// when the synchronous send fails with any error accepted by
    /// `direct_outbox::is_retryable`, the daemon queues it under the same
    /// `logical_id` and answers 202 `outcome: "queued"`. Pass `0` to opt out
    /// (preserving the synchronous error), or a positive ms value (clamped to
    /// 24 h) to override the horizon. Non-durable sends and internal protocol
    /// payloads stay unqueued unless explicitly opted in (and explicit non-zero
    /// values are refused with `require_durable_app_ack: false` or
    /// `deliver_until_ms`).
    #[serde(default)]
    pub(in crate::server) queue_on_ack_timeout_ms: Option<u64>,
    /// #2469: optional target rider sub-agent ID (64-hex). When set, wraps
    /// the payload in `application/x0x-owner-rider-dm+json` v1 carrying the
    /// daemon's user-signed `AgentCertificate`.
    #[serde(default)]
    pub(in crate::server) target_sub_agent_id: Option<String>,
}

/// A request the route refuses before any send is attempted, carrying the
/// exact wire contract (`error` code + `detail`) the caller sees.
#[derive(Debug)]
struct DirectSendRequestRejection {
    status: StatusCode,
    code: &'static str,
    detail: String,
}

impl DirectSendRequestRejection {
    fn into_response(self) -> (StatusCode, Json<serde_json::Value>) {
        (
            self.status,
            Json(serde_json::json!({
                "ok": false,
                "error": self.code,
                "detail": self.detail,
            })),
        )
    }
}

/// The request options that shape the send config. A queued send (#1109)
/// stores them, so its worker builds the config this route would build.
fn direct_send_options(req: &DirectSendRequest) -> DirectSendOptions {
    DirectSendOptions {
        prefer_raw_quic_if_connected: req.prefer_raw_quic_if_connected,
        raw_quic_receive_ack_ms: req.raw_quic_receive_ack_ms,
        stop_fallback_on_raw_error: req.stop_fallback_on_raw_error,
        require_gossip: req.require_gossip,
        rider_dm: None,
    }
}

/// The `/direct/send` config for `options`, before any `logical_id`.
pub(super) fn send_config_from_options(
    options: &DirectSendOptions,
    require_durable_app_ack: bool,
) -> x0x::dm::DmSendConfig {
    let mut config = direct_message_send_config();
    if options.rider_dm.is_some() {
        config.prefer_raw_quic_if_connected = false;
        config.dial_for_raw_quic = false;
    }
    if let Some(prefer_raw_quic_if_connected) = options.prefer_raw_quic_if_connected {
        config.prefer_raw_quic_if_connected = prefer_raw_quic_if_connected;
    }
    config.stop_fallback_on_raw_error = options.stop_fallback_on_raw_error;
    config.require_gossip = options.require_gossip;
    config.require_durable_app_ack = require_durable_app_ack;
    if let Some(raw_ack_ms) = options.raw_quic_receive_ack_ms {
        config.raw_quic_receive_ack_timeout = Some(std::time::Duration::from_millis(
            raw_ack_ms.clamp(100, 30_000),
        ));
    }
    config
}

/// #1109: check `deliver_until_ms` against the validated config. Returns
/// the deadline and the request id derived from `logical_id`; `Ok(None)`
/// when the field is absent (the synchronous send runs as before).
fn deliver_until_for_request(
    req: &DirectSendRequest,
    config: &x0x::dm::DmSendConfig,
    now_ms: u64,
) -> Result<Option<(u64, [u8; 16])>, DirectSendRequestRejection> {
    let Some(deliver_until_ms) = req.deliver_until_ms else {
        return Ok(None);
    };
    let refuse = |code: &'static str, detail: String| DirectSendRequestRejection {
        status: StatusCode::BAD_REQUEST,
        code,
        detail,
    };
    if !config.require_durable_app_ack {
        return Err(refuse(
            "deliver_until_requires_durable",
            "deliver_until_ms needs durable delivery; remove require_durable_app_ack: false"
                .to_string(),
        ));
    }
    // `logical_request_id` is set exactly when a valid `logical_id` was given.
    let Some(request_id) = config.logical_request_id else {
        return Err(refuse(
            "deliver_until_requires_logical_id",
            "deliver_until_ms needs a logical_id: it is the key of the queued send \
             and of GET /direct/receipts/{logical_id}"
                .to_string(),
        ));
    };
    if deliver_until_ms <= now_ms {
        return Err(refuse(
            "deliver_until_passed",
            format!("deliver_until_ms {deliver_until_ms} is not after now ({now_ms})"),
        ));
    }
    if deliver_until_ms - now_ms > DIRECT_SEND_MAX_HORIZON_MS {
        return Err(refuse(
            "deliver_until_too_far",
            format!(
                "deliver_until_ms is more than {DIRECT_SEND_MAX_HORIZON_MS} ms (24 h) after now"
            ),
        ));
    }
    Ok(Some((deliver_until_ms, request_id)))
}

/// #1109: the obligation a validated queued send stores. `deadline` is
/// `(deliver_until_ms, request_id)` from [`deliver_until_for_request`].
pub(in crate::server::routes) fn queued_obligation(
    logical_id: &str,
    options: DirectSendOptions,
    recipient: x0x::identity::AgentId,
    payload: Vec<u8>,
    (deliver_until_ms, request_id): (u64, [u8; 16]),
    now_ms: u64,
) -> DirectSendObligation {
    DirectSendObligation {
        recipient: hex::encode(recipient.as_bytes()),
        logical_id: logical_id.to_string(),
        request_id: hex::encode(request_id),
        payload,
        deliver_until_ms,
        first_seen_ms: now_ms,
        retry_count: 0,
        next_retry_at_ms: 0,
        last_error: None,
        options,
    }
}

fn logical_id_conflict(logical_id: &str) -> DirectSendRequestRejection {
    DirectSendRequestRejection {
        status: StatusCode::CONFLICT,
        code: "idempotency_conflict",
        detail: format!(
            "logical_id {logical_id} is already queued or delivered to this \
             recipient with different bytes"
        ),
    }
}

/// #1109: store `obligation` and answer 202 `outcome: "queued"` (or the
/// same 202 for a repeat of a held send). `ledger` is what the DM receipt
/// ledger knows about its request id.
async fn queue_direct_send(
    outbox: &DirectSendOutbox,
    obligation: DirectSendObligation,
    ledger: LedgerReceipt,
) -> (StatusCode, Json<serde_json::Value>) {
    if obligation.payload.len() > x0x::dm::MAX_PAYLOAD_BYTES {
        return payload_too_large_response(&x0x::dm::DmError::PayloadTooLarge {
            len: obligation.payload.len(),
            max: x0x::dm::MAX_PAYLOAD_BYTES,
            limit: x0x::dm::DmPayloadLimit::LocalGossip,
        });
    }
    let body = serde_json::json!({
        "ok": true,
        "outcome": "queued",
        "logical_id": obligation.logical_id,
        "agent_id": obligation.recipient,
        "request_id": obligation.request_id,
        "deliver_until_ms": obligation.deliver_until_ms,
    });
    let logical_id = obligation.logical_id.clone();
    let rejection = |status, code, detail| DirectSendRequestRejection {
        status,
        code,
        detail,
    };
    let held_until = match outbox.enqueue(obligation, ledger).await {
        EnqueueOutcome::Queued => None,
        EnqueueOutcome::AlreadyQueued { deliver_until_ms } => Some(deliver_until_ms),
        EnqueueOutcome::Conflict => {
            return logical_id_conflict(&logical_id).into_response();
        }
        EnqueueOutcome::Full => {
            return rejection(
                StatusCode::TOO_MANY_REQUESTS,
                "outbox_full",
                "the durable send outbox is full for this recipient or daemon; retry later"
                    .to_string(),
            )
            .into_response();
        }
        EnqueueOutcome::RiderQuota => {
            return rejection(
                StatusCode::TOO_MANY_REQUESTS,
                "rider_outbox_quota",
                "this rider's share of the durable send outbox is full; wait for a queued send \
                 to end (`direct_send.*` on /rider/events)"
                    .to_string(),
            )
            .into_response();
        }
        EnqueueOutcome::WriteFailed(detail) => {
            return rejection(
                StatusCode::INTERNAL_SERVER_ERROR,
                "outbox_write_failed",
                detail,
            )
            .into_response();
        }
        EnqueueOutcome::InFlight => {
            return rejection(
                StatusCode::CONFLICT,
                "send_in_flight",
                format!(
                    "an attempt for logical_id {logical_id} to this recipient is in flight; \
                     retry after it ends"
                ),
            )
            .into_response();
        }
    };
    let mut body = body;
    if let Some(held_until) = held_until {
        body["deliver_until_ms"] = serde_json::json!(held_until);
    }
    (StatusCode::ACCEPTED, Json(body))
}

fn payload_too_large_response(error: &x0x::dm::DmError) -> (StatusCode, Json<serde_json::Value>) {
    let (status, code) = dm_error_status_code(error);
    (status, Json(dm_error_body(code, error)))
}

/// #2454: [`queue_direct_send`] with the send's history row. The `pending`
/// row is committed before the obligation is stored, so the worker cannot
/// settle the send before its row exists; a row this call created for a
/// send the queue refused is removed. A rider DM whose `logical_id` already
/// has a row for another message is refused with `idempotency_conflict`.
pub(in crate::server::routes) async fn queue_direct_send_with_history(
    agent: &x0x::Agent,
    outbox: &DirectSendOutbox,
    recipient: x0x::identity::AgentId,
    request_id: [u8; 16],
    mut obligation: DirectSendObligation,
    ledger: LedgerReceipt,
) -> (StatusCode, Json<serde_json::Value>) {
    // A repeat of a held send is answered by the outbox, even when the advert
    // that admitted it has expired.
    if outbox
        .held_obligation(&recipient, &request_id)
        .await
        .is_none()
    {
        if let Err(error) = agent.check_gossip_dm_payload(&recipient, &obligation.payload, None) {
            return payload_too_large_response(&error);
        }
    }
    let created_row = agent
        .record_queued_dm(&recipient, &obligation.payload, request_id)
        .await;
    if created_row.is_none() {
        obligation.payload = match agent
            .recorded_rider_dm_payload(&recipient, obligation.payload, request_id)
            .await
        {
            Ok(payload) => payload,
            Err(_) => return logical_id_conflict(&obligation.logical_id).into_response(),
        };
    }
    let response = queue_direct_send(outbox, obligation, ledger).await;
    if let Some(msg_id) = created_row.filter(|_| response.0 != StatusCode::ACCEPTED) {
        agent.remove_queued_dm(msg_id);
    }
    response
}

fn direct_send_config_for_request(
    req: &DirectSendRequest,
    self_agent_id: x0x::identity::AgentId,
    recipient: x0x::identity::AgentId,
) -> Result<x0x::dm::DmSendConfig, DirectSendRequestRejection> {
    // ADR 0030 §4: `require_gossip_ack` is removed from the product surface,
    // and removal is announced, not silent. Accepting it as a no-op would let
    // a caller keep believing it selected fire-and-forget while every send
    // blocked on an ACK — the exact silent-degradation class ADR 0025 forbids.
    if req.require_gossip_ack.is_some() {
        return Err(DirectSendRequestRejection {
            status: StatusCode::BAD_REQUEST,
            code: "require_gossip_ack_removed",
            detail: "require_gossip_ack was removed in ADR 0030 §4; use \
                     require_durable_app_ack to choose receipt semantics"
                .to_string(),
        });
    }

    // ADR 0030 §4 product tier: durable unless the caller opts out.
    let mut config = send_config_from_options(
        &direct_send_options(req),
        req.require_durable_app_ack.unwrap_or(true),
    );
    if let Some(ack_timeout_ms) = req.ack_timeout_ms {
        if req.deliver_until_ms.is_some() {
            return Err(DirectSendRequestRejection {
                status: StatusCode::BAD_REQUEST,
                code: "ack_timeout_with_deliver_until",
                detail: "ack_timeout_ms applies to a synchronous send; a queued send \
                         (deliver_until_ms) uses the worker's attempt budget"
                    .to_string(),
            });
        }
        config.timeout_per_attempt = x0x::dm::direct_send_ack_timeout(ack_timeout_ms);
    }
    if explicit_queue_on_ack_timeout_horizon_ms(req).is_some() {
        if !config.require_durable_app_ack {
            return Err(DirectSendRequestRejection {
                status: StatusCode::BAD_REQUEST,
                code: "queue_on_ack_timeout_requires_durable_ack",
                detail: "queue_on_ack_timeout_ms needs durable delivery; remove \
                         require_durable_app_ack: false or drop queue_on_ack_timeout_ms"
                    .to_string(),
            });
        }
        if req.deliver_until_ms.is_some() {
            return Err(DirectSendRequestRejection {
                status: StatusCode::BAD_REQUEST,
                code: "queue_on_ack_timeout_with_deliver_until",
                detail: "deliver_until_ms already queues the send; drop \
                         queue_on_ack_timeout_ms"
                    .to_string(),
            });
        }
    }
    if let Some(raw_logical_id) = &req.logical_id {
        let logical_id = x0x::dm::DmLogicalId::parse(raw_logical_id).map_err(|detail| {
            DirectSendRequestRejection {
                status: StatusCode::BAD_REQUEST,
                code: "invalid_logical_id",
                detail,
            }
        })?;
        // `logical_id` only means something under durable semantics: the
        // recipient's binding and durable-history checks are what recognise a
        // retry and answer `idempotency_conflict`. A v1 send carries the
        // derived id on the wire but nothing on the receiver consults it, so
        // accepting the combination would hand back an idempotency guarantee
        // that does not exist. Refuse instead of documenting a silent no-op —
        // a caller who asked for at-least-once retry identity and got
        // fire-and-forget has no way to notice.
        if !config.require_durable_app_ack {
            return Err(DirectSendRequestRejection {
                status: StatusCode::BAD_REQUEST,
                code: "logical_id_requires_durable_ack",
                detail: "logical_id has no effect without durable delivery; \
                         remove require_durable_app_ack: false or drop logical_id"
                    .to_string(),
            });
        }
        config.logical_request_id = Some(logical_id.request_id(self_agent_id, recipient));
    }
    Ok(config)
}

/// #2378: the logical id a validated send runs under. A durable send
/// without one gets `auto:<uuid-v4>`, and `config` takes the request id
/// derived from it, so its 504 names a key for
/// `GET /direct/receipts/{logical_id}`. A non-durable send stays without one.
fn effective_logical_id(
    req: &DirectSendRequest,
    config: &mut x0x::dm::DmSendConfig,
    self_agent_id: x0x::identity::AgentId,
    recipient: x0x::identity::AgentId,
) -> Option<String> {
    if req.logical_id.is_some() || !config.require_durable_app_ack {
        return req.logical_id.clone();
    }
    let generated = format!("auto:{}", uuid::Uuid::new_v4());
    let logical_id = match x0x::dm::DmLogicalId::parse(&generated) {
        Ok(id) => id,
        Err(err) => {
            tracing::warn!(%generated, %err, "auto-generated logical_id failed validation");
            return None;
        }
    };
    config.logical_request_id = Some(logical_id.request_id(self_agent_id, recipient));
    Some(generated)
}

/// #2378: the ACK window `config` gives the gossip-inbox path: every
/// attempt's timeout plus the backoff between attempts (24 s by default).
fn configured_ack_window_ms(config: &x0x::dm::DmSendConfig) -> u64 {
    u64::try_from(config.ack_window().as_millis()).unwrap_or(u64::MAX)
}

/// Explicit positive queue horizon requested via `queue_on_ack_timeout_ms`,
/// clamped to [`DIRECT_SEND_MAX_HORIZON_MS`]; `None` when absent or 0.
///
/// Validation uses this instead of the implicit default so `require_durable_app_ack: false`
/// and `deliver_until_ms` requests without an explicit non-zero override stay valid.
fn explicit_queue_on_ack_timeout_horizon_ms(req: &DirectSendRequest) -> Option<u64> {
    req.queue_on_ack_timeout_ms
        .filter(|ms| *ms > 0)
        .map(|ms| ms.min(DIRECT_SEND_MAX_HORIZON_MS))
}

/// Internal protocol frames (exec frames and daemon control/plumbing families
/// classified by `classify_dm_content`) carry their own retry or time bounds and
/// must not be silently deferred up to 24 h by default queueing.
fn is_internal_protocol_payload(payload: &[u8]) -> bool {
    payload.starts_with(x0x::exec::EXEC_DM_PREFIX)
        || x0x::history::classify::classify_dm_content(payload).is_protocol
}

/// Effective queue horizon after a retryable synchronous failure:
/// - non-durable sends and `deliver_until_ms` sends never auto-queue here;
/// - explicit `0` opts out;
/// - explicit positive values override (clamped to 24 h);
/// - omitted defaults to 24 h (`DIRECT_SEND_MAX_HORIZON_MS`) for user DMs and
///   `None` for internal protocol frames.
fn effective_queue_on_ack_timeout_horizon_ms(
    req: &DirectSendRequest,
    durable: bool,
    is_internal_protocol: bool,
) -> Option<u64> {
    if !durable || req.deliver_until_ms.is_some() {
        return None;
    }
    match req.queue_on_ack_timeout_ms {
        Some(0) => None,
        Some(ms) => Some(ms.min(DIRECT_SEND_MAX_HORIZON_MS)),
        None => (!is_internal_protocol).then_some(DIRECT_SEND_MAX_HORIZON_MS),
    }
}

/// #2378: what a queued-on-failure send keeps to enqueue itself after a
/// retryable failure.
pub(in crate::server::routes) struct QueueOnAckTimeout {
    pub(in crate::server::routes) horizon_ms: u64,
    pub(in crate::server::routes) payload: Vec<u8>,
    pub(in crate::server::routes) options: DirectSendOptions,
    pub(in crate::server::routes) makes_contact: bool,
}

/// #2378: queue a durable send that failed with a retryable error under the
/// same `logical_id` and request id, and answer 202 `outcome: "queued"` with
/// `queued_after` (`"ack_timeout"` plus any present timeout stage timers, or
/// the route's error code for other retryable errors). `None` keeps the
/// original error response: queueing was disabled/inapplicable, `e` is not
/// retryable, or the outbox refused.
pub(in crate::server::routes) async fn queue_after_ack_timeout(
    state: &AppState,
    e: &x0x::dm::DmError,
    queue: Option<QueueOnAckTimeout>,
    logical_id: Option<&str>,
    request_id: Option<[u8; 16]>,
    recipient: x0x::identity::AgentId,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let (Some(queue), Some(logical_id), Some(request_id)) = (queue, logical_id, request_id) else {
        return None;
    };
    // Only the worker retries an oversized payload; the caller gets the 413.
    if !is_retryable(e) || matches!(e, x0x::dm::DmError::PayloadTooLarge { .. }) {
        return None;
    }
    let now_ms = now_unix_ms();
    let mut obligation = queued_obligation(
        logical_id,
        queue.options,
        recipient,
        queue.payload,
        (now_ms.saturating_add(queue.horizon_ms), request_id),
        now_ms,
    );
    let ledger = LedgerReceipt::of(&state.agent.dm_inflight_acks(), &request_id);
    let mut history_row = state
        .agent
        .record_requeued_dm(&recipient, &obligation.payload, request_id)
        .await;
    if history_row.is_none() {
        let recorded = state
            .agent
            .recorded_rider_dm_payload(&recipient, obligation.payload.clone(), request_id)
            .await
            .ok()?;
        if recorded != obligation.payload {
            obligation.payload = recorded;
            history_row = state
                .agent
                .record_requeued_dm(&recipient, &obligation.payload, request_id)
                .await;
        }
    }
    let (status, Json(mut body)) =
        queue_direct_send(&state.direct_send_outbox, obligation, ledger).await;
    if status != StatusCode::ACCEPTED {
        if let Some((msg_id, created)) = history_row {
            let is_in_flight = body.get("error").and_then(|v| v.as_str()) == Some("send_in_flight");
            if created {
                state.agent.remove_queued_dm(msg_id);
            } else if !is_in_flight {
                // `mirror_dm_delivery_for_row` targets `msg_id` (bound to
                // `request_id` + payload), so an `idempotency_conflict` rollback
                // settles only this conflicting send's row without corrupting the
                // earlier send's row. Only `send_in_flight` skips rollback because
                // the live attempt owns this exact `(request_id, payload)` row.
                let fallback_state = if matches!(e, x0x::dm::DmError::Timeout { .. }) {
                    x0x::history::DmDeliveryState::AckUnknown
                } else {
                    x0x::history::DmDeliveryState::Failed
                };
                state
                    .agent
                    .mirror_dm_delivery_for_row(request_id, msg_id, fallback_state);
            }
        }
        tracing::warn!(
            logical_id,
            status = status.as_u16(),
            "queue_on_ack_timeout_ms: the outbox refused the failed send; keeping error response"
        );
        return None;
    }
    let (_, err_kind) = dm_error_status_code(e);
    if queue.makes_contact && err_kind != "recipient_key_unavailable" {
        super::contacts::note_dm_interaction(state, recipient).await;
    }
    state.agent.wake_online_reconnector();
    if matches!(e, x0x::dm::DmError::Timeout { .. }) {
        body["queued_after"] = serde_json::json!("ack_timeout");
        let timeout_body = dm_error_body(err_kind, e);
        for key in [
            "reason",
            "strict_gate_ms",
            "publish_ms",
            "ack_wait_ms",
            "elapsed_ms",
            "budget_stage",
        ] {
            if let Some(value) = timeout_body.get(key) {
                body[key] = value.clone();
            }
        }
    } else {
        body["queued_after"] = serde_json::json!(err_kind);
    }
    Some((status, Json(body)))
}

/// One bounded connect attempt. `Err` is the per-attempt timeout.
type ConnectAttempt =
    Result<x0x::error::Result<x0x::connectivity::ConnectOutcome>, tokio::time::error::Elapsed>;

/// What a connect to an agent works from: its cached dial inputs, and whether
/// its machine is already connected.
///
/// Two inputs come from the machine cache. Announcement ingest copies a
/// machine's addresses to the bootstrap cache, and a peer-authenticated dial
/// adds those to the agent's own. The dial also seeds the addresses of the
/// `reachable_via` coordinators. It takes NAT hints from the agent entry only,
/// so the machine's copies are not part of the route.
#[derive(Debug, PartialEq, Eq)]
struct ConnectRoute {
    /// The agent entry or its machine entry is within the TTL.
    live: bool,
    machine_id: x0x::identity::MachineId,
    addresses: std::collections::BTreeSet<std::net::SocketAddr>,
    can_receive_direct: Option<bool>,
    nat_type: Option<String>,
    reachable_via: std::collections::BTreeSet<[u8; 32]>,
    relay_candidates: std::collections::BTreeSet<[u8; 32]>,
    machine_addresses: std::collections::BTreeSet<std::net::SocketAddr>,
    /// Each `reachable_via` coordinator in the machine cache.
    coordinators:
        std::collections::BTreeMap<[u8; 32], std::collections::BTreeSet<std::net::SocketAddr>>,
    connected: bool,
}

impl ConnectRoute {
    async fn read(agent: &x0x::Agent, agent_id: &x0x::identity::AgentId) -> Option<Self> {
        let cutoff = (now_unix_ms() / 1_000).saturating_sub(agent.identity_ttl_secs());
        let mut route = {
            let cache = agent.identity_discovery_cache();
            let guard = cache.read().await;
            let entry = guard.get(agent_id)?;
            Self {
                live: x0x::discovery_record_is_live(entry.announced_at, entry.last_seen, cutoff),
                machine_id: entry.machine_id,
                addresses: entry.addresses.iter().copied().collect(),
                can_receive_direct: entry.can_receive_direct,
                nat_type: entry.nat_type.clone(),
                reachable_via: entry.reachable_via.iter().map(|id| id.0).collect(),
                relay_candidates: entry.relay_candidates.iter().map(|id| id.0).collect(),
                machine_addresses: std::collections::BTreeSet::new(),
                coordinators: std::collections::BTreeMap::new(),
                connected: false,
            }
        };
        {
            let cache = agent.machine_discovery_cache();
            let guard = cache.read().await;
            if let Some(machine) = guard.get(&route.machine_id) {
                route.live |=
                    x0x::discovery_record_is_live(machine.announced_at, machine.last_seen, cutoff);
                route.machine_addresses = machine.addresses.iter().copied().collect();
            }
            route.coordinators = route
                .reachable_via
                .iter()
                .filter_map(|id| guard.get(&x0x::identity::MachineId(*id)))
                .map(|machine| {
                    let addresses = machine.addresses.iter().copied().collect();
                    (machine.machine_id.0, addresses)
                })
                .collect();
        }
        if let Some(network) = agent.network() {
            route.connected = network
                .is_connected(&ant_quic::PeerId(route.machine_id.0))
                .await;
        }
        Some(route)
    }

    fn is_usable(&self) -> bool {
        self.connected
            || (self.live && (!self.addresses.is_empty() || self.machine_id.0 != [0u8; 32]))
    }
}

/// Runs `attempt` until it reaches the agent, or until no discovery that
/// changes the route to `agent_id` arrives before `deadline`. Without a
/// deadline it runs once.
///
/// Each attempt has a 60-second limit, because an agent can have several
/// unreachable addresses with a 30-second QUIC timeout each. An attempt that
/// starts just before `deadline` can therefore end after it.
pub(in crate::server) async fn connect_with_discovery_retry<F, Fut>(
    agent: &x0x::Agent,
    agent_id: x0x::identity::AgentId,
    deadline: Option<tokio::time::Instant>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    mut attempt: F,
) -> ConnectAttempt
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = x0x::error::Result<x0x::connectivity::ConnectOutcome>>,
{
    loop {
        // Subscribe, then read the route, then dial: a change after the read is
        // both an event and a difference from `tried`.
        let discovery_rx = deadline.map(|_| agent.subscribe_discovery_events());
        let tried = match deadline {
            Some(_) => ConnectRoute::read(agent, &agent_id).await,
            None => None,
        };
        let result = tokio::time::timeout(Duration::from_secs(60), attempt()).await;
        let retryable = matches!(
            &result,
            Err(_)
                | Ok(Ok(x0x::connectivity::ConnectOutcome::NotFound
                    | x0x::connectivity::ConnectOutcome::Unreachable))
        );
        let (true, Some(deadline), Some(discovery_rx)) = (retryable, deadline, discovery_rx) else {
            return result;
        };
        let fresh = tokio::select! {
            biased;
            _ = shutdown_rx.wait_for(|stop| *stop) => false,
            () = tokio::time::sleep_until(deadline) => false,
            fresh = fresh_discovery(agent, agent_id, tried.as_ref(), discovery_rx) => fresh,
        };
        if !fresh {
            return result;
        }
    }
}

/// Resolves `true` when `agent_id` has a usable route that differs from
/// `tried`, the route of the failed attempt, and `false` when the event channel
/// closes.
///
/// Events only prompt a fresh look at the cache. A heartbeat or replay that
/// changes nothing the dial uses therefore starts no new attempt, and after a
/// lag the cache still shows a change whose event was dropped.
async fn fresh_discovery(
    agent: &x0x::Agent,
    agent_id: x0x::identity::AgentId,
    tried: Option<&ConnectRoute>,
    mut rx: tokio::sync::broadcast::Receiver<x0x::DiscoveryCacheEvent>,
) -> bool {
    use tokio::sync::broadcast::error::RecvError;
    loop {
        let relevant = match rx.recv().await {
            Ok(x0x::DiscoveryCacheEvent::AgentUpserted(entry)) => entry.agent_id == agent_id,
            Ok(x0x::DiscoveryCacheEvent::MachineUpserted(machine)) => {
                machine.agent_ids.contains(&agent_id)
                    || tried.is_some_and(|route| {
                        route.machine_id == machine.machine_id
                            || route.reachable_via.contains(&machine.machine_id.0)
                    })
            }
            Ok(_) => false,
            Err(RecvError::Lagged(_)) => true,
            Err(RecvError::Closed) => return false,
        };
        if !relevant {
            continue;
        }
        let current = ConnectRoute::read(agent, &agent_id).await;
        if current.as_ref().is_some_and(ConnectRoute::is_usable) && current.as_ref() != tried {
            return true;
        }
    }
}

/// Waits up to `budget` for `agent_id` to be discovered. `Some` is the final
/// outcome of a request that must not dial: nothing was found, the deadline
/// passed, or the daemon is stopping.
///
/// A lookup error (for example, no gossip runtime) does not end the request
/// early, because the agent can still be cached or reachable by evidence.
pub(in crate::server) async fn wait_for_dial_target(
    agent: &x0x::Agent,
    agent_id: x0x::identity::AgentId,
    budget: Duration,
    deadline: tokio::time::Instant,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Option<x0x::connectivity::ConnectOutcome> {
    use x0x::connectivity::ConnectOutcome;
    let lookup = tokio::select! {
        biased;
        _ = shutdown_rx.wait_for(|stop| *stop) => None,
        found = agent.find_agent_with_timeout(agent_id, budget) => Some(found),
    };
    match lookup {
        Some(Ok(None)) => Some(ConnectOutcome::NotFound),
        Some(_) if tokio::time::Instant::now() < deadline => None,
        _ => {
            let cache = agent.identity_discovery_cache();
            let known = cache.read().await.contains_key(&agent_id);
            Some(if known {
                ConnectOutcome::Unreachable
            } else {
                ConnectOutcome::NotFound
            })
        }
    }
}

/// POST /agents/connect — connect to a discovered agent.
pub(in crate::server) async fn connect_agent(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ConnectAgentRequest>,
) -> impl IntoResponse {
    let agent_id = match parse_agent_id_hex(&req.agent_id) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    let wait_budget = req.wait_secs.filter(|&s| s > 0).map(|secs| {
        std::time::Duration::from_secs(secs.min(super::discovery::MAX_DISCOVERY_WAIT_SECS))
    });
    let wait_deadline = wait_budget.map(|d| tokio::time::Instant::now() + d);

    let shutdown_rx = state.shutdown_notify.subscribe();
    let ended_before_dial = match (wait_budget, wait_deadline) {
        (Some(budget), Some(deadline)) => {
            wait_for_dial_target(
                &state.agent,
                agent_id,
                budget,
                deadline,
                shutdown_rx.clone(),
            )
            .await
        }
        _ => None,
    };
    let connect_result = match ended_before_dial {
        Some(outcome) => Ok(Ok(outcome)),
        None => {
            connect_with_discovery_retry(&state.agent, agent_id, wait_deadline, shutdown_rx, || {
                state.agent.connect_to_agent(&agent_id)
            })
            .await
        }
    };

    match connect_result {
        Ok(Ok(outcome)) => {
            let (outcome_str, addr) = match outcome {
                x0x::connectivity::ConnectOutcome::Direct(a) => ("Direct", Some(a.to_string())),
                x0x::connectivity::ConnectOutcome::Coordinated(a) => {
                    ("Coordinated", Some(a.to_string()))
                }
                x0x::connectivity::ConnectOutcome::AlreadyConnected => ("AlreadyConnected", None),
                x0x::connectivity::ConnectOutcome::Unreachable => ("Unreachable", None),
                x0x::connectivity::ConnectOutcome::NotFound => ("NotFound", None),
            };
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "outcome": outcome_str,
                    "addr": addr
                })),
            )
        }
        Ok(Err(e)) => {
            tracing::error!("connect_agent failed: {e}");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "connection failed")
        }
        Err(_elapsed) => {
            tracing::warn!(
                "connect_agent timed out after 60s for agent {}",
                req.agent_id
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "outcome": "Unreachable",
                    "addr": null
                })),
            )
        }
    }
}

/// POST /machines/connect — connect to a discovered machine.
pub(in crate::server) async fn connect_machine(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ConnectMachineRequest>,
) -> impl IntoResponse {
    let machine_id = match parse_machine_id_hex(&req.machine_id) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    let connect_result = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        state.agent.connect_to_machine(&machine_id),
    )
    .await;

    match connect_result {
        Ok(Ok(outcome)) => {
            let (outcome_str, addr) = match outcome {
                x0x::connectivity::ConnectOutcome::Direct(a) => ("Direct", Some(a.to_string())),
                x0x::connectivity::ConnectOutcome::Coordinated(a) => {
                    ("Coordinated", Some(a.to_string()))
                }
                x0x::connectivity::ConnectOutcome::AlreadyConnected => ("AlreadyConnected", None),
                x0x::connectivity::ConnectOutcome::Unreachable => ("Unreachable", None),
                x0x::connectivity::ConnectOutcome::NotFound => ("NotFound", None),
            };
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "outcome": outcome_str,
                    "addr": addr
                })),
            )
        }
        Ok(Err(e)) => {
            tracing::error!("connect_machine failed: {e}");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "connection failed")
        }
        Err(_elapsed) => {
            tracing::warn!(
                "connect_machine timed out after 60s for machine {}",
                req.machine_id
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "outcome": "Unreachable",
                    "addr": null
                })),
            )
        }
    }
}

async fn check_owner_rider_same_owner(
    state: &AppState,
    recipient: &x0x::identity::AgentId,
    local_owner: &x0x::identity::UserId,
    now_secs: u64,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if *recipient == state.agent.agent_id() {
        return Ok(());
    }
    let revoked_set = state.agent.revocation_set();
    let recipient_revoked_or_resyncing = {
        let r = revoked_set.read().await;
        r.revocation_resync_required() || r.is_agent_revoked(recipient)
    };
    if recipient_revoked_or_resyncing {
        return Ok(());
    }
    let cache = state.agent.identity_discovery_cache();
    let owner_trust = state.agent.owner_trust();
    let authority_machine = match owner_trust.try_authority_machine(recipient).await {
        x0x::owner_trust::NonblockingEval::Busy => return Ok(()),
        x0x::owner_trust::NonblockingEval::Done(machine) => machine,
    };
    let cutoff = now_secs.saturating_sub(x0x::IDENTITY_TTL_SECS);
    let (live_discovery, discovery_entry_expired) = {
        let guard = cache.read().await;
        match guard.get(recipient) {
            Some(entry)
                if x0x::discovery_record_is_live(entry.announced_at, entry.last_seen, cutoff) =>
            {
                (
                    Some((
                        entry.machine_id,
                        entry.agent_certificate.clone(),
                        entry.cert_digest.is_some(),
                    )),
                    false,
                )
            }
            Some(_) => (None, true),
            None => (None, false),
        }
    };
    if owner_trust.local_owner() == Some(*local_owner) {
        if let Some(machine) = authority_machine {
            if owner_trust
                .is_enrolled_owner_machine(revoked_set.as_ref(), &machine)
                .await
            {
                return Ok(());
            }
        }
        if let Some((machine, _, _)) = &live_discovery {
            if authority_machine != Some(*machine)
                && owner_trust
                    .is_enrolled_owner_machine(revoked_set.as_ref(), machine)
                    .await
            {
                return Ok(());
            }
        }
    }
    // Live entry dropped its stale cert pending blob refetch; avoid trusting an older evidence-store cert.
    if matches!(live_discovery, Some((_, None, true))) {
        return Ok(());
    }
    let mut verified_owner = None;
    if let Some(machine) = authority_machine {
        let empty_cache;
        let eval_cache = if discovery_entry_expired {
            empty_cache = tokio::sync::RwLock::new(std::collections::HashMap::new());
            &empty_cache
        } else {
            cache.as_ref()
        };
        match owner_trust
            .try_verified_sender_owner(eval_cache, revoked_set.as_ref(), recipient, &machine)
            .await
        {
            x0x::owner_trust::NonblockingEval::Done(Some(uid)) => verified_owner = Some(uid),
            x0x::owner_trust::NonblockingEval::Busy => return Ok(()),
            x0x::owner_trust::NonblockingEval::Done(None) => {
                let revoked = {
                    let r = revoked_set.read().await;
                    r.revocation_resync_required()
                        || r.is_agent_revoked(recipient)
                        || r.is_machine_revoked(&machine)
                        || r.is_binding_revoked(recipient, &machine)
                };
                if revoked {
                    return Ok(());
                }
            }
        }
    }
    if verified_owner.is_none() {
        if let Some((machine, Some(cert), _)) = live_discovery {
            let revoked = {
                let r = revoked_set.read().await;
                r.revocation_resync_required()
                    || r.is_agent_revoked(recipient)
                    || r.is_machine_revoked(&machine)
                    || r.is_binding_revoked(recipient, &machine)
            };
            if let Ok(cert_user) = cert.user_id() {
                if x0x::owner_trust::certificate_chains_to_owner(
                    &cert_user, recipient, &cert, revoked, now_secs,
                ) {
                    verified_owner = Some(cert_user);
                }
            }
        }
    }
    if matches!(verified_owner, Some(owner) if owner != *local_owner) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "owner_rider_requires_same_owner",
                "detail": "owner-to-rider direct messages (--to-rider / target_sub_agent_id) require the same owner; the recipient daemon belongs to a different verified owner",
                "hint": "for a rider on another owner's daemon, use: x0x harness dm --as <label> <daemon_agent_id> <sub_agent_id> <message> (POST /rider/dm/send)",
            })),
        ));
    }
    Ok(())
}

/// #2658: `probe_peer` errors that mean "there is no direct QUIC connection to
/// probe" rather than "the peer is unhealthy". A peer reachable only through
/// the gossip inbox never has a live QUIC connection, so `PeerNotFound` (and
/// `NotSupported`, where the transport cannot carry probe frames) says nothing
/// about whether the DM itself arrived.
fn probe_error_means_no_direct_connection(error: &ant_quic::NodeError) -> bool {
    matches!(
        error,
        ant_quic::NodeError::Endpoint(
            ant_quic::EndpointError::PeerNotFound(_) | ant_quic::EndpointError::NotSupported
        )
    )
}

/// #2658: shape the `require_ack` object when the post-send probe could not
/// run because the peer has no direct connection.
///
/// A durable send only returns `Ok` once the recipient's durable ACK arrived,
/// so that ACK is itself proof the peer is live: report `ok: true` with the
/// send-to-ACK round trip (`source: "durable_ack"`). Otherwise answer with the
/// machine-readable `no_direct_connection` error and the path the send took,
/// instead of an opaque `probe failed: ... Peer not found`.
fn require_ack_without_direct_connection(
    durable_ack_rtt: Option<std::time::Duration>,
    path: &str,
) -> serde_json::Value {
    match durable_ack_rtt {
        Some(rtt) => serde_json::json!({
            "ok": true,
            "rtt_ms": rtt.as_millis() as u64,
            "source": "durable_ack",
            "path": path,
        }),
        None => serde_json::json!({
            "ok": false,
            "error": "no_direct_connection",
            "path": path,
        }),
    }
}

/// #2659: `require_ack` for a successful post-send probe.
///
/// ant-quic answers `Ok(Duration::ZERO)` without sending a probe when recent
/// inbound or ACK activity already proves the peer is live. That zero is a
/// sentinel, not a measurement, so report `rtt_ms: null` with
/// `source: "recent_activity"` instead of a misleading `rtt_ms: 0`.
fn require_ack_probe_success(rtt: std::time::Duration) -> serde_json::Value {
    if rtt.is_zero() {
        serde_json::json!({
            "ok": true,
            "rtt_ms": null,
            "source": "recent_activity",
        })
    } else {
        serde_json::json!({
            "ok": true,
            "rtt_ms": rtt.as_millis() as u64,
            "source": "probe",
        })
    }
}

/// POST /direct/send — send a direct message to a connected agent.
pub(in crate::server) async fn direct_send(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    Json(req): Json<DirectSendRequest>,
) -> impl IntoResponse {
    if !matches!(actor, crate::server::rider_auth::ActorContext::Owner { .. }) {
        return forbidden("direct send requires an owner token");
    }

    let agent_id = match parse_agent_id_hex(&req.agent_id) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    // Request-shape validation precedes trust and payload handling: a removed
    // or malformed field is refused unconditionally, so a caller debugging the
    // 400 never has to wonder whether trust state changed the answer.
    let mut send_config =
        match direct_send_config_for_request(&req, state.agent.agent_id(), agent_id) {
            Ok(config) => config,
            Err(rejection) => return rejection.into_response(),
        };
    let durable = send_config.require_durable_app_ack;
    let now_ms = now_unix_ms();
    let deadline = match deliver_until_for_request(&req, &send_config, now_ms) {
        Ok(deadline) => deadline,
        Err(rejection) => return rejection.into_response(),
    };
    let logical_id = effective_logical_id(&req, &mut send_config, state.agent.agent_id(), agent_id);
    let logical_request_id = send_config.logical_request_id;
    let ack_window_ms = configured_ack_window_ms(&send_config);

    // Check trust level before sending — reject blocked agents
    {
        let contacts = state.contacts.read().await;
        if let Some(contact) = contacts.get(&agent_id) {
            if contact.trust_level == TrustLevel::Blocked {
                return forbidden("agent is blocked");
            }
        }
    }

    let payload = match decode_base64_payload(&req.payload) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    // Issue #446 (review round 2): exec frames ride DMs behind the
    // reserved `x0x-exec-v1\0` prefix and the receiver routes them
    // straight into the exec service. Crafting that prefix through this
    // generic egress would bypass the durable-owner gate on
    // /exec/run|cancel — so reserved exec payloads require the durable
    // owner HERE too. The legitimate exec client path
    // (`ExecService::send_frame`) calls the Agent API directly and is
    // unaffected.
    // The three gui-show prefixes are signed by this daemon on
    // `POST /gui/show` only. A session bearer, a rider, and the durable
    // owner token are all refused here.
    if x0x::gui::remote::classify_prefix(&payload).is_some() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": x0x::gui::remote::GENERIC_SEND_REFUSAL
            })),
        );
    }

    // `/direct/typing` owns this prefix and its sender opt-in.
    if x0x::typing::is_typing_payload(&payload) {
        return forbidden(x0x::typing::GENERIC_SEND_REFUSAL);
    }

    // #2477: raw certificate disclosure payloads cannot be sent over generic
    // `/direct/send` by any caller.
    if payload.starts_with(x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "cert_disclosure_generic_send_refused"
            })),
        );
    }

    if payload.starts_with(x0x::exec::EXEC_DM_PREFIX) && !actor.is_durable_owner() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "reserved exec payloads via /direct/send require the durable API token (not a session token)"
            })),
        );
    }
    // #2384: a message makes its recipient a contact. An exec frame is not
    // a message.
    let makes_contact = !payload.starts_with(x0x::exec::EXEC_DM_PREFIX);
    let is_internal_protocol =
        req.target_sub_agent_id.is_none() && is_internal_protocol_payload(&payload);

    if req.target_sub_agent_id.is_none() && x0x::dm::is_reserved_owner_rider_dm_payload(&payload) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": x0x::dm::OWNER_RIDER_DM_GENERIC_SEND_REFUSAL
            })),
        );
    }

    let a2a_outbound = state.a2a_tracker.observe_outbound(&agent_id, &payload);
    let is_owner_rider_dm = req.target_sub_agent_id.is_some();
    let payload = if let Some(raw_target_sub) = req.target_sub_agent_id.as_deref() {
        use base64::Engine as _;

        let target_sub = match parse_agent_id_hex(raw_target_sub) {
            Ok(id) => hex::encode(id.as_bytes()),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": e })),
                );
            }
        };
        let Some(cert) = state.agent.identity().agent_certificate() else {
            return forbidden(
                "owner-to-rider direct messages require a user-signed agent certificate on this daemon",
            );
        };
        if cert.is_expired(now_ms / 1_000) {
            return forbidden("daemon agent certificate is expired");
        }
        let cert_bytes = match cert.to_storage_bytes() {
            Ok(bytes) => bytes,
            Err(e) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("encode agent certificate: {e}"),
                );
            }
        };
        let owner_user = match cert.user_id() {
            Ok(uid) => uid,
            Err(e) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("read agent certificate user_id: {e}"),
                );
            }
        };
        if let Err(resp) =
            check_owner_rider_same_owner(&state, &agent_id, &owner_user, now_ms / 1_000).await
        {
            return resp;
        }
        let owner_user_id = hex::encode(owner_user.as_bytes());
        let daemon_agent_id = hex::encode(state.agent.agent_id().as_bytes());
        let body_b64 = base64::engine::general_purpose::STANDARD.encode(&payload);
        let reused_payload = match (req.logical_id.as_ref(), logical_request_id) {
            (Some(_), Some(rid)) => {
                let candidate = match state
                    .direct_send_outbox
                    .held_obligation(&agent_id, &rid)
                    .await
                {
                    Some(held) => Some(held.payload),
                    None => state.agent.lookup_outbound_dm_payload(&agent_id, rid).await,
                };
                let matches = candidate.as_deref().is_none_or(|existing| {
                    x0x::dm::decode_owner_rider_dm_envelope(existing)
                        .ok()
                        .is_some_and(|(env, existing_b64)| {
                            env.target_sub_agent_id == target_sub
                                && existing_b64 == body_b64
                                && env.owner_provenance.owner_user_id == owner_user_id
                                && env.owner_provenance.daemon_agent_id == daemon_agent_id
                        })
                });
                if !matches {
                    return logical_id_conflict(logical_id.as_deref().unwrap_or_default())
                        .into_response();
                }
                candidate
            }
            _ => None,
        };
        if let Some(existing) = reused_payload {
            existing
        } else {
            let envelope = x0x::dm::OwnerRiderDmEnvelope {
                v: x0x::dm::OWNER_RIDER_DM_VERSION,
                target_sub_agent_id: target_sub,
                body_b64: Some(body_b64),
                body: None,
                owner_provenance: x0x::dm::OwnerRiderDmProvenance {
                    cert_b64: base64::engine::general_purpose::STANDARD.encode(cert_bytes),
                    owner_user_id,
                    daemon_agent_id,
                },
                sent_at_ms: state
                    .agent
                    .rider_dm_sent_at_stamp(req.logical_id.is_some(), now_ms),
            };
            match x0x::dm::encode_owner_rider_dm_envelope(&envelope) {
                Ok(bytes) => bytes,
                Err(e) => {
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("encode owner-rider DM envelope: {e}"),
                    );
                }
            }
        }
    } else {
        payload
    };

    // #1109: a send with a deadline is stored and sent by the worker.
    if let Some(deadline) = deadline {
        let obligation = queued_obligation(
            req.logical_id.as_deref().unwrap_or_default(),
            direct_send_options(&req),
            agent_id,
            payload,
            deadline,
            now_ms,
        );
        let ledger = LedgerReceipt::of(&state.agent.dm_inflight_acks(), &deadline.1);
        let queued = queue_direct_send_with_history(
            &state.agent,
            &state.direct_send_outbox,
            agent_id,
            deadline.1,
            obligation,
            ledger,
        )
        .await;
        if queued.0.is_success() {
            a2a_outbound.confirm(&state.broadcast_tx);
        }
        if makes_contact && queued.0.is_success() {
            super::contacts::note_dm_interaction(&state, agent_id).await;
        }
        if queued.0 == StatusCode::ACCEPTED {
            state.agent.wake_online_reconnector();
        }
        return queued;
    }

    let payload_digest: Option<[u8; 32]> = durable.then(|| blake3::hash(&payload).into());
    let sync_send = logical_request_id
        .filter(|_| durable && !is_internal_protocol)
        .map(|request_id| {
            let digest: [u8; 32] = payload_digest.unwrap_or_else(|| blake3::hash(&payload).into());
            let rider_owner = state
                .direct_send_outbox
                .rider_owner_for_payload(&payload, now_ms);
            let send = SyncSend {
                request_id,
                logical_id: logical_id.clone(),
                recipient: agent_id,
                payload_digest: digest,
                sub_agent_id: rider_owner,
            };
            state
                .direct_send_outbox
                .note_sync_send(send.clone(), now_ms);
            send
        });
    let queue_on_timeout =
        effective_queue_on_ack_timeout_horizon_ms(&req, durable, is_internal_protocol).map(
            |horizon_ms| QueueOnAckTimeout {
                horizon_ms,
                payload: payload.clone(),
                options: direct_send_options(&req),
                makes_contact,
            },
        );
    // #2658: start of the send, so a durable ACK can be reported as a
    // send-to-ACK round trip (`DmReceipt::accepted_at` is stamped when the
    // ACK arrives, not when the send began).
    let send_started = std::time::Instant::now();
    let records_approval =
        payload_digest.is_some() && logical_id.is_some() && logical_request_id.is_some();
    let result = if records_approval {
        state
            .agent
            .send_direct_recording_approval(&agent_id, payload, send_config)
            .await
    } else {
        state
            .agent
            .send_direct_with_config_with_provenance(&agent_id, payload, send_config)
            .await
    };
    if let (Some(logical_id), Some(request_id)) = (logical_id.as_deref(), logical_request_id) {
        state
            .agent
            .direct_messaging()
            .set_durable_send_logical_id(&request_id, logical_id);
    }
    match result {
        Ok((receipt, observed_ack_ingress)) => {
            a2a_outbound.confirm(&state.broadcast_tx);
            if let Some(send) = sync_send {
                let status = state
                    .agent
                    .dm_inflight_acks()
                    .receipt_status(&receipt.request_id);
                let late = status == x0x::dm::DmReceiptStatus::DeliveredLate;
                if late || status == x0x::dm::DmReceiptStatus::Delivered {
                    state
                        .direct_send_outbox
                        .emit_sync_delivered(send, late, now_unix_ms());
                }
            }
            let path_str = match receipt.path {
                x0x::dm::DmPath::Loopback => "loopback",
                x0x::dm::DmPath::GossipInbox => "gossip_inbox",
                x0x::dm::DmPath::RawQuic => "raw_quic",
                x0x::dm::DmPath::RawQuicAcked => "raw_quic_acked",
                x0x::dm::DmPath::Relayed { .. } => "relayed",
            };
            tracing::debug!(
                target: "dm.trace",
                stage = "accepted_at_api",
                request_id = %hex::encode(receipt.request_id),
                recipient = %hex::encode(agent_id.as_bytes()),
                path = path_str,
                retries_used = receipt.retries_used,
            );
            if makes_contact {
                super::contacts::note_dm_interaction(&state, agent_id).await;
            }
            if let Some(request_id) = logical_request_id.filter(|_| durable) {
                settle_pending_approval(&state, &agent_id, &request_id).await;
            }
            // Optional post-send liveness confirmation via ant-quic's
            // `probe_peer` primitive. Proves the peer's receive pipeline is
            // alive; it does NOT prove this specific message was delivered
            // (the DM envelope may have been re-broadcast through the caps
            // topic even when raw_quic was the chosen path).
            let ack_result = if let Some(ack_ms) = req.require_ack_ms {
                let ack_timeout = std::time::Duration::from_millis(ack_ms.clamp(100, 30_000));
                if let Some(network) = state.agent.network() {
                    // Resolve AgentId → MachineId via discovery cache, then
                    // reinterpret the 32 bytes as an ant_quic PeerId (they
                    // are the same hash by construction — see AGENTS.md).
                    let discovered = state.agent.discovered_agent(agent_id).await.ok().flatten();
                    if let Some(rec) = discovered {
                        let peer_id = ant_quic::PeerId(rec.machine_id.0);
                        match network.probe_peer(peer_id, ack_timeout).await {
                            Some(Ok(rtt)) => Some(require_ack_probe_success(rtt)),
                            Some(Err(e)) if probe_error_means_no_direct_connection(&e) => {
                                // #2658: gossip-only peers have no direct QUIC
                                // connection, so the probe can never succeed.
                                let durable_ack_rtt = durable.then(|| {
                                    receipt.accepted_at.saturating_duration_since(send_started)
                                });
                                Some(require_ack_without_direct_connection(
                                    durable_ack_rtt,
                                    path_str,
                                ))
                            }
                            Some(Err(e)) => Some(serde_json::json!({
                                "ok": false,
                                "error": format!("probe failed: {e}"),
                            })),
                            None => Some(serde_json::json!({
                                "ok": false,
                                "error": "network node not running",
                            })),
                        }
                    } else {
                        Some(serde_json::json!({
                            "ok": false,
                            "error": "agent not in discovery cache (peer_id unknown)",
                        }))
                    }
                } else {
                    Some(serde_json::json!({
                        "ok": false,
                        "error": "network not initialized",
                    }))
                }
            } else {
                None
            };
            let snap = state.agent.direct_messaging().diagnostics_snapshot();
            let mut body = serde_json::json!({
                "ok": true,
                "path": path_str,
                "retries_used": receipt.retries_used,
                "request_id": hex::encode(receipt.request_id),
                "require_ack": ack_result,
            });
            if let Some(logical_id) = &logical_id {
                body["logical_id"] = serde_json::json!(logical_id);
            }
            // #461: observed ingress of the transport that actually carried
            // the winning durable ACK, when known. Optional: absent for
            // publish-only/unknown outcomes; `path` above remains the send
            // strategy.
            if let Some(ingress) = observed_ack_ingress {
                body["observed_ack_ingress"] = serde_json::json!(match ingress {
                    x0x::dm::DmAckIngress::DirectTyped => "direct_typed",
                    x0x::dm::DmAckIngress::Subscription => "subscription",
                });
            }
            attach_recipient_ack_diagnostics(
                &mut body,
                snap.last_ack_publish_ms,
                snap.stats.ack_publish_route_failed,
            );
            if is_owner_rider_dm && receipt.path == x0x::dm::DmPath::Loopback {
                let _ = state.rider_wake_tx.send(());
            }
            (StatusCode::OK, Json(body))
        }
        Err(e) => {
            if let Some(queued) = queue_after_ack_timeout(
                &state,
                &e,
                queue_on_timeout,
                logical_id.as_deref(),
                logical_request_id,
                agent_id,
            )
            .await
            {
                a2a_outbound.confirm(&state.broadcast_tx);
                return queued;
            }
            if durable
                && matches!(
                    &e,
                    x0x::dm::DmError::RecipientRejected { reason }
                        if reason == x0x::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL
                )
            {
                if let (Some(logical_id), Some(request_id), Some(digest)) =
                    (logical_id.as_deref(), logical_request_id, payload_digest)
                {
                    record_pending_approval(&state, request_id, logical_id, agent_id, digest).await;
                }
            }
            direct_send_error_response(
                &state,
                &e,
                durable,
                logical_id.as_deref(),
                agent_id,
                ack_window_ms,
            )
        }
    }
}

/// Record that the recipient holds this send for approval, which moves the
/// history row from `pending` to `pending_approval`. Without a record nothing
/// can settle or expire the row, so a failure moves it to `ack_unknown`.
async fn record_pending_approval(
    state: &AppState,
    request_id: [u8; 16],
    logical_id: &str,
    recipient: x0x::identity::AgentId,
    digest: [u8; 32],
) {
    let acks = state.agent.dm_inflight_acks();
    let recorded = match acks.queued_approval_machine(&request_id) {
        Some(machine) => {
            state
                .direct_send_outbox
                .record_pending_approval(request_id, logical_id, recipient, machine, digest)
                .await
        }
        None => Err("the recipient machine is no longer known".to_string()),
    };
    if let Err(err) = recorded {
        tracing::warn!(
            logical_id,
            %err,
            "failed to record pending_approval in direct send outbox"
        );
        if let Some(history) = state.agent.history() {
            history.mirror_dm_delivery(request_id, None, x0x::history::DmDeliveryState::AckUnknown);
        }
        return;
    }
    if acks.queued_approval_accepted(&request_id) {
        if let Some(machine) = acks.queued_approval_machine(&request_id) {
            state
                .direct_send_outbox
                .settle_late_ack(&request_id, &recipient, &machine)
                .await;
        }
    }
}

/// A resend was accepted inside its budget: settle the pending approval an
/// earlier send under the same id left behind.
async fn settle_pending_approval(
    state: &AppState,
    recipient: &x0x::identity::AgentId,
    request_id: &[u8; 16],
) {
    if !state.direct_send_outbox.is_pending_approval(request_id) {
        return;
    }
    if let Some(machine) = state.agent.dm_inflight_acks().receipt_machine(request_id) {
        state
            .direct_send_outbox
            .settle_late_ack(request_id, recipient, &machine)
            .await;
    }
}

fn direct_send_error_response(
    state: &AppState,
    e: &x0x::dm::DmError,
    durable: bool,
    logical_id: Option<&str>,
    recipient: x0x::identity::AgentId,
    ack_window_ms: u64,
) -> (StatusCode, Json<serde_json::Value>) {
    let (status, err_kind) = dm_error_status_code(e);
    // A send that does not deliver is usually a routine per-request outcome,
    // not a daemon fault: the recipient's trust gate refuses it (#2470
    // `recipient_rejected`), the peer is not yet converged
    // (`recipient_ack_semantics_unavailable`, `recipient_key_unavailable`),
    // or the caller reused a `logical_id` (`idempotency_conflict`). Logging
    // every one at ERROR floods the sender's log and buries real faults —
    // and under the 0.64 DM gate, a DM to any not-yet-trusted peer takes
    // this path. Keep ERROR for genuine server-side failures (a 500 that is
    // this daemon's own: envelope build, publish, relay build); log peer /
    // transport conditions (502/503/504) at WARN and client / policy /
    // peer-state outcomes (4xx) at DEBUG.
    match dm_send_failure_log_level(status) {
        tracing::Level::ERROR => tracing::error!("direct_send failed ({err_kind}): {e}"),
        tracing::Level::WARN => tracing::warn!("direct_send failed ({err_kind}): {e}"),
        _ => tracing::debug!("direct_send not delivered ({err_kind}): {e}"),
    }
    let mut body = dm_error_body(err_kind, e);
    if matches!(e, x0x::dm::DmError::Timeout { .. }) {
        let snap = state.agent.direct_messaging().diagnostics_snapshot();
        attach_recipient_ack_diagnostics(
            &mut body,
            snap.last_ack_publish_ms,
            snap.stats.ack_publish_route_failed,
        );
        if durable {
            attach_ack_unknown(&mut body, logical_id);
            attach_ack_timeout_detail(&mut body, e, recipient, ack_window_ms);
        }
    } else if durable
        && matches!(
            e,
            x0x::dm::DmError::RecipientRejected { reason }
                if reason == x0x::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL
        )
    {
        body["agent_id"] = serde_json::json!(hex::encode(recipient.as_bytes()));
        if let Some(logical_id) = logical_id {
            body["logical_id"] = serde_json::json!(logical_id);
            if let Ok(parsed) = x0x::dm::DmLogicalId::parse(logical_id) {
                let request_id = parsed.request_id(state.agent.agent_id(), recipient);
                body["request_id"] = serde_json::json!(hex::encode(request_id));
            }
        }
    }
    (status, Json(body))
}

/// Log level for a `/direct/send` failure, chosen from the HTTP status it
/// maps to. A 500 is this daemon's own fault (ERROR); 502/503/504 are peer /
/// transport conditions (WARN); every 4xx is a routine client / policy /
/// peer-state outcome the caller already receives in the body (DEBUG) —
/// including the 0.64 DM-gate refusal, which would otherwise log an ERROR on
/// every send to a not-yet-trusted peer.
fn dm_send_failure_log_level(status: StatusCode) -> tracing::Level {
    match status {
        StatusCode::INTERNAL_SERVER_ERROR => tracing::Level::ERROR,
        s if s.is_server_error() => tracing::Level::WARN,
        _ => tracing::Level::DEBUG,
    }
}

/// The HTTP status and stable error code `/direct/send` answers for a
/// send error. The #1109 worker records the same code for a failed
/// queued send.
pub(super) fn dm_error_status_code(e: &x0x::dm::DmError) -> (StatusCode, &'static str) {
    match e {
        x0x::dm::DmError::RecipientRejected { .. } => (StatusCode::FORBIDDEN, "recipient_rejected"),
        // ADR-0043 §9: the local B/P gate denied the resolved
        // (agent, machine) pairing; nothing was sent. A policy
        // refusal, not a server fault, so 403 and not 500.
        x0x::dm::DmError::RecipientPairingDenied { .. } => {
            (StatusCode::FORBIDDEN, "recipient_pairing_denied")
        }
        // ADR 0110 §3 (D70; #1597 item 4): the recipient's resolved
        // machine is revoked; that device is denied, nothing was
        // sent, and the agent keeps its seat. A policy refusal.
        x0x::dm::DmError::RecipientMachineRevoked { .. } => {
            (StatusCode::FORBIDDEN, "recipient_machine_revoked")
        }
        x0x::dm::DmError::RecipientKeyUnavailable(_) => {
            (StatusCode::NOT_FOUND, "recipient_key_unavailable")
        }
        // Issue #188: the cached capability advert / contact card is
        // not converged (or corrupt) — transient, safe to retry. 409,
        // NOT 400: the request itself was well-formed.
        x0x::dm::DmError::RecipientKeyInvalid(_) => (StatusCode::CONFLICT, "recipient_key_invalid"),
        // ADR 0030 §2: the caller demanded durable application-ACK
        // semantics and the recipient has no current v2 capability
        // advert. 409 rather than 400 — the request was well-formed,
        // the peer state is not what it requires — and never a silent
        // downgrade. Callers retry, surface "peer needs upgrade", or
        // resend with `require_durable_app_ack = false`.
        x0x::dm::DmError::RecipientUndiscovered(_) => {
            // #1091: a discovery gap, not missing key material —
            // retryable once the peer re-announces (seconds with
            // the reconnect-triggered re-announce).
            (StatusCode::SERVICE_UNAVAILABLE, "recipient_undiscovered")
        }
        x0x::dm::DmError::RecipientMachineChanged { .. } => {
            (StatusCode::SERVICE_UNAVAILABLE, "recipient_machine_changed")
        }
        x0x::dm::DmError::RecipientUpgradeRequired { .. } => {
            (StatusCode::CONFLICT, "recipient_upgrade_required")
        }
        // #1158: an obligation-carrying typed payload or owner-to-rider DM
        // with no current verified capability advert. Nothing was sent;
        // retry after the recipient's advert arrives.
        x0x::dm::DmError::RecipientCapabilityPending { .. } => {
            (StatusCode::CONFLICT, "recipient_capability_pending")
        }
        x0x::dm::DmError::RecipientCapabilityUnavailable { .. } => {
            (StatusCode::CONFLICT, "recipient_capability_unavailable")
        }
        x0x::dm::DmError::AckSemanticsUnavailable(_) => {
            (StatusCode::CONFLICT, "recipient_ack_semantics_unavailable")
        }
        // ADR 0030 §1: the recipient holds this `logical_id` bound to
        // different bytes. 409 like the line above, but the caller's
        // repair is the opposite — not "retry / upgrade the peer" but
        // "you reused an idempotency key; pick a new one or resend the
        // original bytes". Retrying this one is guaranteed to fail.
        x0x::dm::DmError::IdempotencyConflict(_) => (StatusCode::CONFLICT, "idempotency_conflict"),
        x0x::dm::DmError::RecipientRefusedPayload { .. } => {
            (StatusCode::CONFLICT, "recipient_refused_payload")
        }
        x0x::dm::DmError::Timeout { .. } => (StatusCode::GATEWAY_TIMEOUT, "timeout"),
        x0x::dm::DmError::PeerLikelyOffline { .. } => {
            (StatusCode::BAD_GATEWAY, "peer_likely_offline")
        }
        x0x::dm::DmError::PeerDisconnected { .. } => (StatusCode::BAD_GATEWAY, "peer_disconnected"),
        x0x::dm::DmError::ReceiverBackpressured { .. } => {
            (StatusCode::SERVICE_UNAVAILABLE, "receiver_backpressured")
        }
        x0x::dm::DmError::LocalGossipUnavailable(_) => {
            (StatusCode::SERVICE_UNAVAILABLE, "local_gossip_unavailable")
        }
        // Local envelope build/crypto failure (signing, AEAD, KEM
        // encap, serialization). A well-formed client request cannot
        // cause this — it is a server fault, never a 400 (issue #188).
        x0x::dm::DmError::EnvelopeConstruction(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "envelope_construction")
        }
        x0x::dm::DmError::PayloadTooLarge { .. } => {
            (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
        }
        x0x::dm::DmError::NoConnectivity(_) => (StatusCode::SERVICE_UNAVAILABLE, "no_connectivity"),
        x0x::dm::DmError::PublishFailed(_) => (StatusCode::INTERNAL_SERVER_ERROR, "publish_failed"),
        x0x::dm::DmError::NoRelayCandidate => {
            (StatusCode::SERVICE_UNAVAILABLE, "no_relay_candidate")
        }
        x0x::dm::DmError::RelayBuildFailed(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "relay_build_failed")
        }
    }
}

/// POST /direct/typing request body.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct DirectTypingRequest {
    /// Hex-encoded recipient agent ID (64 hex characters).
    agent_id: String,
    /// `true` when typing (the default), `false` when stopped.
    #[serde(default)]
    active: Option<bool>,
}

/// POST /direct/typing — send one ephemeral typing indicator (#2879).
pub(in crate::server) async fn direct_typing(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    Json(req): Json<DirectTypingRequest>,
) -> impl IntoResponse {
    if !matches!(actor, crate::server::rider_auth::ActorContext::Owner { .. }) {
        return forbidden("direct typing requires an owner token");
    }
    if !state.typing_indicators_enabled {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "typing_indicators_disabled",
                "detail": "set typing_indicators_enabled = true in the daemon config to send typing indicators"
            })),
        );
    }
    send_typing(&state, &req).await
}

async fn send_typing(
    state: &AppState,
    req: &DirectTypingRequest,
) -> (StatusCode, Json<serde_json::Value>) {
    let agent_id = match parse_agent_id_hex(&req.agent_id) {
        Ok(id) => id,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
    };
    let blocked = state
        .contacts
        .read()
        .await
        .get(&agent_id)
        .is_some_and(|contact| contact.trust_level == TrustLevel::Blocked);
    if blocked {
        return forbidden("agent is blocked");
    }
    match state
        .agent
        .send_typing_indicator(&agent_id, req.active.unwrap_or(true))
        .await
    {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "outcome": "sent" })),
        ),
        Err(e) => {
            let (status, err_kind) = dm_error_status_code(&e);
            tracing::debug!("direct typing not sent ({err_kind}): {e}");
            (status, Json(dm_error_body(err_kind, &e)))
        }
    }
}

/// GET /direct/connections — list connected agents.
pub(in crate::server) async fn direct_connections(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let connected = state.agent.connected_agents().await;
    let dm = state.agent.direct_messaging();

    let mut entries = Vec::new();
    for agent_id in &connected {
        let machine_id = dm
            .get_machine_id(agent_id)
            .await
            .map(|m| hex::encode(m.as_bytes()));
        entries.push(serde_json::json!({
            "agent_id": hex::encode(agent_id.as_bytes()),
            "machine_id": machine_id
        }));
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "connections": entries })),
    )
}

// ---------------------------------------------------------------------------
// MLS group encryption handlers
//
// NOTE: Groups are persisted to <data_dir>/mls_groups.bin on every
// mutation (create, add/remove member). Loaded on startup.
//
// NOTE: Group operations have no ownership model — any caller on the local
// socket can modify any group. This is acceptable because x0xd listens on
// localhost only, so all callers are implicitly the local agent.
// ---------------------------------------------------------------------------

/// Build the `/direct/send` error JSON. Timeout 504s also export the #336
/// phase-1 stage timers so a slow send names which of the three stages
/// consumed the budget. Status and `error`/`detail` stay unchanged.
/// #1109: a durable send that ran out of budget did not learn the outcome.
/// The recipient may hold the message; `outcome: "ack_unknown"` says so, and
/// `logical_id` (the caller's, or the route's `auto:` id) is the key for
/// `GET /direct/receipts/{logical_id}`, which reports a late ACK.
fn attach_ack_unknown(body: &mut serde_json::Value, logical_id: Option<&str>) {
    body["outcome"] = serde_json::json!("ack_unknown");
    body["logical_id"] = serde_json::json!(logical_id);
}

/// #2378: the recipient of a durable 504, and the ACK window and attempt
/// count when the gossip-inbox ACK wait ran (`ack_wait_ms > 0`). They are
/// omitted when the whole-send deadline cut the send or the wait never
/// started, because the configured values would not describe that send.
fn attach_ack_timeout_detail(
    body: &mut serde_json::Value,
    e: &x0x::dm::DmError,
    recipient: x0x::identity::AgentId,
    ack_window_ms: u64,
) {
    body["agent_id"] = serde_json::json!(hex::encode(recipient.as_bytes()));
    let x0x::dm::DmError::Timeout {
        retries,
        reason,
        stages: Some(stages),
        ..
    } = e
    else {
        return;
    };
    if matches!(reason, x0x::dm::TimeoutReason::Deadline) || stages.ack_wait_ms == 0 {
        return;
    }
    body["ack_window_ms"] = serde_json::json!(ack_window_ms);
    body["attempts"] = serde_json::json!(u16::from(*retries) + 1);
    body["path"] = serde_json::json!("gossip_inbox");
}

/// Query string of `DELETE /direct/receipts/{logical_id}`.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct DirectReceiptQuery {
    /// Recipient agent id (64 hex). A logical id is scoped to one directed
    /// pair, so the recipient is part of the key.
    pub(in crate::server) agent_id: String,
}

/// Query string of `GET /direct/receipts/{logical_id}`.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct DirectReceiptGetQuery {
    /// Recipient agent id (64 hex). A logical id is scoped to one directed
    /// pair, so the recipient is part of the key.
    pub(in crate::server) agent_id: String,
    /// Optional server-side wait budget in seconds until the send reaches a
    /// final status (`delivered`, `delivered_late`, `expired`, `failed`,
    /// `cancelled`, or `unknown`).
    #[serde(default)]
    pub(in crate::server) wait: Option<u64>,
}

fn is_final_receipt_status(status: &str) -> bool {
    matches!(
        status,
        "delivered" | "delivered_late" | "expired" | "failed" | "cancelled" | "unknown"
    )
}

async fn resolve_receipt_body(
    state: &AppState,
    logical_id: &str,
    agent_id: &str,
    acks: &x0x::dm::InFlightAcks,
) -> Result<(serde_json::Value, [u8; 16]), DirectSendRequestRejection> {
    let mut lookup = direct_receipt_body(logical_id, agent_id, state.agent.agent_id(), acks)?;
    let receipt = state
        .direct_send_outbox
        .receipt(&lookup.recipient, &lookup.request_id, lookup.ledger)
        .await;
    apply_queued_receipt(&mut lookup.body, receipt);
    Ok((lookup.body, lookup.request_id))
}

/// #1109: one receipt lookup: the response body, its keys, and the DM
/// ledger status the body reports.
#[derive(Debug)]
struct ReceiptLookup {
    body: serde_json::Value,
    recipient: x0x::identity::AgentId,
    request_id: [u8; 16],
    ledger: LedgerReceipt,
}

/// #1109: the response body for one receipt lookup, or the refusal.
fn direct_receipt_body(
    raw_logical_id: &str,
    raw_agent_id: &str,
    self_agent_id: x0x::identity::AgentId,
    acks: &x0x::dm::InFlightAcks,
) -> Result<ReceiptLookup, DirectSendRequestRejection> {
    let logical_id = x0x::dm::DmLogicalId::parse(raw_logical_id).map_err(|detail| {
        DirectSendRequestRejection {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_logical_id",
            detail,
        }
    })?;
    let recipient =
        parse_agent_id_hex(raw_agent_id).map_err(|detail| DirectSendRequestRejection {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_agent_id",
            detail,
        })?;
    let request_id = logical_id.request_id(self_agent_id, recipient);
    let ledger = LedgerReceipt::of(acks, &request_id);
    let body = serde_json::json!({
        "ok": true,
        "logical_id": logical_id.as_str(),
        "agent_id": hex::encode(recipient.as_bytes()),
        "request_id": hex::encode(request_id),
        "status": ledger.status.as_str(),
    });
    Ok(ReceiptLookup {
        body,
        recipient,
        request_id,
        ledger,
    })
}

/// #1109: overlay the durable outbox's answer (`queued`, `expired`,
/// `failed` with `error` and optional policy `reason` / `hint`) on a receipt body.
pub(super) fn apply_queued_receipt(body: &mut serde_json::Value, receipt: DirectSendReceipt) {
    body["status"] = serde_json::json!(receipt.status);
    let is_recipient_rejected = receipt.error.as_deref() == Some("recipient_rejected");
    let is_pending_approval = receipt.status == "pending"
        && receipt.reason.as_deref() == Some(x0x::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL);
    if let Some(error) = receipt.error {
        body["error"] = serde_json::json!(error);
    }
    if let Some(reason) = receipt.reason {
        if is_recipient_rejected || is_pending_approval {
            if let Some(hint) = recipient_rejected_hint(&reason) {
                body["hint"] = serde_json::json!(hint);
            }
        }
        body["reason"] = serde_json::json!(reason);
    }
    if let Some(digest) = receipt.payload_digest {
        body["payload_digest"] = serde_json::json!(hex::encode(digest));
    }
}

/// GET /direct/receipts/{logical_id}?agent_id=<hex> — #1109: what this daemon
/// knows about a durable send it made under `logical_id` to `agent_id`:
/// `delivered`, `delivered_late`, `pending` or `unknown`, and for a queued
/// send (`deliver_until_ms`) also `queued`, `expired` or `failed` (with
/// `error`). Records live for ten minutes after the send resolved or gave
/// up; a held obligation reads `queued` until it leaves the outbox, across
/// a restart.
pub(in crate::server) async fn direct_receipt(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(logical_id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<DirectReceiptGetQuery>,
) -> impl IntoResponse {
    let acks = state.agent.dm_inflight_acks();
    let Some(wait_secs) = query.wait.filter(|&s| s > 0) else {
        return match resolve_receipt_body(&state, &logical_id, &query.agent_id, &acks).await {
            Ok((body, _)) => (StatusCode::OK, Json(body)),
            Err(rejection) => rejection.into_response(),
        };
    };

    let mut bcast_rx = state.broadcast_tx.subscribe();
    let mut delivered_rx = acks.subscribe_delivered_acks();
    let mut late_rx = acks.subscribe_late_acks();
    let mut orphan_rx = acks.subscribe_orphan_acks();
    let mut shutdown_rx = state.shutdown_notify.subscribe();

    let (mut body, target_rid) =
        match resolve_receipt_body(&state, &logical_id, &query.agent_id, &acks).await {
            Ok(v) => v,
            Err(rejection) => return rejection.into_response(),
        };
    if body["status"].as_str().is_some_and(is_final_receipt_status) {
        return (StatusCode::OK, Json(body));
    }

    let target_rid_hex = hex::encode(target_rid);
    let sleep = tokio::time::sleep(Duration::from_secs(wait_secs.min(86_400)));
    tokio::pin!(sleep);
    let mut bcast_open = true;
    let mut delivered_open = true;
    let mut late_open = true;
    let mut orphan_open = true;

    loop {
        let mut timed_out = false;
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                timed_out = true;
            }
            () = &mut sleep => {
                timed_out = true;
            }
            res = bcast_rx.recv(), if bcast_open => match res {
                Ok(ev) => {
                    if !super::direct_outbox::is_direct_send_event(&ev.event_type) {
                        continue;
                    }
                    if ev.data.get("request_id").and_then(|v| v.as_str()) != Some(target_rid_hex.as_str()) {
                        continue;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    bcast_open = false;
                    continue;
                }
            },
            res = delivered_rx.recv(), if delivered_open => match res {
                Ok(ack) if ack.request_id == target_rid => {}
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    delivered_open = false;
                    continue;
                }
            },
            res = late_rx.recv(), if late_open => match res {
                Ok(ack) if ack.request_id == target_rid => {}
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    late_open = false;
                    continue;
                }
            },
            res = orphan_rx.recv(), if orphan_open => match res {
                Ok(ack) if ack.request_id == target_rid => {}
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    orphan_open = false;
                    continue;
                }
            },
        }

        if let Ok((latest, _)) =
            resolve_receipt_body(&state, &logical_id, &query.agent_id, &acks).await
        {
            body = latest;
        }
        if body["status"].as_str().is_some_and(is_final_receipt_status) {
            return (StatusCode::OK, Json(body));
        }
        if timed_out {
            body["timed_out"] = serde_json::json!(true);
            return (StatusCode::OK, Json(body));
        }
    }
}

/// DELETE /direct/receipts/{logical_id}?agent_id=<hex> — #1109: cancel a
/// queued send. The held obligation is removed and its receipt reads
/// `cancelled`; 404 `not_queued` when none is held. An attempt already in
/// flight is not recalled.
pub(in crate::server) async fn direct_cancel(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(logical_id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<DirectReceiptQuery>,
) -> impl IntoResponse {
    let acks = state.agent.dm_inflight_acks();
    match direct_receipt_body(&logical_id, &query.agent_id, state.agent.agent_id(), &acks) {
        Ok(lookup) => cancel_queued_send(&state.direct_send_outbox, lookup).await,
        Err(rejection) => rejection.into_response(),
    }
}

/// #1109: cancel the held obligation named by `lookup`.
async fn cancel_queued_send(
    outbox: &DirectSendOutbox,
    mut lookup: ReceiptLookup,
) -> (StatusCode, Json<serde_json::Value>) {
    match outbox.cancel(&lookup.recipient, &lookup.request_id).await {
        CancelOutcome::Cancelled => {
            lookup.body["status"] = serde_json::json!("cancelled");
            (StatusCode::OK, Json(lookup.body))
        }
        CancelOutcome::NotHeld => DirectSendRequestRejection {
            status: StatusCode::NOT_FOUND,
            code: "not_queued",
            detail: "no queued send is held under this logical_id for this agent".to_string(),
        }
        .into_response(),
        CancelOutcome::NotDurable(detail) => DirectSendRequestRejection {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "outbox_not_durable",
            detail: format!(
                "the cancel could not be recorded durably ({detail}); the send is still \
                 held and may still go out; retry the cancel"
            ),
        }
        .into_response(),
        CancelOutcome::InFlight => DirectSendRequestRejection {
            status: StatusCode::CONFLICT,
            code: "send_in_flight",
            detail: "an attempt is in flight and cannot be recalled; retry after it ends"
                .to_string(),
        }
        .into_response(),
    }
}

fn recipient_rejected_hint(reason: &str) -> Option<&'static str> {
    x0x_api::dm_hints::recipient_rejected_hint(reason)
}

pub(super) fn dm_error_body(err_kind: &str, e: &x0x::dm::DmError) -> serde_json::Value {
    let mut body = serde_json::json!({
        "ok": false,
        "error": err_kind,
        "detail": e.to_string(),
    });
    if let x0x::dm::DmError::RecipientRejected { reason } = e {
        body["reason"] = serde_json::json!(reason);
        if let Some(hint) = recipient_rejected_hint(reason) {
            body["hint"] = serde_json::json!(hint);
        }
    }
    if let x0x::dm::DmError::PayloadTooLarge { max, limit, .. } = e {
        body["max_payload_bytes"] = serde_json::json!(max);
        body["limit_source"] = serde_json::json!(limit.as_str());
        if let x0x::dm::DmPayloadLimit::PeerAdvert { max_envelope_bytes } = limit {
            body["peer_max_envelope_bytes"] = serde_json::json!(max_envelope_bytes);
        }
    }
    if let x0x::dm::DmError::Timeout { reason, stages, .. } = e {
        body["reason"] = serde_json::json!(reason.as_str());
        if let Some(stages) = stages {
            body["strict_gate_ms"] = serde_json::json!(stages.strict_gate_ms);
            body["publish_ms"] = serde_json::json!(stages.publish_ms);
            body["ack_wait_ms"] = serde_json::json!(stages.ack_wait_ms);
            body["elapsed_ms"] = serde_json::json!(stages.elapsed_ms);
            body["budget_stage"] = serde_json::json!(stages.budget_stage());
        }
    }
    body
}

/// C5c: recipient ACK-publish diagnostics the Tester captures on every
/// durable 200 and 504. `last_ack_publish_ms` is null until a v2 ACK has
/// been published on this daemon.
fn attach_recipient_ack_diagnostics(
    body: &mut serde_json::Value,
    last_ack_publish_ms: Option<u64>,
    ack_publish_route_failed: u64,
) {
    body["last_ack_publish_ms"] = serde_json::json!(last_ack_publish_ms);
    body["ack_publish_route_failed"] = serde_json::json!(ack_publish_route_failed);
}

/// Query parameters for `GET /direct/requests`.
#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct ListDirectRequestsQuery {
    /// Filter by sender agent ID (64 hex chars).
    #[serde(default)]
    sender_agent_id: Option<String>,
    /// Filter by verified sender owner user ID (64 hex chars).
    #[serde(default)]
    sender_user_id: Option<String>,
    /// Maximum number of requests to return (default 100, max 512).
    #[serde(default)]
    limit: Option<usize>,
}

/// Scope of a `POST /direct/requests/:id/accept` action.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::server) enum AcceptDirectRequestScope {
    /// Default: accept the request (optionally with `trust_sender` / `allow_dm`).
    #[default]
    Agent,
    /// Allow the sender's human (`user_id`) via synced `UserTrustState::Allowed`.
    /// Cannot be combined with `trust_sender: true` or `allow_dm: true`.
    Human,
}

/// Request body for `POST /direct/requests/:id/accept`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct AcceptDirectRequestBody {
    /// Promote the sender to `Contact::Trusted` so future DMs skip the queue.
    /// Defaults to `false` when omitted.
    #[serde(default)]
    trust_sender: Option<bool>,
    /// Accept future DMs from the sender without trusting it: store a local
    /// DM-allow record bound to the owner this request was held under. Cannot
    /// be combined with `trust_sender: true`.
    #[serde(default)]
    allow_dm: bool,
    /// Accept and replay all queued requests from the same sender (oldest first).
    #[serde(default)]
    accept_all_from_sender: bool,
    /// Scope of the accept: `"agent"` (default) or `"human"`.
    #[serde(default)]
    scope: AcceptDirectRequestScope,
}

/// Request body for `DELETE /direct/requests/:id`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct DropDirectRequestBody {
    /// Also set the sender to `Contact::Blocked` and purge remaining queued
    /// requests from that sender. Defaults to `false`.
    #[serde(default)]
    block_sender: bool,
}

fn valid_hex_id(id: &str, expected_len: usize) -> bool {
    id.len() == expected_len && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `GET /direct/requests` — list pending DM requests from verified non-trusted
/// senders (owner-only; riders rejected 403).
pub(in crate::server) async fn direct_requests_list(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    axum::extract::Query(query): axum::extract::Query<ListDirectRequestsQuery>,
) -> axum::response::Response {
    if matches!(actor, crate::server::rider_auth::ActorContext::Rider { .. }) {
        return api_error(
            StatusCode::FORBIDDEN,
            "riders may not access direct-message requests",
        )
        .into_response();
    }
    let sender_agent_id = match query.sender_agent_id {
        Some(ref hex) if !valid_hex_id(hex, 64) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "sender_agent_id must be 64 hex chars",
            )
            .into_response();
        }
        Some(hex) => Some(hex.to_ascii_lowercase()),
        None => None,
    };
    let sender_user_id = match query.sender_user_id {
        Some(ref hex) if !valid_hex_id(hex, 64) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "sender_user_id must be 64 hex chars",
            )
            .into_response();
        }
        Some(hex) => Some(hex.to_ascii_lowercase()),
        None => None,
    };
    let limit = query
        .limit
        .unwrap_or(100)
        .clamp(1, x0x::dm_requests::MAX_TOTAL_REQUESTS);
    let store = Arc::clone(&state.dm_requests);
    let now_ms = now_unix_ms();
    let result = crate::history::run_blocking(move || {
        store.list(
            sender_agent_id.as_deref(),
            sender_user_id.as_deref(),
            limit,
            now_ms,
        )
    })
    .await;
    match result {
        Ok(Ok(entries)) => {
            let summaries: Vec<x0x::dm_requests::DmRequestSummary> = entries
                .iter()
                .map(x0x::dm_requests::DmRequestEntry::to_summary)
                .collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "count": summaries.len(),
                    "requests": summaries,
                })),
            )
                .into_response()
        }
        Ok(Err(err)) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err).into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    }
}

fn parse_optional_json_body<T: serde::de::DeserializeOwned + Default>(
    body: &[u8],
) -> Result<T, String> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice::<T>(body).map_err(|e| format!("invalid JSON request body: {e}"))
}

async fn restore_claimed_request(
    store: Arc<x0x::dm_requests::DmRequestsStore>,
    entry: x0x::dm_requests::DmRequestEntry,
    reason: &'static str,
) -> bool {
    let id = entry.id.clone();
    match crate::history::run_blocking(move || store.restore(&entry)).await {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            tracing::warn!(
                request_id = %id,
                reason,
                error = %err,
                "failed to restore claimed dm_request row"
            );
            false
        }
        Err(err) => {
            tracing::warn!(
                request_id = %id,
                reason,
                error = %err,
                "failed to join restore task for claimed dm_request row"
            );
            false
        }
    }
}

const BLOCKED_SENDER_ACCEPT_ERROR: &str =
    "sender is blocked; unblock them via contacts (`x0x contacts update` / PATCH /contacts/:agent_id) first, or drop the request";

struct AcceptClaimedOutcome {
    accepted_ids: Vec<String>,
    failed_entries: Vec<serde_json::Value>,
    had_storage_failure: bool,
    had_revoked_failure: bool,
    had_blocked_failure: bool,
    promoted_sender: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreviousContactTrust {
    Absent,
    Existing {
        trust_level: TrustLevel,
        identity_type: IdentityType,
    },
}

async fn promote_unless_blocked(
    state: &AppState,
    sender: &x0x::identity::AgentId,
) -> Option<PreviousContactTrust> {
    let mut contacts = state.contacts.write().await;
    if contacts.trust_level(sender) == TrustLevel::Blocked || contacts.is_revoked(sender) {
        return None;
    }
    let previous = match contacts.get(sender) {
        Some(contact) => PreviousContactTrust::Existing {
            trust_level: contact.trust_level,
            identity_type: contact.identity_type,
        },
        None => PreviousContactTrust::Absent,
    };
    if !matches!(
        previous,
        PreviousContactTrust::Existing {
            trust_level: TrustLevel::Trusted,
            ..
        }
    ) {
        contacts.set_trust(sender, TrustLevel::Trusted);
    }
    Some(previous)
}

async fn revert_promotion_if_still_trusted(
    state: &AppState,
    sender: &x0x::identity::AgentId,
    previous: PreviousContactTrust,
) {
    let mut contacts = state.contacts.write().await;
    // Never overwrite a concurrent transition (such as Blocked) that landed during the commit await.
    if contacts.trust_level(sender) != TrustLevel::Trusted {
        return;
    }
    match previous {
        PreviousContactTrust::Absent => {
            let unchanged_placeholder = contacts.get(sender).is_some_and(|c| {
                c.label.is_none() && c.machines.is_empty() && c.dm_capabilities.is_none()
            }) && contacts.dm_allow(sender).is_none();
            if unchanged_placeholder {
                contacts.remove(sender);
            } else {
                contacts.set_trust(sender, TrustLevel::Unknown);
            }
        }
        PreviousContactTrust::Existing {
            trust_level: TrustLevel::Trusted,
            ..
        } => {}
        PreviousContactTrust::Existing {
            trust_level,
            identity_type,
        } => {
            contacts.set_trust(sender, trust_level);
            if identity_type == IdentityType::Anonymous
                && contacts
                    .get(sender)
                    .is_some_and(|c| c.identity_type == IdentityType::Known)
            {
                contacts.set_identity_type(sender, IdentityType::Anonymous);
            }
        }
    }
}

async fn accept_claimed_requests(
    state: &Arc<AppState>,
    entries: Vec<x0x::dm_requests::DmRequestEntry>,
    promote_sender: Option<x0x::identity::AgentId>,
) -> AcceptClaimedOutcome {
    let mut accepted_ids = Vec::with_capacity(entries.len());
    let mut failed_entries: Vec<serde_json::Value> = Vec::new();
    let mut had_storage_failure = false;
    let mut had_revoked_failure = false;
    let mut had_blocked_failure = false;
    let mut promoted_sender = false;
    for entry in entries {
        let Ok(entry_sender) = parse_agent_id_hex(&entry.sender_agent_id) else {
            had_storage_failure = true;
            failed_entries.push(serde_json::json!({
                "id": entry.id,
                "error": "invalid sender_agent_id",
            }));
            continue;
        };
        let Ok(entry_machine) = parse_machine_id_hex(&entry.sender_machine_id) else {
            had_storage_failure = true;
            failed_entries.push(serde_json::json!({
                "id": entry.id,
                "error": "invalid sender_machine_id",
            }));
            continue;
        };
        let entry_revoked = {
            let rev_arc = state.agent.revocation_set();
            let revoked = rev_arc.read().await;
            revoked.is_agent_revoked(&entry_sender)
                || revoked.is_machine_revoked(&entry_machine)
                || revoked.is_binding_revoked(&entry_sender, &entry_machine)
        };
        if entry_revoked {
            let restored = restore_claimed_request(
                Arc::clone(&state.dm_requests),
                entry.clone(),
                "revoked_sender_or_machine",
            )
            .await;
            had_revoked_failure = true;
            failed_entries.push(serde_json::json!({
                "id": entry.id,
                "error": "cannot accept request from a revoked sender or machine",
                "restored": restored,
            }));
            continue;
        }
        let mut msg_id_hex = None;
        let mut pending_promotion = None;
        let blocked_failure = if let Some(sender_agent_id) =
            promote_sender.filter(|_| !promoted_sender)
        {
            if entry_sender != sender_agent_id
                && state.contacts.read().await.trust_level(&entry_sender) == TrustLevel::Blocked
            {
                true
            } else if let Some(previous) = promote_unless_blocked(state, &sender_agent_id).await {
                // Check Blocked and promote under one write guard before history.record_committed
                // without holding the contacts lock across the history await.
                pending_promotion = Some((sender_agent_id, previous));
                false
            } else {
                true
            }
        } else {
            // Accepted limitation: None-promote callers use a pre-history read check only.
            let contacts = state.contacts.read().await;
            contacts.trust_level(&entry_sender) == TrustLevel::Blocked
                || promote_sender
                    .is_some_and(|sender| contacts.trust_level(&sender) == TrustLevel::Blocked)
        };
        if blocked_failure {
            let restored = restore_claimed_request(
                Arc::clone(&state.dm_requests),
                entry.clone(),
                "blocked_sender",
            )
            .await;
            had_blocked_failure = true;
            failed_entries.push(serde_json::json!({
                "id": entry.id,
                "error": BLOCKED_SENDER_ACCEPT_ERROR,
                "restored": restored,
            }));
            continue;
        }
        if let Some(history) = state.agent.history() {
            if !history.policy().suppresses_ordinary_dms() {
                let seen_at_ms = i64::try_from(now_unix_ms()).unwrap_or(i64::MAX);
                let received_at_ms = i64::try_from(entry.received_at_ms).unwrap_or(i64::MAX);
                let sent_at_ms = x0x::dm::effective_dm_history_sent_at_ms(
                    &entry.payload,
                    false,
                    received_at_ms,
                    received_at_ms.min(seen_at_ms),
                );
                let record = x0x::history::HistoryRecord {
                    msg_id: x0x::history::HistoryRecord::compute_inbound_request_msg_id(
                        &entry.sender_agent_id,
                        &entry.request_id,
                        &entry.payload,
                    ),
                    scope: x0x::history::Scope::Dm(entry.sender_agent_id.clone()),
                    author_agent: Some(entry.sender_agent_id.clone()),
                    author_machine: Some(entry.sender_machine_id.clone()),
                    author_pubkey: (!entry.sender_pubkey.is_empty())
                        .then_some(entry.sender_pubkey.clone()),
                    sent_at_ms,
                    seen_at_ms,
                    direction: x0x::history::Direction::Inbound,
                    content_type: entry.content_type.clone(),
                    payload: entry.payload.clone(),
                    signed_artifact: None,
                    signature: None,
                    sig_context: None,
                    provenance: x0x::history::Provenance::VerifiedEnvelope,
                    replace_key: None,
                    thread_root: None,
                    thread_parent: None,
                    ingress_sender_agent: Some(entry.sender_agent_id.clone()),
                    logical_request_id: Some(entry.request_id),
                };
                let computed_msg_id = hex::encode(record.msg_id);
                if let Err(err) = history.record_committed(record).await {
                    if let Some((sender_agent_id, previous)) = pending_promotion {
                        revert_promotion_if_still_trusted(state, &sender_agent_id, previous).await;
                    }
                    let restored = restore_claimed_request(
                        Arc::clone(&state.dm_requests),
                        entry.clone(),
                        "history_commit_failed",
                    )
                    .await;
                    had_storage_failure = true;
                    failed_entries.push(serde_json::json!({
                        "id": entry.id,
                        "error": format!("failed to commit accepted request to history: {err}"),
                        "restored": restored,
                    }));
                    continue;
                }
                msg_id_hex = Some(computed_msg_id);
            }
        }
        if let Some((sender_agent_id, _)) = pending_promotion {
            super::contacts::sync_contact_relationship(state, sender_agent_id).await;
            promoted_sender = true;
        }
        super::contacts::note_dm_interaction(state, entry_sender).await;
        let sender_verified = entry.protocol_version >= x0x::dm::DM_PROTOCOL_DURABLE_ACK
            && entry.origin_authenticated
            && ant_quic::MlDsaPublicKey::from_bytes(&entry.sender_pubkey)
                .ok()
                .is_some_and(|pk| x0x::identity::AgentId::from_public_key(&pk) == entry_sender);
        let owed_ack = sender_verified.then(|| x0x::dm_requests::OwedLateAck {
            sender_agent_id: entry_sender,
            sender_machine_id: entry_machine,
            request_id: entry.request_id,
            protocol_version: entry.protocol_version,
            binding: x0x::dm::DmDurableBindingDigest::accepted(
                entry.protocol_version,
                &entry.payload,
            ),
            expires_at_ms: entry.expires_at_ms,
            attempts: 0,
            connected_publishes: 0,
            last_attempt_ms: 0,
        });
        let committed = msg_id_hex.is_some();
        let subscribers = state
            .agent
            .direct_messaging()
            .handle_incoming_classified(
                entry_machine,
                entry_sender,
                entry.payload,
                entry.origin_authenticated,
                Some(x0x::trust::TrustDecision::Accept),
                None,
                Some(hex::encode(entry.request_id)),
                msg_id_hex,
                false,
            )
            .await;
        if let Some(owed_ack) = owed_ack.filter(|_| committed || subscribers > 0) {
            super::owed_late_acks::record_and_publish(state, owed_ack).await;
        }
        accepted_ids.push(entry.id);
    }
    if !accepted_ids.is_empty() {
        let _ = state.rider_wake_tx.send(());
    }
    AcceptClaimedOutcome {
        accepted_ids,
        failed_entries,
        had_storage_failure,
        had_revoked_failure,
        had_blocked_failure,
        promoted_sender,
    }
}

/// Drain and accept every queued DM request from `sender_agent_id` when the
/// durable owner promotes that sender to `Trusted`.
pub(super) async fn release_queued_dms_for_trusted_sender(
    state: &Arc<AppState>,
    sender_agent_id: x0x::identity::AgentId,
) -> usize {
    {
        let rev_arc = state.agent.revocation_set();
        if rev_arc.read().await.is_agent_revoked(&sender_agent_id) {
            return 0;
        }
    }
    let store = Arc::clone(&state.dm_requests);
    let sender_hex = hex::encode(sender_agent_id.0);
    let now_ms = now_unix_ms();
    let entries = match crate::history::run_blocking(move || {
        store.take_for_sender(&sender_hex, now_ms)
    })
    .await
    {
        Ok(Ok(entries)) => entries,
        Ok(Err(err)) => {
            tracing::warn!(
                sender = %hex::encode(sender_agent_id.0),
                error = %err,
                "failed to claim queued dm_requests on trust promotion"
            );
            return 0;
        }
        Err(err) => {
            tracing::warn!(
                sender = %hex::encode(sender_agent_id.0),
                error = %err,
                "failed to join claim task for queued dm_requests on trust promotion"
            );
            return 0;
        }
    };
    if entries.is_empty() {
        return 0;
    }
    let outcome = accept_claimed_requests(state, entries, None).await;
    if !outcome.failed_entries.is_empty() {
        tracing::warn!(
            sender = %hex::encode(sender_agent_id.0),
            accepted = outcome.accepted_ids.len(),
            failed = outcome.failed_entries.len(),
            "some queued dm_requests could not be released on trust promotion and remain queued"
        );
    }
    outcome.accepted_ids.len()
}

/// Accept the queued DM requests that `sender_agent_id`'s new DM-allow record
/// admits. A request held under another owner than the record's stays queued.
pub(in crate::server) async fn release_queued_dms_for_dm_allow(
    state: &Arc<AppState>,
    sender_agent_id: x0x::identity::AgentId,
) -> usize {
    let Some(record) = state.contacts.read().await.dm_allow(&sender_agent_id) else {
        return 0;
    };
    let now_ms = now_unix_ms();
    let store = Arc::clone(&state.dm_requests);
    let queued = crate::history::run_blocking(move || {
        store.list_for_sender_oldest_first(&hex::encode(sender_agent_id.0), now_ms)
    })
    .await;
    let queued = match queued {
        Ok(Ok(entries)) => entries,
        Ok(Err(error)) => {
            tracing::warn!(%error, "cannot read queued dm_requests for a DM-allow");
            return 0;
        }
        Err(error) => {
            tracing::warn!(%error, "cannot read queued dm_requests for a DM-allow");
            return 0;
        }
    };
    let mut admitted = Vec::new();
    for entry in queued {
        let Ok(machine) = parse_machine_id_hex(&entry.sender_machine_id) else {
            continue;
        };
        let owner_matches = record
            .owner
            .is_none_or(|owner| hex::encode(owner.0) == entry.sender_user_id);
        if owner_matches
            && state
                .agent
                .owner_trust()
                .local_dm_allow_eval(
                    &state.contacts,
                    state.agent.identity_discovery_cache().as_ref(),
                    state.agent.revocation_set().as_ref(),
                    &sender_agent_id,
                    &machine,
                    entry.origin_authenticated,
                )
                .await
                == crate::owner_trust::NonblockingEval::Done(true)
        {
            admitted.push(entry.id);
        }
    }
    if admitted.is_empty() {
        return 0;
    }
    let store = Arc::clone(&state.dm_requests);
    let claimed = crate::history::run_blocking(move || {
        let mut claimed = Vec::with_capacity(admitted.len());
        for id in admitted {
            match store.take_by_id(&id, now_ms) {
                Ok(Some(entry)) => claimed.push(entry),
                Ok(None) => {}
                // What is already claimed is out of the store and must still
                // be delivered; the rest stays queued.
                Err(error) => {
                    tracing::warn!(%error, "cannot claim a queued dm_request for a DM-allow");
                    break;
                }
            }
        }
        claimed
    })
    .await;
    let claimed = match claimed {
        Ok(claimed) => claimed,
        Err(error) => {
            tracing::warn!(%error, "cannot claim queued dm_requests for a DM-allow");
            return 0;
        }
    };
    let outcome = accept_claimed_requests(state, claimed, None).await;
    if !outcome.failed_entries.is_empty() {
        tracing::warn!(
            accepted = outcome.accepted_ids.len(),
            failed = outcome.failed_entries.len(),
            "some queued dm_requests could not be released on a DM-allow and remain queued"
        );
    }
    outcome.accepted_ids.len()
}

/// Put claimed requests back in the queue after `allow_dm` could not be
/// stored, and answer the caller. Nothing was delivered.
async fn refuse_allow_dm(
    state: &AppState,
    entries: Vec<x0x::dm_requests::DmRequestEntry>,
    error: &x0x::contacts::DmAllowError,
) -> axum::response::Response {
    for entry in entries {
        restore_claimed_request(Arc::clone(&state.dm_requests), entry, "allow_dm_failed").await;
    }
    match error {
        x0x::contacts::DmAllowError::Blocked => {
            api_error(StatusCode::CONFLICT, BLOCKED_SENDER_ACCEPT_ERROR).into_response()
        }
        x0x::contacts::DmAllowError::Storage(_) => {
            api_error(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response()
        }
    }
}

async fn grant_admits_queued_entry(
    state: &Arc<AppState>,
    grant: &x0x::share_grant::ShareGrant,
    entry: &x0x::dm_requests::DmRequestEntry,
    now_secs: u64,
) -> bool {
    if !entry.origin_authenticated {
        return false;
    }
    let Ok(entry_sender) = parse_agent_id_hex(&entry.sender_agent_id) else {
        return false;
    };
    let Ok(entry_machine) = parse_machine_id_hex(&entry.sender_machine_id) else {
        return false;
    };
    if let Some(bound) = x0x::dm_inbox::authenticated_machine_binding(
        state.agent.owner_trust().authenticated_bindings(),
        &entry_sender,
    )
    .await
    {
        if bound != entry_machine {
            return false;
        }
    }
    {
        let contacts = state.contacts.read().await;
        if contacts.is_revoked(&entry_sender) {
            return false;
        }
        let decision =
            x0x::trust::TrustEvaluator::new(&contacts).evaluate(&x0x::trust::TrustContext {
                agent_id: &entry_sender,
                machine_id: &entry_machine,
            });
        if matches!(
            decision,
            x0x::trust::TrustDecision::RejectBlocked
                | x0x::trust::TrustDecision::RejectMachineMismatch
        ) {
            return false;
        }
    }
    {
        let revoked_arc = state.agent.revocation_set();
        let revoked = revoked_arc.read().await;
        if revoked.revocation_resync_required()
            || revoked.is_agent_revoked(&entry_sender)
            || revoked.is_machine_revoked(&entry_machine)
            || revoked.is_binding_revoked(&entry_sender, &entry_machine)
            || revoked.is_share_grant_revoked(&grant.grant_id, &grant.owner)
        {
            return false;
        }
    }
    match grant.grantee {
        x0x::share_grant::Grantee::Agent(grantee_agent) => entry_sender == grantee_agent,
        x0x::share_grant::Grantee::User(grantee_user) => {
            let cached = {
                let cache_arc = state.agent.identity_discovery_cache();
                let cache = cache_arc.read().await;
                cache.get(&entry_sender).cloned()
            };
            if let Some(seen) = cached {
                return seen.agent_certificate.as_ref().is_some_and(|cert| {
                    x0x::owner_trust::certificate_chains_to_owner(
                        &grantee_user,
                        &entry_sender,
                        cert,
                        false,
                        now_secs,
                    )
                });
            }
            let Some(rt) = state.agent.owner_trust().evidence() else {
                return false;
            };
            if !rt.ready_now() {
                return false;
            }
            match rt.try_usable(entry_sender, entry_machine, now_secs.saturating_mul(1000)) {
                Ok(Some(view)) => view.certificate.as_ref().is_some_and(|cert| {
                    x0x::owner_trust::certificate_chains_to_owner(
                        &grantee_user,
                        &entry_sender,
                        cert,
                        false,
                        now_secs,
                    )
                }),
                Ok(None) | Err(()) => false,
            }
        }
    }
}

/// Drain and accept queued DM requests in `dm_requests.db` from senders newly
/// admitted by an active `dm` ShareGrant issued with the durable owner token.
pub(in crate::server) async fn release_queued_dms_for_grant(
    state: &Arc<AppState>,
    actor: &crate::server::rider_auth::ActorContext,
    grant: &x0x::share_grant::ShareGrant,
) -> usize {
    if !actor.is_durable_owner()
        || !grant.caps.contains(&x0x::share_grant::ShareCap::Dm)
        || !grant.agents.contains(&state.agent.agent_id())
    {
        return 0;
    }
    let now_ms = now_unix_ms();
    let now_secs = now_ms / 1000;
    if now_secs == 0 || !grant.is_active_at(now_secs) {
        return 0;
    }
    {
        let revoked_arc = state.agent.revocation_set();
        let revoked = revoked_arc.read().await;
        if revoked.revocation_resync_required()
            || revoked.is_agent_revoked(&state.agent.agent_id())
            || revoked.is_share_grant_revoked(&grant.grant_id, &grant.owner)
        {
            return 0;
        }
    }
    let store = Arc::clone(&state.dm_requests);
    let grantee = grant.grantee;
    let candidates = match crate::history::run_blocking(move || match grantee {
        x0x::share_grant::Grantee::Agent(agent_id) => {
            store.list_for_sender_oldest_first(&hex::encode(agent_id.0), now_ms)
        }
        x0x::share_grant::Grantee::User(user_id) => {
            let mut rows = store.list(
                None,
                Some(&hex::encode(user_id.0)),
                x0x::dm_requests::MAX_TOTAL_REQUESTS,
                now_ms,
            )?;
            rows.reverse();
            Ok(rows)
        }
    })
    .await
    {
        Ok(Ok(entries)) => entries,
        Ok(Err(err)) => {
            tracing::warn!(
                grant_id = %hex::encode(grant.grant_id),
                error = %err,
                "failed to query queued dm_requests on grant issue"
            );
            return 0;
        }
        Err(err) => {
            tracing::warn!(
                grant_id = %hex::encode(grant.grant_id),
                error = %err,
                "failed to join query task for queued dm_requests on grant issue"
            );
            return 0;
        }
    };
    if candidates.is_empty() {
        return 0;
    }
    let mut admitted_ids = Vec::new();
    for entry in &candidates {
        if grant_admits_queued_entry(state, grant, entry, now_secs).await {
            admitted_ids.push(entry.id.clone());
        }
    }
    if admitted_ids.is_empty() {
        return 0;
    }
    let claim_store = Arc::clone(&state.dm_requests);
    let claimed = match crate::history::run_blocking(move || {
        let mut out = Vec::with_capacity(admitted_ids.len());
        for id in admitted_ids {
            if let Some(entry) = claim_store.take_by_id(&id, now_ms)? {
                out.push(entry);
            }
        }
        Ok::<Vec<x0x::dm_requests::DmRequestEntry>, String>(out)
    })
    .await
    {
        Ok(Ok(entries)) => entries,
        Ok(Err(err)) => {
            tracing::warn!(
                grant_id = %hex::encode(grant.grant_id),
                error = %err,
                "failed to claim queued dm_requests on grant issue"
            );
            return 0;
        }
        Err(err) => {
            tracing::warn!(
                grant_id = %hex::encode(grant.grant_id),
                error = %err,
                "failed to join claim task for queued dm_requests on grant issue"
            );
            return 0;
        }
    };
    if claimed.is_empty() {
        return 0;
    }
    let outcome = accept_claimed_requests(state, claimed, None).await;
    if !outcome.failed_entries.is_empty() {
        tracing::warn!(
            grant_id = %hex::encode(grant.grant_id),
            accepted = outcome.accepted_ids.len(),
            failed = outcome.failed_entries.len(),
            "some queued dm_requests could not be released on grant issue and remain queued"
        );
    }
    outcome.accepted_ids.len()
}

/// `POST /direct/requests/:id/accept` — approve a pending DM request,
/// optionally promoting the sender to `Contact::Trusted` or allowing its
/// future DMs without trust (`allow_dm`), committing the payload to
/// `history.db`, and fanning it out to live DM subscribers (durable owner
/// token only).
pub(in crate::server) async fn direct_requests_accept(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    axum::extract::Path(id): axum::extract::Path<String>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    if !actor.is_durable_owner() {
        return api_error(
            StatusCode::FORBIDDEN,
            "owner-admin endpoints require the durable API token (not a session token)",
        )
        .into_response();
    }
    if !valid_hex_id(&id, 32) {
        return api_error(StatusCode::BAD_REQUEST, "request id must be 32 hex chars")
            .into_response();
    }
    let req = match parse_optional_json_body::<AcceptDirectRequestBody>(&body) {
        Ok(req) => req,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err).into_response(),
    };
    let id = id.to_ascii_lowercase();
    let trust_sender = req.trust_sender.unwrap_or(false);
    let human_scope = req.scope == AcceptDirectRequestScope::Human;
    if human_scope && (trust_sender || req.allow_dm) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "scope \"human\" cannot be combined with trust_sender or allow_dm",
        )
        .into_response();
    }
    if trust_sender && req.allow_dm {
        return api_error(
            StatusCode::BAD_REQUEST,
            "allow_dm and trust_sender cannot both be true: a Trusted sender's DMs are already accepted",
        )
        .into_response();
    }
    let now_ms = now_unix_ms();

    let store = Arc::clone(&state.dm_requests);
    let lookup_id = id.clone();
    let peeked = match crate::history::run_blocking(move || store.get(&lookup_id, now_ms)).await {
        Ok(Ok(Some(entry))) => entry,
        Ok(Ok(None)) => {
            return api_error(StatusCode::NOT_FOUND, "direct request not found").into_response();
        }
        Ok(Err(err)) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err).into_response(),
        Err(err) => {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response();
        }
    };

    let Ok(sender_agent_id) = parse_agent_id_hex(&peeked.sender_agent_id) else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "stored request carries invalid sender_agent_id",
        )
        .into_response();
    };
    let Ok(sender_machine_id) = parse_machine_id_hex(&peeked.sender_machine_id) else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "stored request carries invalid sender_machine_id",
        )
        .into_response();
    };

    {
        let rev_arc = state.agent.revocation_set();
        let revoked = rev_arc.read().await;
        if revoked.is_agent_revoked(&sender_agent_id)
            || revoked.is_machine_revoked(&sender_machine_id)
            || revoked.is_binding_revoked(&sender_agent_id, &sender_machine_id)
        {
            return api_error(
                StatusCode::FORBIDDEN,
                "cannot accept request from a revoked sender or machine",
            )
            .into_response();
        }
    }
    if state.contacts.read().await.trust_level(&sender_agent_id) == TrustLevel::Blocked {
        return api_error(StatusCode::CONFLICT, BLOCKED_SENDER_ACCEPT_ERROR).into_response();
    }
    let allow_owner = if req.allow_dm {
        let owner = hex::decode(&peeked.sender_user_id)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(x0x::identity::UserId);
        if owner.is_none() {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored request carries invalid sender_user_id",
            )
            .into_response();
        }
        owner
    } else {
        None
    };

    let human_target = if human_scope {
        if !peeked.origin_authenticated {
            return api_error(
                StatusCode::FORBIDDEN,
                "cannot allow human trust from an unauthenticated request origin",
            )
            .into_response();
        }
        let user_id = match x0x::user_trust::parse_user_trust_key(&peeked.sender_user_id) {
            Ok(id) => id,
            Err(_) => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "stored request does not carry a valid sender_user_id for scope \"human\"",
                )
                .into_response();
            }
        };
        let Some(sync) = state.owner_sync.as_ref() else {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "owner_sync is unavailable")
                .into_response();
        };
        let Some(owner) = state.agent.identity().user_keypair() else {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "owner user.key is unavailable",
            )
            .into_response();
        };
        if user_id == owner.user_id().0 {
            return api_error(
                StatusCode::BAD_REQUEST,
                "cannot allow local owner user_id with scope \"human\"",
            )
            .into_response();
        }
        if matches!(
            sync.store().user_trust_index().await.get(&user_id),
            Some(x0x::user_trust::UserTrustState::Blocked { .. })
        ) {
            return api_error(
                StatusCode::CONFLICT,
                "cannot allow a blocked human via direct request accept; unblock via PUT /trust/users/:user_id",
            )
            .into_response();
        }
        Some((user_id, peeked.sender_user_id.clone()))
    } else {
        None
    };

    // Atomically claim and remove the pending row(s) before mutating trust or
    // replaying so concurrent accept calls cannot double-deliver to SSE/WS/webhooks.
    let (target, entries) = if req.accept_all_from_sender {
        let store = Arc::clone(&state.dm_requests);
        let claim_id = id.clone();
        match crate::history::run_blocking(move || store.take_for_sender_by_id(&claim_id, now_ms))
            .await
        {
            Ok(Ok(Some(claimed))) => claimed,
            Ok(Ok(None)) => {
                return api_error(StatusCode::NOT_FOUND, "direct request not found")
                    .into_response();
            }
            Ok(Err(err)) => {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, err).into_response();
            }
            Err(err) => {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
                    .into_response();
            }
        }
    } else {
        let store = Arc::clone(&state.dm_requests);
        let claim_id = id.clone();
        match crate::history::run_blocking(move || store.take_by_id(&claim_id, now_ms)).await {
            Ok(Ok(Some(entry))) => (entry.clone(), vec![entry]),
            Ok(Ok(None)) => {
                return api_error(StatusCode::NOT_FOUND, "direct request not found")
                    .into_response();
            }
            Ok(Err(err)) => {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, err).into_response();
            }
            Err(err) => {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
                    .into_response();
            }
        }
    };

    let human_user_id_hex = if let Some((user_id, uid_hex)) = human_target {
        let Some(sync) = state.owner_sync.as_ref() else {
            for entry in entries {
                restore_claimed_request(
                    Arc::clone(&state.dm_requests),
                    entry,
                    "owner_sync_unavailable",
                )
                .await;
            }
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "owner_sync is unavailable")
                .into_response();
        };
        let Some(owner) = state.agent.identity().user_keypair() else {
            for entry in entries {
                restore_claimed_request(
                    Arc::clone(&state.dm_requests),
                    entry,
                    "owner_key_unavailable",
                )
                .await;
            }
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "owner user.key is unavailable",
            )
            .into_response();
        };
        let existing = sync.store().user_trust_index().await.get(&user_id).cloned();
        match existing {
            Some(x0x::user_trust::UserTrustState::Blocked { .. }) => {
                for entry in entries {
                    restore_claimed_request(
                        Arc::clone(&state.dm_requests),
                        entry,
                        "human_trust_blocked",
                    )
                    .await;
                }
                return api_error(
                    StatusCode::CONFLICT,
                    "cannot allow a blocked human via direct request accept; unblock via PUT /trust/users/:user_id",
                )
                .into_response();
            }
            Some(x0x::user_trust::UserTrustState::Allowed { .. }) => Some(uid_hex),
            Some(x0x::user_trust::UserTrustState::Removed { .. }) | None => {
                let desired = x0x::user_trust::UserTrustState::Allowed {
                    user_id,
                    label: None,
                    allowed_at_ms: 0,
                };
                if let Err(err) = sync
                    .store()
                    .mint_user_trust(&desired, owner, state.agent.machine_id())
                    .await
                {
                    for entry in entries {
                        restore_claimed_request(
                            Arc::clone(&state.dm_requests),
                            entry,
                            "user_trust_mint_failed",
                        )
                        .await;
                    }
                    return crate::server::routes::user_trust_sync_error(err);
                }
                Some(uid_hex)
            }
        }
    } else {
        None
    };

    // Stored before the replay: the sender can answer the late ACK at once,
    // and that message must find the record.
    let allow = if let Some(owner) = allow_owner {
        let stored = state
            .contacts
            .write()
            .await
            .allow_dm(&sender_agent_id, Some(owner));
        match stored {
            Ok(allow) => Some(allow),
            Err(error) => return refuse_allow_dm(&state, entries, &error).await,
        }
    } else {
        None
    };

    let outcome =
        accept_claimed_requests(&state, entries, trust_sender.then_some(sender_agent_id)).await;

    let dm_allowed = allow.is_some() && !outcome.accepted_ids.is_empty();
    if let Some((written, previous)) = allow.filter(|_| !dm_allowed) {
        if let Err(error) = state
            .contacts
            .write()
            .await
            .undo_allow_dm(&written, previous)
        {
            tracing::warn!(%error, "cannot save the removal of a DM-allow after a failed accept");
        }
    }

    if !outcome.accepted_ids.is_empty() {
        let mut event = serde_json::json!({
            "id": id,
            "accepted_ids": outcome.accepted_ids,
            "accepted_count": outcome.accepted_ids.len(),
            "sender_agent_id": target.sender_agent_id,
            "trusted_sender": outcome.promoted_sender,
            "dm_allowed": dm_allowed,
        });
        if let Some(ref uid_hex) = human_user_id_hex {
            event["user_trust_allowed"] = serde_json::json!(true);
            event["user_id"] = serde_json::json!(uid_hex);
        }
        let _ = state.broadcast_tx.send(crate::server::sse::SseEvent {
            event_type: DIRECT_REQUEST_ACCEPTED_EVENT.to_string(),
            data: event,
        });
    }

    if !outcome.failed_entries.is_empty() {
        let (status, error_msg) = if outcome.had_storage_failure {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "one or more accepted requests failed to commit to history",
            )
        } else if outcome.had_revoked_failure {
            (
                StatusCode::FORBIDDEN,
                "one or more requests came from a revoked sender or machine",
            )
        } else if outcome.had_blocked_failure {
            (StatusCode::CONFLICT, BLOCKED_SENDER_ACCEPT_ERROR)
        } else {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "one or more accepted requests failed",
            )
        };
        let mut body = serde_json::json!({
            "ok": false,
            "error": error_msg,
            "accepted_ids": outcome.accepted_ids,
            "accepted_count": outcome.accepted_ids.len(),
            "failed": outcome.failed_entries,
            "sender_agent_id": target.sender_agent_id,
            "trusted_sender": outcome.promoted_sender,
            "dm_allowed": dm_allowed,
        });
        if let Some(ref uid_hex) = human_user_id_hex {
            body["user_trust_allowed"] = serde_json::json!(true);
            body["user_id"] = serde_json::json!(uid_hex);
        }
        return (status, Json(body)).into_response();
    }

    let mut body = serde_json::json!({
        "ok": true,
        "accepted_ids": outcome.accepted_ids,
        "accepted_count": outcome.accepted_ids.len(),
        "sender_agent_id": target.sender_agent_id,
        "trusted_sender": outcome.promoted_sender,
        "dm_allowed": dm_allowed,
    });
    if let Some(uid_hex) = human_user_id_hex {
        body["user_trust_allowed"] = serde_json::json!(true);
        body["user_id"] = serde_json::json!(uid_hex);
    }
    (StatusCode::OK, Json(body)).into_response()
}

/// `DELETE /direct/requests/:id` — drop a pending DM request without
/// delivering it to history, SSE/WS, riders, or wake (durable owner token only).
pub(in crate::server) async fn direct_requests_drop(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    axum::extract::Path(id): axum::extract::Path<String>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    if !actor.is_durable_owner() {
        return api_error(
            StatusCode::FORBIDDEN,
            "owner-admin endpoints require the durable API token (not a session token)",
        )
        .into_response();
    }
    if !valid_hex_id(&id, 32) {
        return api_error(StatusCode::BAD_REQUEST, "request id must be 32 hex chars")
            .into_response();
    }
    let req = match parse_optional_json_body::<DropDirectRequestBody>(&body) {
        Ok(req) => req,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err).into_response(),
    };
    let id = id.to_ascii_lowercase();

    let store = Arc::clone(&state.dm_requests);
    let delete_id = id.clone();
    let deleted = match crate::history::run_blocking(move || store.delete_by_id(&delete_id)).await {
        Ok(Ok(Some(entry))) => entry,
        Ok(Ok(None)) => {
            return api_error(StatusCode::NOT_FOUND, "direct request not found").into_response();
        }
        Ok(Err(err)) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err).into_response(),
        Err(err) => {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response();
        }
    };

    if req.block_sender {
        if let Ok(sender_agent_id) = parse_agent_id_hex(&deleted.sender_agent_id) {
            state
                .contacts
                .write()
                .await
                .set_trust(&sender_agent_id, TrustLevel::Blocked);
            super::contacts::sync_contact_relationship(&state, sender_agent_id).await;
        }
        let store = Arc::clone(&state.dm_requests);
        let sender_hex = deleted.sender_agent_id.clone();
        match crate::history::run_blocking(move || store.delete_for_sender(&sender_hex)).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, err).into_response();
            }
            Err(err) => {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
                    .into_response();
            }
        }
    }

    let _ = state.broadcast_tx.send(crate::server::sse::SseEvent {
        event_type: DIRECT_REQUEST_DROPPED_EVENT.to_string(),
        data: serde_json::json!({
            "id": deleted.id,
            "dropped_id": deleted.id,
            "sender_agent_id": deleted.sender_agent_id,
            "blocked_sender": req.block_sender,
        }),
    });

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "dropped_id": deleted.id,
            "sender_agent_id": deleted.sender_agent_id,
            "blocked_sender": req.block_sender,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    /// #2879: the sender opt-in is off by default and stops the request before
    /// the agent. With it on, the capability check still fails closed.
    #[tokio::test]
    async fn direct_typing_requires_the_sender_opt_in() -> anyhow::Result<()> {
        use axum::response::IntoResponse as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let request = |active| super::DirectTypingRequest {
            agent_id: "ab".repeat(32),
            active,
        };
        assert!(!state.typing_indicators_enabled);
        let owner = crate::server::rider_auth::ActorContext::Owner { durable: true };
        let response = super::direct_typing(
            axum::extract::State(std::sync::Arc::clone(&state)),
            axum::extract::Extension(owner),
            axum::Json(request(None)),
        )
        .await
        .into_response();
        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), 4096).await?;
        let body: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(body["error"], "typing_indicators_disabled");

        let (status, body) = super::send_typing(&state, &request(Some(true))).await;
        assert_eq!(status, axum::http::StatusCode::CONFLICT);
        assert_eq!(body.0["error"], "recipient_capability_unavailable");
        Ok(())
    }

    /// N12 round 2 pin: the static production-prefix table the raw dispatch
    /// consults before the DM inbox exists must cover every prefix the
    /// inbox registers in `start_dm_inbox_when_gossip_ready` — including
    /// the server-layer bootstrap prefix, whose literal the crate-level
    /// table repeats (dm_inbox cannot import from the server layer). A
    /// future route added to the inbox must be added to the table too.
    #[test]
    fn production_typed_prefix_table_covers_every_inbox_route_prefix() {
        for prefix in [
            x0x::exec::EXEC_DM_PREFIX,
            x0x::dm_inbox::GROUP_PREDECESSOR_RELAY_DM_PREFIX,
            x0x::share_grant::SHARE_GRANT_DM_PREFIX,
            x0x::history::classify::GROUP_PUBLIC_MESSAGE_DM_PREFIX,
            x0x::history::classify::KV_STORE_DELTA_DM_PREFIX,
            crate::server::routes::public_group_bootstrap_outbox::PUBLIC_GROUP_BOOTSTRAP_DM_PREFIX,
        ] {
            let mut payload = prefix.to_vec();
            payload.extend_from_slice(b"pin");
            assert!(
                x0x::dm_inbox::recognized_production_typed_prefix(&payload),
                "the static table must recognize the production prefix {:?}",
                String::from_utf8_lossy(prefix)
            );
        }
        // And nothing else: a random ordinary payload is not a protocol frame.
        assert!(!x0x::dm_inbox::recognized_production_typed_prefix(
            b"just an ordinary DM"
        ));
    }

    use super::*;

    #[test]
    fn recipient_rejected_hint_reason_constants_match_dm_inbox() {
        assert_eq!(
            x0x_api::dm_hints::DM_ACK_REASON_QUEUED_PENDING_APPROVAL,
            x0x::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL
        );
        assert_eq!(
            x0x_api::dm_hints::DM_ACK_REASON_REJECT_UNVERIFIED_SENDER,
            x0x::dm_inbox::DM_ACK_REASON_REJECT_UNVERIFIED_SENDER
        );
        assert_eq!(
            recipient_rejected_hint(x0x::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL),
            x0x_api::dm_hints::recipient_rejected_hint("queued_pending_approval")
        );
        assert_eq!(
            recipient_rejected_hint(x0x::dm_inbox::DM_ACK_REASON_REJECT_UNVERIFIED_SENDER),
            x0x_api::dm_hints::recipient_rejected_hint("reject_unverified_sender")
        );
        assert_eq!(recipient_rejected_hint("reject_blocked"), None);
    }

    #[test]
    fn dm_send_failure_log_level_keeps_error_for_server_faults_only() {
        use x0x::dm::DmError;
        // Routine gate / peer-state outcomes must NOT log at ERROR. Under the
        // 0.64 DM gate, a DM to any not-yet-trusted peer returns
        // `recipient_rejected` (403), so ERROR here would flood the log.
        for e in [
            DmError::RecipientRejected {
                reason: "reject_unverified_sender".to_string(),
            },
            DmError::AckSemanticsUnavailable("no v2 advert".to_string()),
            DmError::RecipientKeyUnavailable("no key".to_string()),
            DmError::IdempotencyConflict("reused".to_string()),
            DmError::RecipientUpgradeRequired { capability: "cap" },
            DmError::PayloadTooLarge {
                len: 1,
                max: 0,
                limit: x0x::dm::DmPayloadLimit::LocalGossip,
            },
        ] {
            let (status, kind) = dm_error_status_code(&e);
            assert_eq!(
                dm_send_failure_log_level(status),
                tracing::Level::DEBUG,
                "{kind} ({status}) is a routine per-request outcome and must log at DEBUG",
            );
        }
        // Transport / peer conditions are WARN, not ERROR.
        for e in [
            DmError::PeerLikelyOffline {
                phi: 9.0,
                last_seen_ms_ago: Some(1000),
            },
            DmError::RecipientUndiscovered("gap".to_string()),
            DmError::NoConnectivity("none".to_string()),
        ] {
            let (status, kind) = dm_error_status_code(&e);
            assert_eq!(
                dm_send_failure_log_level(status),
                tracing::Level::WARN,
                "{kind} ({status}) is a transient peer/transport condition and must log at WARN",
            );
        }
        // Only this daemon's own 500-class faults keep ERROR.
        for e in [
            DmError::EnvelopeConstruction("sign failed".to_string()),
            DmError::PublishFailed("no route".to_string()),
            DmError::RelayBuildFailed("bad relay".to_string()),
        ] {
            let (status, kind) = dm_error_status_code(&e);
            assert_eq!(
                dm_send_failure_log_level(status),
                tracing::Level::ERROR,
                "{kind} ({status}) is a server-side fault and must stay ERROR",
            );
        }
    }

    #[test]
    fn direct_message_send_config_prefers_receive_acked_raw_quic() {
        let config = direct_message_send_config();
        assert!(config.require_gossip_ack);
        assert!(config.prefer_raw_quic_if_connected);
        // #2187: the product path dials for its preferred raw attempt.
        assert!(config.dial_for_raw_quic);
        // Raw-QUIC preference must be loss-detecting (receive-pipeline ACK), or
        // a send into a superseded connection reports Ok, the retry never
        // fires, and the recipient's app never sees the message.
        assert_eq!(
            config.raw_quic_receive_ack_timeout,
            Some(Duration::from_secs(8))
        );
    }

    #[test]
    fn treekem_catchup_send_config_stops_fallback_on_raw_error() {
        let config = treekem_catchup_send_config();
        assert!(config.prefer_raw_quic_if_connected);
        assert!(config.dial_for_raw_quic);
        assert!(config.stop_fallback_on_raw_error);
        assert!(!config.require_durable_app_ack);
        assert_eq!(
            config.raw_quic_receive_ack_timeout,
            Some(Duration::from_secs(8))
        );
    }

    fn test_agent_id(byte: u8) -> x0x::identity::AgentId {
        x0x::identity::AgentId([byte; 32])
    }

    fn parse_request(value: serde_json::Value) -> DirectSendRequest {
        serde_json::from_value(value).expect("direct-send request should deserialize")
    }

    fn config_for(value: serde_json::Value) -> Result<x0x::dm::DmSendConfig, StatusCode> {
        direct_send_config_for_request(&parse_request(value), test_agent_id(1), test_agent_id(2))
            .map_err(|rejection| rejection.status)
    }

    fn config_ok(value: serde_json::Value) -> x0x::dm::DmSendConfig {
        config_for(value).expect("request should be accepted")
    }

    #[test]
    fn direct_send_request_preserves_raw_quic_default_unless_explicitly_overridden() {
        assert!(
            config_ok(serde_json::json!({ "agent_id": "00".repeat(32), "payload": "" }))
                .prefer_raw_quic_if_connected
        );
        assert!(
            !config_ok(serde_json::json!({
                "agent_id": "00".repeat(32),
                "payload": "",
                "prefer_raw_quic_if_connected": false
            }))
            .prefer_raw_quic_if_connected
        );
    }

    /// ADR 0030 §4: this product surface promises a durable receipt unless the
    /// caller says otherwise. The whole bug class this ADR exists to kill is a
    /// product believing `ok: true` meant "committed" when it meant "enqueued";
    /// defaulting to `false` here would restore it while the docs claimed
    /// otherwise.
    #[test]
    fn product_rest_sends_are_durable_unless_the_caller_opts_out() {
        assert!(
            config_ok(serde_json::json!({ "agent_id": "00".repeat(32), "payload": "" }))
                .require_durable_app_ack,
            "omitting require_durable_app_ack must select the product default (true)"
        );
        assert!(
            !config_ok(serde_json::json!({
                "agent_id": "00".repeat(32),
                "payload": "",
                "require_durable_app_ack": false
            }))
            .require_durable_app_ack,
            "an explicit false is the documented opt-out and must reach the config"
        );
    }

    /// ADR 0030 §4 classifies WS and daemon control-plane sends as the internal
    /// tier. They share `direct_message_send_config` with this route, so the
    /// product default must live in the request-scoped builder — flipping it in
    /// the shared helper would silently make every welcome blob and TreeKEM
    /// message a strict send, which v0.37.0 already showed causes livelock.
    #[test]
    fn the_shared_internal_send_config_stays_v1() {
        assert!(!direct_message_send_config().require_durable_app_ack);
    }

    /// ADR 0030 §4 requires the removal of `require_gossip_ack` to be
    /// *announced*. Accepting it as a no-op is the failure mode the ADR names
    /// explicitly: a caller asking for fire-and-forget would get a blocking
    /// durable send and no signal that its request was reinterpreted.
    #[test]
    fn require_gossip_ack_is_rejected_in_any_form_not_silently_accepted() {
        for value in [
            serde_json::json!(false),
            serde_json::json!(true),
            serde_json::json!("maybe"),
        ] {
            let rejection = direct_send_config_for_request(
                &parse_request(serde_json::json!({
                    "agent_id": "00".repeat(32),
                    "payload": "",
                    "require_gossip_ack": value
                })),
                test_agent_id(1),
                test_agent_id(2),
            )
            .expect_err("setting the removed field must be refused");
            assert_eq!(rejection.status, StatusCode::BAD_REQUEST);
            assert_eq!(rejection.code, "require_gossip_ack_removed");
        }

        assert!(
            config_for(serde_json::json!({ "agent_id": "00".repeat(32), "payload": "" })).is_ok(),
            "omitting the field is the correct way to send and must stay accepted"
        );
        // An explicit JSON null asks for nothing, exactly like omission, and
        // serde treats it that way for every other optional field on this
        // body. Rejecting it would punish clients that serialize their whole
        // struct with nulls rather than clients that still want the old
        // behaviour.
        assert!(config_for(serde_json::json!({
            "agent_id": "00".repeat(32),
            "payload": "",
            "require_gossip_ack": null
        }))
        .is_ok());
    }

    /// The point of `logical_id` is that a retry — including one issued by a
    /// different process after a restart — resolves to the *same* wire request
    /// id, so the recipient re-ACKs rather than storing a second copy. A
    /// derivation that mixed in time, randomness, or payload bytes would look
    /// fine in a single-shot test and silently deliver duplicates in the field.
    #[test]
    fn logical_id_derives_a_stable_request_id_bound_to_the_directed_pair() {
        let request = |logical_id: &str, payload: &str| {
            parse_request(serde_json::json!({
                "agent_id": "00".repeat(32),
                "payload": payload,
                "logical_id": logical_id
            }))
        };
        let derive = |logical_id: &str, payload: &str, recipient: u8| {
            direct_send_config_for_request(
                &request(logical_id, payload),
                test_agent_id(1),
                test_agent_id(recipient),
            )
            .expect("valid logical_id should be accepted")
            .logical_request_id
            .expect("a logical_id must populate logical_request_id")
        };

        let first = derive("order-42", "", 2);
        assert_eq!(
            first,
            derive("order-42", "aGVsbG8=", 2),
            "the same token to the same peer is one logical request whatever the bytes"
        );
        assert_ne!(
            first,
            derive("order-43", "", 2),
            "distinct tokens must not collide"
        );
        assert_ne!(
            first,
            derive("order-42", "", 3),
            "one token fanned out to two peers must not share a sender-side ACK waiter"
        );

        assert!(
            config_ok(serde_json::json!({ "agent_id": "00".repeat(32), "payload": "" }))
                .logical_request_id
                .is_none(),
            "omitting logical_id must keep the fresh-random-id behaviour"
        );
    }

    /// ADR 0030 slice 4 review: `logical_id` is only honoured by the durable
    /// receiver path, so pairing it with the opt-out would hand back an
    /// at-least-once retry identity that nothing enforces. Refused rather than
    /// documented as a no-op — a caller who asked for idempotency and silently
    /// got fire-and-forget has no way to discover it until duplicates appear.
    #[test]
    fn a_logical_id_without_durable_delivery_is_refused_not_ignored() {
        let rejection = direct_send_config_for_request(
            &parse_request(serde_json::json!({
                "agent_id": "00".repeat(32),
                "payload": "",
                "logical_id": "order-42",
                "require_durable_app_ack": false
            })),
            test_agent_id(1),
            test_agent_id(2),
        )
        .expect_err("logical_id with the durable opt-out must be refused");
        assert_eq!(rejection.status, StatusCode::BAD_REQUEST);
        assert_eq!(rejection.code, "logical_id_requires_durable_ack");

        // Each half alone stays valid — the refusal is about the combination.
        assert!(config_for(serde_json::json!({
            "agent_id": "00".repeat(32),
            "payload": "",
            "logical_id": "order-42"
        }))
        .is_ok());
        assert!(config_for(serde_json::json!({
            "agent_id": "00".repeat(32),
            "payload": "",
            "require_durable_app_ack": false
        }))
        .is_ok());
    }

    /// A rejected token must not reach the send path at all: silently dropping
    /// an unusable `logical_id` would hand the caller a fresh random id and the
    /// at-least-once retry identity they asked for would not exist.
    #[test]
    fn a_malformed_logical_id_is_refused_rather_than_ignored() {
        for bad in ["", "Order-42", "order 42", "order/42", &"a".repeat(129)] {
            let rejection = direct_send_config_for_request(
                &parse_request(serde_json::json!({
                    "agent_id": "00".repeat(32),
                    "payload": "",
                    "logical_id": bad
                })),
                test_agent_id(1),
                test_agent_id(2),
            )
            .err()
            .unwrap_or_else(|| panic!("logical_id {bad:?} must be refused"));
            assert_eq!(rejection.status, StatusCode::BAD_REQUEST);
            assert_eq!(rejection.code, "invalid_logical_id");
        }
        assert!(config_for(serde_json::json!({
            "agent_id": "00".repeat(32),
            "payload": "",
            "logical_id": &"a".repeat(128)
        }))
        .is_ok());
    }

    /// #336 phase 1: a timeout 504 must keep status/`error`/`detail` and
    /// name which of the three stages ate the budget.
    #[test]
    fn timeout_504_body_exports_stage_timers_without_changing_detail() {
        let stages = x0x::dm::DurableSendStages {
            strict_gate_ms: 12_000,
            publish_ms: 500,
            ack_wait_ms: 4_500,
            elapsed_ms: 17_000,
        };
        let err = x0x::dm::DmError::Timeout {
            retries: 1,
            elapsed: Duration::from_secs(16),
            reason: x0x::dm::TimeoutReason::AckTimeout,
            stages: Some(stages),
        };
        let mut body = dm_error_body("timeout", &err);
        assert_eq!(body["ok"], false);
        assert_eq!(body["error"], "timeout");
        assert_eq!(body["reason"], "ack_timeout");
        assert_eq!(
            body["detail"], "timed out after 1 retries over 16s",
            "detail must stay the existing Display contract"
        );
        assert_eq!(body["strict_gate_ms"], 12_000);
        assert_eq!(body["publish_ms"], 500);
        assert_eq!(body["ack_wait_ms"], 4_500);
        assert_eq!(body["elapsed_ms"], 17_000);
        assert_eq!(body["budget_stage"], "strict_gate_ms");
        attach_recipient_ack_diagnostics(&mut body, Some(12), 3);
        assert_eq!(body["last_ack_publish_ms"], 12);
        assert_eq!(body["ack_publish_route_failed"], 3);

        let bare = x0x::dm::DmError::Timeout {
            retries: 1,
            elapsed: Duration::from_secs(16),
            reason: x0x::dm::TimeoutReason::Deadline,
            stages: None,
        };
        let bare_body = dm_error_body("timeout", &bare);
        assert!(bare_body.get("strict_gate_ms").is_none());
        assert_eq!(bare_body["error"], "timeout");
        assert_eq!(bare_body["reason"], "deadline");
    }

    #[test]
    fn c5c_ack_diagnostics_are_present_on_200_and_504_bodies() {
        let mut ok = serde_json::json!({ "ok": true, "path": "gossip_inbox" });
        attach_recipient_ack_diagnostics(&mut ok, None, 0);
        assert_eq!(ok["last_ack_publish_ms"], serde_json::Value::Null);
        assert_eq!(ok["ack_publish_route_failed"], 0);

        let err = x0x::dm::DmError::Timeout {
            retries: 1,
            elapsed: Duration::from_secs(16),
            reason: x0x::dm::TimeoutReason::AckTimeout,
            stages: None,
        };
        let mut timeout = dm_error_body("timeout", &err);
        attach_recipient_ack_diagnostics(&mut timeout, Some(7), 1);
        assert_eq!(timeout["last_ack_publish_ms"], 7);
        assert_eq!(timeout["ack_publish_route_failed"], 1);
        assert_eq!(timeout["error"], "timeout");
    }

    /// #1815 Greptile P2: `POST /direct/send` maps a denied (agent, machine)
    /// pairing to HTTP 403 with `ok: false` and the stable error code
    /// `recipient_pairing_denied`. Clients use this response to tell a
    /// policy refusal apart from a server fault. The lib test
    /// `send_direct_reports_a_denied_pairing_as_recipient_pairing_denied`
    /// pins the typed `DmError`; this test pins the HTTP mapping.
    #[tokio::test]
    async fn direct_send_denied_pairing_is_403_recipient_pairing_denied() {
        use base64::Engine as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let recipient = x0x::identity::AgentKeypair::generate().expect("recipient keygen");
        let machine = x0x::identity::MachineKeypair::generate().expect("machine keygen");
        let now = x0x::dm::now_unix_ms() / 1_000;
        state
            .agent
            .insert_discovered_agent_for_testing(x0x::DiscoveredAgent {
                self_name: None,
                cert_digest: None,
                agent_id: recipient.agent_id(),
                machine_id: machine.machine_id(),
                user_id: None,
                addresses: Vec::new(),
                announced_at: now,
                last_seen: now,
                machine_public_key: machine.public_key().as_bytes().to_vec(),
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
        // Check B: retire the (recipient, machine) binding.
        assert!(state
            .agent
            .revocation_set()
            .write()
            .await
            .union_bundle_retired(&[x0x::revocation::AgentMachineBinding {
                agent: recipient.agent_id(),
                machine: machine.machine_id(),
                move_epoch: 1,
            }]));

        let response = direct_send(
            State(Arc::clone(&state)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Json(DirectSendRequest {
                agent_id: hex::encode(recipient.agent_id().as_bytes()),
                payload: base64::engine::general_purpose::STANDARD.encode(b"denied"),
                prefer_raw_quic_if_connected: None,
                raw_quic_receive_ack_ms: None,
                stop_fallback_on_raw_error: false,
                require_gossip: false,
                require_gossip_ack: None,
                require_ack_ms: None,
                require_durable_app_ack: None,
                logical_id: None,
                deliver_until_ms: None,
                ack_timeout_ms: None,
                queue_on_ack_timeout_ms: None,
                target_sub_agent_id: None,
            }),
        )
        .await
        .into_response();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read response body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("decode response body");
        assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
        assert_eq!(body["ok"], false, "body: {body}");
        assert_eq!(body["error"], "recipient_pairing_denied", "body: {body}");
    }

    /// #1597 item 4 (ADR 0110 §3, D70): `POST /direct/send` to an agent
    /// whose machine is revoked answers HTTP 403 with the stable error code
    /// `recipient_machine_revoked`, which names the machine revocation
    /// (a binding revocation keeps `recipient_pairing_denied`). The lib
    /// test `send_direct_reports_a_revoked_machine_as_recipient_machine_revoked`
    /// pins the typed `DmError` through the real revocation path (eviction
    /// included); this test pins only the HTTP mapping, so it inserts the
    /// record into the set directly and keeps the discovery entry.
    #[tokio::test]
    async fn direct_send_to_a_revoked_machine_is_403_recipient_machine_revoked() {
        use base64::Engine as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let recipient = x0x::identity::AgentKeypair::generate().expect("recipient keygen");
        let machine = x0x::identity::MachineKeypair::generate().expect("machine keygen");
        let now = x0x::dm::now_unix_ms() / 1_000;
        state
            .agent
            .insert_discovered_agent_for_testing(x0x::DiscoveredAgent {
                self_name: None,
                cert_digest: None,
                agent_id: recipient.agent_id(),
                machine_id: machine.machine_id(),
                user_id: None,
                addresses: Vec::new(),
                announced_at: now,
                last_seen: now,
                machine_public_key: machine.public_key().as_bytes().to_vec(),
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
        let record = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Machine(machine.machine_id()),
            machine.public_key(),
            machine.secret_key(),
            1_000,
            None,
        )
        .expect("sign");
        assert!(state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(record, None)
            .expect("a machine self-revocation verifies"));

        let response = direct_send(
            State(Arc::clone(&state)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Json(DirectSendRequest {
                agent_id: hex::encode(recipient.agent_id().as_bytes()),
                payload: base64::engine::general_purpose::STANDARD.encode(b"revoked"),
                prefer_raw_quic_if_connected: None,
                raw_quic_receive_ack_ms: None,
                stop_fallback_on_raw_error: false,
                require_gossip: false,
                require_gossip_ack: None,
                require_ack_ms: None,
                require_durable_app_ack: None,
                logical_id: None,
                deliver_until_ms: None,
                ack_timeout_ms: None,
                queue_on_ack_timeout_ms: None,
                target_sub_agent_id: None,
            }),
        )
        .await
        .into_response();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read response body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("decode response body");
        assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
        assert_eq!(body["ok"], false, "body: {body}");
        assert_eq!(body["error"], "recipient_machine_revoked", "body: {body}");
    }

    // ── ADR-0016 R2: REST pre-check (exact §3 string + status code) ─────

    /// #1109: a durable 504 says the outcome is unknown and carries the
    /// caller's logical id, the key for the receipt query.
    #[test]
    fn issue1109_durable_timeout_body_says_ack_unknown() {
        let err = x0x::dm::DmError::Timeout {
            retries: 1,
            elapsed: Duration::from_secs(16),
            reason: x0x::dm::TimeoutReason::AckTimeout,
            stages: None,
        };
        let mut body = dm_error_body("timeout", &err);
        attach_ack_unknown(&mut body, Some("order-42"));
        assert_eq!(body["error"], "timeout");
        assert_eq!(body["reason"], "ack_timeout");
        assert_eq!(body["outcome"], "ack_unknown");
        assert_eq!(body["logical_id"], "order-42");
        let mut anonymous = dm_error_body("timeout", &err);
        attach_ack_unknown(&mut anonymous, None);
        assert!(anonymous["logical_id"].is_null());
    }

    /// #1109: the receipt query derives the same request id as the send
    /// (logical id bound to this sender and the named recipient) and reports
    /// a late ACK recorded after the send gave up.
    #[test]
    fn issue1109_receipt_query_reports_a_late_ack_by_logical_id() {
        let me = test_agent_id(1);
        let peer = test_agent_id(2);
        let peer_hex = hex::encode(peer.as_bytes());
        let config = direct_send_config_for_request(
            &parse_request(serde_json::json!({
                "agent_id": peer_hex,
                "payload": "aGk=",
                "logical_id": "order-42",
            })),
            me,
            peer,
        )
        .expect("valid request");
        let rid = config
            .logical_request_id
            .expect("logical id derives a request id");
        let acks = x0x::dm::InFlightAcks::new();
        let query = |acks: &x0x::dm::InFlightAcks| {
            direct_receipt_body("order-42", &peer_hex, me, acks)
                .expect("valid query")
                .body
        };
        assert_eq!(query(&acks)["status"], "unknown");
        let machine = x0x::identity::MachineId([9; 32]);
        let _rx =
            acks.register_for_protocol(rid, x0x::dm::DM_PROTOCOL_DURABLE_ACK, peer, Some(machine));
        assert_eq!(query(&acks)["status"], "pending");
        acks.abandon(&rid);
        assert_eq!(query(&acks)["status"], "pending");
        assert!(!acks.resolve_for_protocol(
            &rid,
            x0x::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            machine,
            x0x::dm::DmAckOutcome::Accepted,
        ));
        let body = query(&acks);
        assert_eq!(body["status"], "delivered_late");
        assert_eq!(body["request_id"], hex::encode(rid));
        assert_eq!(body["logical_id"], "order-42");
        // The same token to another recipient is another request.
        let other = hex::encode(test_agent_id(3).as_bytes());
        let elsewhere = direct_receipt_body("order-42", &other, me, &acks)
            .expect("valid")
            .body;
        assert_eq!(elsewhere["status"], "unknown");
    }

    /// #1109: malformed keys are refused, not answered `unknown`.
    #[test]
    fn issue1109_receipt_query_refuses_bad_keys() {
        let acks = x0x::dm::InFlightAcks::new();
        let peer_hex = hex::encode(test_agent_id(2).as_bytes());
        let bad_id = direct_receipt_body("Order 42", &peer_hex, test_agent_id(1), &acks)
            .expect_err("uppercase and space are not a logical id");
        assert_eq!(bad_id.status, StatusCode::BAD_REQUEST);
        assert_eq!(bad_id.code, "invalid_logical_id");
        let bad_agent = direct_receipt_body("order-42", "zz", test_agent_id(1), &acks)
            .expect_err("not an agent id");
        assert_eq!(bad_agent.status, StatusCode::BAD_REQUEST);
        assert_eq!(bad_agent.code, "invalid_agent_id");
    }

    fn deliver_until_check(
        value: serde_json::Value,
        now_ms: u64,
    ) -> Result<Option<u64>, &'static str> {
        let req = parse_request(value);
        let config = direct_send_config_for_request(&req, test_agent_id(1), test_agent_id(2))
            .expect("request validation passes");
        deliver_until_for_request(&req, &config, now_ms)
            .map(|deadline| {
                deadline.map(|(until, rid)| {
                    assert_eq!(config.logical_request_id, Some(rid));
                    until
                })
            })
            .map_err(|rejection| {
                assert_eq!(rejection.status, StatusCode::BAD_REQUEST);
                rejection.code
            })
    }

    /// WHY: #1109 S1 refuses each unusable `deliver_until_ms` with its own
    /// 400 code, and a send without the field keeps the synchronous path.
    #[test]
    fn issue1109_deliver_until_refusals_are_typed_400s() {
        let now = 1_800_000_000_000u64;
        let base = |extra: serde_json::Value| {
            let mut body = serde_json::json!({
                "agent_id": hex::encode(test_agent_id(2).as_bytes()),
                "payload": "aGVsbG8=",
            });
            if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
                body.extend(extra.clone());
            }
            body
        };
        assert_eq!(
            deliver_until_check(base(serde_json::json!({})), now),
            Ok(None)
        );
        assert_eq!(
            deliver_until_check(
                base(
                    serde_json::json!({"deliver_until_ms": now + 1_000, "require_durable_app_ack": false})
                ),
                now
            ),
            Err("deliver_until_requires_durable")
        );
        assert_eq!(
            deliver_until_check(
                base(serde_json::json!({"deliver_until_ms": now + 1_000})),
                now
            ),
            Err("deliver_until_requires_logical_id")
        );
        assert_eq!(
            deliver_until_check(
                base(serde_json::json!({"deliver_until_ms": now, "logical_id": "order-1"})),
                now
            ),
            Err("deliver_until_passed")
        );
        assert_eq!(
            deliver_until_check(
                base(serde_json::json!({
                    "deliver_until_ms": now + DIRECT_SEND_MAX_HORIZON_MS + 1,
                    "logical_id": "order-1"
                })),
                now
            ),
            Err("deliver_until_too_far")
        );
        assert_eq!(
            deliver_until_check(
                base(serde_json::json!({
                    "deliver_until_ms": now + DIRECT_SEND_MAX_HORIZON_MS,
                    "logical_id": "order-1"
                })),
                now
            ),
            Ok(Some(now + DIRECT_SEND_MAX_HORIZON_MS))
        );
    }

    /// WHY: #1109 S1's 202 names the queued send's keys; a repeat with the
    /// same bytes is the same 202 and stores nothing new; other bytes under
    /// the same key are a 409 `idempotency_conflict`.
    #[tokio::test]
    async fn issue1109_queued_send_answers_202_idempotently_and_409_on_conflict() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outbox = DirectSendOutbox::new(
            dir.path()
                .join(super::super::direct_outbox::DIRECT_SEND_OUTBOX_FILE),
        );
        let (me, peer) = (test_agent_id(1), test_agent_id(2));
        let now = 1_800_000_000_000u64;
        let until = now + 60_000;
        let req = parse_request(serde_json::json!({
            "agent_id": hex::encode(peer.as_bytes()),
            "payload": "aGVsbG8=",
            "logical_id": "order-9",
            "deliver_until_ms": until,
        }));
        let rid = direct_send_config_for_request(&req, me, peer)
            .expect("valid")
            .logical_request_id
            .expect("logical id derives a request id");
        let queue = |payload: &'static [u8], at: u64| {
            let obligation = queued_obligation(
                "order-9",
                direct_send_options(&req),
                peer,
                payload.to_vec(),
                (until, rid),
                at,
            );
            queue_direct_send(&outbox, obligation, no_ledger_record())
        };
        let (status, Json(body)) = queue(b"hello", now).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(
            body,
            serde_json::json!({
                "ok": true,
                "outcome": "queued",
                "logical_id": "order-9",
                "agent_id": hex::encode(peer.as_bytes()),
                "request_id": hex::encode(rid),
                "deliver_until_ms": until,
            })
        );
        let (status, Json(repeat)) = queue(b"hello", now + 5).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(repeat, body);
        assert_eq!(outbox.snapshot().await.len(), 1);
        let (status, Json(conflict)) = queue(b"other", now + 10).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(conflict["error"], "idempotency_conflict");
        assert_eq!(outbox.snapshot().await.len(), 1);
        let receipt = outbox.receipt(&peer, &rid, no_ledger_record()).await;
        assert_eq!(receipt.status, "queued");
    }

    /// WHY: #2454 review A and C. The queued send's `pending` row has
    /// committed before the outbox holds the send, so an outcome the
    /// worker settles at once always finds it; a refused enqueue leaves no
    /// row of its own and never touches the original row.
    #[tokio::test]
    async fn issue2454_queued_send_row_commits_before_the_enqueue() {
        use x0x::history::DmDeliveryState;
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = x0x::Agent::builder()
            .with_identity_dir(dir.path())
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key_path(dir.path().join("agent.key"))
            .with_contact_store_path(dir.path().join("contacts.json"))
            .with_history(x0x::history::HistoryConfig {
                enabled: true,
                db_path: Some(dir.path().join("history.db")),
                ..x0x::history::HistoryConfig::default()
            })
            .build()
            .await
            .expect("agent with history");
        let history = agent.history().expect("history").clone();
        let outbox = DirectSendOutbox::new(
            dir.path()
                .join(super::super::direct_outbox::DIRECT_SEND_OUTBOX_FILE),
        );
        outbox.mirror_outcomes_to(history.clone());
        let (me, peer) = (agent.agent_id(), test_agent_id(2));
        let now = 1_800_000_000_000u64;
        let until = now + 60_000;
        let req = parse_request(serde_json::json!({
            "agent_id": hex::encode(peer.as_bytes()),
            "payload": "aGVsbG8=",
            "logical_id": "order-2454",
            "deliver_until_ms": until,
        }));
        let rid = direct_send_config_for_request(&req, me, peer)
            .expect("valid")
            .logical_request_id
            .expect("logical id derives a request id");
        let obligation = |payload: &[u8]| {
            queued_obligation(
                "order-2454",
                direct_send_options(&req),
                peer,
                payload.to_vec(),
                (until, rid),
                now,
            )
        };
        let msg_id =
            |payload: &[u8]| x0x::history::HistoryRecord::compute_local_send_msg_id(&rid, payload);
        let state_of = |payload: &[u8]| {
            let id = msg_id(payload);
            history
                .store()
                .dm_delivery_states(&[id])
                .expect("states")
                .get(&id)
                .copied()
        };
        let row_count = || {
            history
                .store()
                .query(&x0x::history::HistoryQuery::default())
                .expect("query")
                .len()
        };

        let (status, _) = queue_direct_send_with_history(
            &agent,
            &outbox,
            peer,
            rid,
            obligation(b"hello"),
            no_ledger_record(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(
            state_of(b"hello"),
            Some(DmDeliveryState::Pending),
            "the row is there, without a wait, once the send is queued"
        );

        let (status, _) = queue_direct_send_with_history(
            &agent,
            &outbox,
            peer,
            rid,
            obligation(b"other"),
            no_ledger_record(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(row_count(), 1, "the refused duplicate leaves no row");
        assert_eq!(state_of(b"hello"), Some(DmDeliveryState::Pending));

        // An outbox that holds the logical id while history has no row for
        // it: the row this refused send created is removed again.
        let other_dir = tempfile::tempdir().expect("tempdir");
        let other_outbox = DirectSendOutbox::new(
            other_dir
                .path()
                .join(super::super::direct_outbox::DIRECT_SEND_OUTBOX_FILE),
        );
        let (status, _) =
            queue_direct_send(&other_outbox, obligation(b"first"), no_ledger_record()).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        history.remove_outbound_dm(msg_id(b"hello"));
        let (status, _) = queue_direct_send_with_history(
            &agent,
            &other_outbox,
            peer,
            rid,
            obligation(b"second"),
            no_ledger_record(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while row_count() != 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(row_count(), 0, "a refused send keeps no row");
    }

    fn no_ledger_record() -> LedgerReceipt {
        LedgerReceipt {
            status: x0x::dm::DmReceiptStatus::Unknown,
            digest: None,
            machine: None,
        }
    }

    /// WHY: #1109 `DELETE /direct/receipts/{logical_id}` removes a held
    /// send and answers `cancelled`; with none held it is 404 `not_queued`.
    #[tokio::test]
    async fn issue1109_cancel_removes_a_queued_send_and_404s_when_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outbox = DirectSendOutbox::new(
            dir.path()
                .join(super::super::direct_outbox::DIRECT_SEND_OUTBOX_FILE),
        );
        let (me, peer) = (test_agent_id(1), test_agent_id(2));
        let now = 1_800_000_000_000u64;
        let req = parse_request(serde_json::json!({
            "agent_id": hex::encode(peer.as_bytes()),
            "payload": "aGVsbG8=",
            "logical_id": "order-10",
            "deliver_until_ms": now + 60_000,
        }));
        let rid = direct_send_config_for_request(&req, me, peer)
            .expect("valid")
            .logical_request_id
            .expect("logical id derives a request id");
        let obligation = queued_obligation(
            "order-10",
            direct_send_options(&req),
            peer,
            b"hello".to_vec(),
            (now + 60_000, rid),
            now,
        );
        let (status, _) = queue_direct_send(&outbox, obligation, no_ledger_record()).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let acks = x0x::dm::InFlightAcks::new();
        let peer_hex = hex::encode(peer.as_bytes());
        let lookup = || direct_receipt_body("order-10", &peer_hex, me, &acks).expect("valid");
        let (status, Json(body)) = cancel_queued_send(&outbox, lookup()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "cancelled");
        assert_eq!(body["request_id"], hex::encode(rid));
        assert!(outbox.snapshot().await.is_empty());
        let (status, Json(body)) = cancel_queued_send(&outbox, lookup()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "not_queued");
        let receipt = outbox.receipt(&peer, &rid, no_ledger_record()).await;
        assert_eq!(receipt.status, "cancelled");
    }

    /// WHY: #1109 blocking a contact through the contacts API removes the
    /// queued sends to it, so they are never attempted.
    #[tokio::test]
    async fn issue1109_blocking_a_contact_drops_its_queued_sends() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let peer = test_agent_id(7);
        let rid = x0x::dm::DmLogicalId::parse("order-11")
            .expect("valid")
            .request_id(state.agent.agent_id(), peer);
        let obligation = queued_obligation(
            "order-11",
            DirectSendOptions::default(),
            peer,
            b"hello".to_vec(),
            (now_unix_ms() + 60_000, rid),
            now_unix_ms(),
        );
        let (status, _) =
            queue_direct_send(&state.direct_send_outbox, obligation, no_ledger_record()).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        state
            .contacts
            .write()
            .await
            .set_trust(&peer, TrustLevel::Blocked);
        super::super::contacts::sync_contact_relationship(&state, peer).await;
        assert!(state.direct_send_outbox.snapshot().await.is_empty());
        let receipt = state
            .direct_send_outbox
            .receipt(&peer, &rid, no_ledger_record())
            .await;
        assert_eq!(receipt.status, "failed");
        assert_eq!(receipt.error.as_deref(), Some("recipient_blocked"));
    }

    #[tokio::test]
    async fn gate_refusal_409_does_not_leak_stages_into_subsequent_504_body() {
        use base64::Engine as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");

        let refused_peer = x0x::identity::AgentKeypair::generate()
            .expect("refused keygen")
            .agent_id();
        state
            .agent
            .contact_store()
            .write()
            .await
            .add(x0x::contacts::Contact {
                agent_id: refused_peer,
                trust_level: TrustLevel::Trusted,
                label: None,
                added_at: x0x::dm::now_unix_ms() / 1_000,
                last_seen: None,
                identity_type: x0x::contacts::IdentityType::Known,
                machines: Vec::new(),
                dm_capabilities: None,
            });

        let refusal_resp = direct_send(
            State(Arc::clone(&state)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Json(DirectSendRequest {
                agent_id: hex::encode(refused_peer.as_bytes()),
                payload: base64::engine::general_purpose::STANDARD.encode(b"refused"),
                prefer_raw_quic_if_connected: None,
                raw_quic_receive_ack_ms: None,
                stop_fallback_on_raw_error: false,
                require_gossip: false,
                require_gossip_ack: None,
                require_ack_ms: None,
                require_durable_app_ack: Some(true),
                logical_id: None,
                deliver_until_ms: None,
                ack_timeout_ms: None,
                // Opt out of default 24 h queueing so the 409 refusal path is
                // exercised synchronously before checking `/diagnostics/dm`.
                queue_on_ack_timeout_ms: Some(0),
                target_sub_agent_id: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(refusal_resp.status(), StatusCode::CONFLICT);
        let refusal_bytes = axum::body::to_bytes(refusal_resp.into_body(), usize::MAX)
            .await
            .expect("read refusal body");
        let refusal_body: serde_json::Value =
            serde_json::from_slice(&refusal_bytes).expect("decode refusal body");
        assert_eq!(refusal_body["error"], "recipient_ack_semantics_unavailable");

        let diag_after_refusal = super::super::network::dm_diagnostics(
            State(Arc::clone(&state)),
            axum::extract::Query(Default::default()),
        )
        .await
        .into_response();
        let diag_bytes = axum::body::to_bytes(diag_after_refusal.into_body(), usize::MAX)
            .await
            .expect("read diag body");
        let diag_json: serde_json::Value =
            serde_json::from_slice(&diag_bytes).expect("decode diag body");
        assert_eq!(
            diag_json["last_durable_send"]["recipient"],
            hex::encode(refused_peer.as_bytes())
        );
        assert_eq!(
            diag_json["last_durable_send"]["outcome"],
            "refusal:409:recipient_ack_semantics_unavailable"
        );
        assert_eq!(diag_json["last_durable_send"]["publish_ms"], 0);
        assert_eq!(diag_json["last_durable_send"]["ack_wait_ms"], 0);

        let timeout_stages = x0x::dm::DurableSendStages {
            strict_gate_ms: 15,
            publish_ms: 45,
            ack_wait_ms: 8_000,
            elapsed_ms: 8_060,
        };
        let timeout_err = x0x::dm::DmError::Timeout {
            retries: 1,
            elapsed: Duration::from_millis(8_060),
            reason: x0x::dm::TimeoutReason::NoLivePath,
            stages: Some(timeout_stages),
        };
        let (status, Json(timeout_body)) = direct_send_error_response(
            &state,
            &timeout_err,
            true,
            Some("order-2315"),
            refused_peer,
            24_000,
        );
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(timeout_body["ok"], false);
        assert_eq!(timeout_body["error"], "timeout");
        assert_eq!(timeout_body["reason"], "no_live_path");
        assert_eq!(timeout_body["strict_gate_ms"], 15);
        assert_eq!(timeout_body["publish_ms"], 45);
        assert_eq!(timeout_body["ack_wait_ms"], 8_000);
        assert_eq!(timeout_body["elapsed_ms"], 8_060);
        assert_eq!(timeout_body["budget_stage"], "ack_wait_ms");
        assert_eq!(timeout_body["outcome"], "ack_unknown");
        assert_eq!(timeout_body["logical_id"], "order-2315");
    }

    #[tokio::test]
    async fn direct_requests_accept_scope_human() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state =
            super::super::identity::revocation_persistence_tests::state_at(tmp.path()).await;
        let durable = crate::server::rider_auth::ActorContext::Owner { durable: true };
        let sender_kp = x0x::identity::AgentKeypair::generate().expect("sender");
        let sender_hex = hex::encode(sender_kp.agent_id().as_bytes());
        let machine_hex = hex::encode([0x55u8; 32]);
        let human_bytes = [0x44u8; 32];
        let human_hex = hex::encode(human_bytes);
        let self_owner_hex = hex::encode(
            state
                .agent
                .identity()
                .user_keypair()
                .expect("owner key")
                .user_id()
                .0,
        );
        let now_ms = now_unix_ms();

        let enqueue_with_auth =
            |req_id: [u8; 16], sender_user_id: String, origin_authenticated: bool| {
                let outcome = state
                    .dm_requests
                    .enqueue(
                        x0x::dm_requests::NewDmRequest {
                            request_id: req_id,
                            sender_agent_id: sender_hex.clone(),
                            sender_machine_id: machine_hex.clone(),
                            sender_user_id,
                            origin_authenticated,
                            sender_pubkey: sender_kp.public_key().0.to_vec(),
                            payload: b"hello".to_vec(),
                            content_type: "text/plain".to_string(),
                            received_at_ms: now_ms,
                            protocol_version: 2,
                        },
                        now_ms,
                    )
                    .expect("enqueue");
                let x0x::dm_requests::EnqueueOutcome::Inserted(id) = outcome else {
                    panic!("expected Inserted");
                };
                id
            };
        let enqueue = |req_id: [u8; 16], sender_user_id: String| {
            enqueue_with_auth(req_id, sender_user_id, true)
        };

        let id_bad_self = enqueue([0x21; 16], self_owner_hex);
        let id_bad_uid = enqueue([0x22; 16], "not-hex".to_string());
        let id_unauth = enqueue_with_auth([0x24; 16], human_hex.clone(), false);
        let id_ok = enqueue([0x23; 16], human_hex.clone());
        let blocked_bytes = [0x45u8; 32];
        let blocked_hex = hex::encode(blocked_bytes);
        let id_blocked = enqueue([0x25; 16], blocked_hex);
        let labeled_bytes = [0x46u8; 32];
        let labeled_hex = hex::encode(labeled_bytes);
        let id_labeled = enqueue([0x26; 16], labeled_hex);

        // Reject combining scope="human" with trust_sender or allow_dm.
        for body in [
            r#"{"scope":"human","trust_sender":true}"#,
            r#"{"scope":"human","allow_dm":true}"#,
        ] {
            let resp = direct_requests_accept(
                State(Arc::clone(&state)),
                axum::extract::Extension(durable.clone()),
                axum::extract::Path(id_ok.clone()),
                axum::body::Bytes::from(body),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{body}");
        }

        // Reject self user_id and invalid sender_user_id with 400.
        for bad_id in [&id_bad_self, &id_bad_uid] {
            let resp = direct_requests_accept(
                State(Arc::clone(&state)),
                axum::extract::Extension(durable.clone()),
                axum::extract::Path(bad_id.clone()),
                axum::body::Bytes::from_static(br#"{"scope":"human"}"#),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }

        // Reject unauthenticated request origin with 403.
        let resp = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable.clone()),
            axum::extract::Path(id_unauth),
            axum::body::Bytes::from_static(br#"{"scope":"human"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Reject blocked human with 409 Conflict (must not silently unblock).
        let sync = state.owner_sync.as_ref().expect("owner_sync");
        let owner = state.agent.identity().user_keypair().expect("owner key");
        sync.store()
            .mint_user_trust(
                &x0x::user_trust::UserTrustState::Blocked {
                    user_id: blocked_bytes,
                    label: Some("Spam".to_string()),
                    blocked_at_ms: 0,
                },
                owner,
                state.agent.machine_id(),
            )
            .await
            .expect("mint blocked");
        let resp = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable.clone()),
            axum::extract::Path(id_blocked.clone()),
            axum::body::Bytes::from_static(br#"{"scope":"human"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert!(matches!(
            sync.store().user_trust_index().await.get(&blocked_bytes),
            Some(x0x::user_trust::UserTrustState::Blocked { .. })
        ));
        // Pending request remains queued after 409.
        assert!(state
            .dm_requests
            .get(&id_blocked, now_ms)
            .expect("get")
            .is_some());

        // Already-allowed human keeps existing label (must not overwrite with None).
        sync.store()
            .mint_user_trust(
                &x0x::user_trust::UserTrustState::Allowed {
                    user_id: labeled_bytes,
                    label: Some("Alice".to_string()),
                    allowed_at_ms: 0,
                },
                owner,
                state.agent.machine_id(),
            )
            .await
            .expect("mint labeled");
        let resp = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable.clone()),
            axum::extract::Path(id_labeled),
            axum::body::Bytes::from_static(br#"{"scope":"human"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let idx = sync.store().user_trust_index().await;
        assert_eq!(
            idx.get(&labeled_bytes).and_then(|s| s.label()),
            Some("Alice")
        );
        drop(idx);

        // Valid scope="human" mints UserTrustState::Allowed and returns user_trust_allowed + user_id.
        let resp = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable),
            axum::extract::Path(id_ok),
            axum::body::Bytes::from_static(br#"{"scope":"human"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(
            &http_body_util::BodyExt::collect(resp.into_body())
                .await
                .expect("body")
                .to_bytes(),
        )
        .expect("json");
        assert_eq!(json["ok"], true);
        assert_eq!(json["user_trust_allowed"], true);
        assert_eq!(json["user_id"], human_hex);

        assert!(sync
            .store()
            .user_trust_index()
            .await
            .is_allowed(&human_bytes));
    }

    #[tokio::test]
    async fn direct_requests_owner_routes_accept_drop_and_rider_403() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let sender_kp = x0x::identity::AgentKeypair::generate().expect("sender");
        let sender_hex = hex::encode(sender_kp.agent_id().as_bytes());
        let machine_hex = hex::encode([0x55u8; 32]);
        let owner_hex = hex::encode([0x66u8; 32]);
        let now_ms = now_unix_ms();

        let req1 = state
            .dm_requests
            .enqueue(
                x0x::dm_requests::NewDmRequest {
                    request_id: [0x11; 16],
                    sender_agent_id: sender_hex.clone(),
                    sender_machine_id: machine_hex.clone(),
                    sender_user_id: owner_hex.clone(),
                    origin_authenticated: true,
                    sender_pubkey: sender_kp.public_key().0.to_vec(),
                    payload: b"first queued message".to_vec(),
                    content_type: "text/plain".to_string(),
                    received_at_ms: now_ms,
                    protocol_version: 2,
                },
                now_ms,
            )
            .expect("enqueue 1");
        let x0x::dm_requests::EnqueueOutcome::Inserted(id1) = req1 else {
            panic!("expected Inserted");
        };
        let req2 = state
            .dm_requests
            .enqueue(
                x0x::dm_requests::NewDmRequest {
                    request_id: [0x22; 16],
                    sender_agent_id: sender_hex.clone(),
                    sender_machine_id: machine_hex.clone(),
                    sender_user_id: owner_hex.clone(),
                    origin_authenticated: true,
                    sender_pubkey: sender_kp.public_key().0.to_vec(),
                    payload: b"second queued message".to_vec(),
                    content_type: "text/plain".to_string(),
                    received_at_ms: now_ms + 10,
                    protocol_version: 2,
                },
                now_ms + 10,
            )
            .expect("enqueue 2");
        let x0x::dm_requests::EnqueueOutcome::Inserted(id2) = req2 else {
            panic!("expected Inserted");
        };

        // 1. Rider actor -> 403 on GET, POST accept, DELETE drop.
        let rider = crate::server::rider_auth::ActorContext::Rider {
            sub_agent_id: hex::encode([0x99u8; 32]),
            token_id: 1,
            token_hash: "00".repeat(32),
            groups: Vec::new(),
            scopes: vec!["dm:read".to_string(), "dm:send".to_string()],
            stores: Vec::new(),
        };
        let r_list = direct_requests_list(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider.clone()),
            axum::extract::Query(ListDirectRequestsQuery::default()),
        )
        .await;
        assert_eq!(r_list.status(), StatusCode::FORBIDDEN);
        let r_accept = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider.clone()),
            axum::extract::Path(id1.clone()),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(r_accept.status(), StatusCode::FORBIDDEN);
        let r_drop = direct_requests_drop(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider),
            axum::extract::Path(id1.clone()),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(r_drop.status(), StatusCode::FORBIDDEN);

        // Also prove deny-by-default auth_middleware blocks rider token on /direct/requests*.
        let router = crate::server::build_api_router(&state);
        let rider_token = {
            let mut store = state.rider_tokens.lock().await;
            let (plaintext, _record) = store
                .issue(
                    hex::encode([0x99u8; 32]),
                    Vec::new(),
                    None,
                    3600,
                    "00".repeat(32),
                    None,
                    None,
                    now_ms / 1000,
                    vec!["dm:read".to_string(), "dm:send".to_string()],
                )
                .await
                .expect("issue rider token");
            plaintext
        };
        let mw_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/direct/requests")
                    .header("authorization", format!("Bearer {rider_token}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(mw_resp.status(), StatusCode::FORBIDDEN);

        // 2. Non-durable session token -> 200 on list, 403 on accept and drop.
        let session_owner = crate::server::rider_auth::ActorContext::Owner { durable: false };
        let s_list = direct_requests_list(
            State(Arc::clone(&state)),
            axum::extract::Extension(session_owner.clone()),
            axum::extract::Query(ListDirectRequestsQuery::default()),
        )
        .await;
        assert_eq!(s_list.status(), StatusCode::OK);
        let s_accept = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(session_owner.clone()),
            axum::extract::Path(id1.clone()),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(s_accept.status(), StatusCode::FORBIDDEN);
        let s_drop = direct_requests_drop(
            State(Arc::clone(&state)),
            axum::extract::Extension(session_owner),
            axum::extract::Path(id1.clone()),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(s_drop.status(), StatusCode::FORBIDDEN);

        // 2b. Malformed JSON or unknown fields on accept/drop return 400 and never
        //     silently fall back to trusting or dropping/blocking.
        let durable_owner = crate::server::rider_auth::ActorContext::Owner { durable: true };
        let bad_accept = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner.clone()),
            axum::extract::Path(id1.clone()),
            axum::body::Bytes::from_static(br#"{"trust_sender":false,"typo":1}"#),
        )
        .await;
        assert_eq!(bad_accept.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            state
                .contacts
                .read()
                .await
                .trust_level(&sender_kp.agent_id()),
            TrustLevel::Unknown,
            "malformed accept JSON must not promote sender to Trusted"
        );
        let bad_drop = direct_requests_drop(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner.clone()),
            axum::extract::Path(id1.clone()),
            axum::body::Bytes::from_static(br#"{"block_sender":true,"typo":1}"#),
        )
        .await;
        assert_eq!(bad_drop.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.dm_requests.count(now_unix_ms()).expect("count"), 2);

        // 3. Durable owner: list -> sees both rows; accept id1 -> replays to live
        //    subscriber, promotes sender to Trusted, removes id1 while keeping id2.
        let mut live_rx = state.agent.subscribe_direct();
        let accept_resp = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner.clone()),
            axum::extract::Path(id1.clone()),
            axum::body::Bytes::from_static(
                br#"{"trust_sender":true,"accept_all_from_sender":false}"#,
            ),
        )
        .await;
        assert_eq!(accept_resp.status(), StatusCode::OK);
        // Second accept of already-claimed id1 returns 404 (no double delivery).
        let dup_accept = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner.clone()),
            axum::extract::Path(id1.clone()),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(dup_accept.status(), StatusCode::NOT_FOUND);
        let replayed = live_rx
            .try_recv()
            .expect("accepted request must replay to live direct subscribers");
        assert!(
            live_rx.try_recv().is_none(),
            "claimed request must not be delivered twice"
        );
        assert_eq!(replayed.payload, b"first queued message");
        assert_eq!(
            replayed.trust_decision,
            Some(x0x::trust::TrustDecision::Accept)
        );
        assert_eq!(
            state
                .contacts
                .read()
                .await
                .trust_level(&sender_kp.agent_id()),
            TrustLevel::Trusted
        );
        assert_eq!(state.dm_requests.count(now_unix_ms()).expect("count"), 1);
        let history_rows = state
            .agent
            .history()
            .expect("history enabled on test state")
            .store()
            .query(&x0x::history::HistoryQuery::default())
            .expect("query history");
        assert_eq!(
            history_rows.len(),
            1,
            "accepted request must be committed to history.db"
        );
        assert_eq!(history_rows[0].record.payload, b"first queued message");

        // 4. Durable owner: drop id2 -> removes row without leaking to live subscribers or history.
        let drop_resp = direct_requests_drop(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner.clone()),
            axum::extract::Path(id2.clone()),
            axum::body::Bytes::from_static(br#"{"block_sender":true}"#),
        )
        .await;
        assert_eq!(drop_resp.status(), StatusCode::OK);
        assert!(
            live_rx.try_recv().is_none(),
            "dropped request must never leak to live subscribers"
        );
        assert_eq!(state.dm_requests.count(now_unix_ms()).expect("count"), 0);
        let history_after_drop = state
            .agent
            .history()
            .expect("history")
            .store()
            .query(&x0x::history::HistoryQuery::default())
            .expect("query history");
        assert_eq!(
            history_after_drop.len(),
            1,
            "dropped request must never enter history.db"
        );
        assert_eq!(
            state
                .contacts
                .read()
                .await
                .trust_level(&sender_kp.agent_id()),
            TrustLevel::Blocked
        );

        // 4b. Accepting with default, trust_sender=true, or trust_sender=false on a
        //     now-Blocked sender returns 409, keeps id3 queued, delivers nothing, and
        //     never unblocks the contact.
        let req3 = state
            .dm_requests
            .enqueue(
                x0x::dm_requests::NewDmRequest {
                    request_id: [0x33; 16],
                    sender_agent_id: sender_hex,
                    sender_machine_id: machine_hex,
                    sender_user_id: owner_hex,
                    origin_authenticated: true,
                    sender_pubkey: sender_kp.public_key().0.to_vec(),
                    payload: b"blocked sender queued row".to_vec(),
                    content_type: "text/plain".to_string(),
                    received_at_ms: now_ms + 20,
                    protocol_version: 2,
                },
                now_ms + 20,
            )
            .expect("enqueue 3");
        let x0x::dm_requests::EnqueueOutcome::Inserted(id3) = req3 else {
            panic!("expected Inserted");
        };
        for body_bytes in [
            axum::body::Bytes::new(),
            axum::body::Bytes::from_static(br#"{"trust_sender":true}"#),
            axum::body::Bytes::from_static(br#"{"trust_sender":false}"#),
        ] {
            let blocked_accept = direct_requests_accept(
                State(Arc::clone(&state)),
                axum::extract::Extension(durable_owner.clone()),
                axum::extract::Path(id3.clone()),
                body_bytes,
            )
            .await;
            assert_eq!(blocked_accept.status(), StatusCode::CONFLICT);
            let err_json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(blocked_accept.into_body(), usize::MAX)
                    .await
                    .expect("read body"),
            )
            .expect("json");
            let err_text = err_json["error"].as_str().expect("error string");
            assert!(err_text.contains("blocked"), "{err_text}");
            assert!(err_text.contains("PATCH /contacts/:agent_id"), "{err_text}");
            assert!(!err_text.contains("override"), "{err_text}");
            assert!(live_rx.try_recv().is_none());
            assert!(
                state
                    .dm_requests
                    .get(&id3, now_unix_ms())
                    .expect("get")
                    .is_some(),
                "refused accept must leave id3 queued"
            );
            assert_eq!(
                state
                    .contacts
                    .read()
                    .await
                    .trust_level(&sender_kp.agent_id()),
                TrustLevel::Blocked
            );
        }
        let history_after_blocked_accept = state
            .agent
            .history()
            .expect("history")
            .store()
            .query(&x0x::history::HistoryQuery::default())
            .expect("query history");
        assert_eq!(history_after_blocked_accept.len(), 1);

        // 5. Sender-side HTTP 403 `recipient_rejected` carries the exact reason string
        // and actionable `hint` only for the two DM-gate reasons.
        let queued_err = x0x::dm::DmError::RecipientRejected {
            reason: x0x::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
        };
        let (status, Json(err_body)) = direct_send_error_response(
            &state,
            &queued_err,
            true,
            Some("logical-2470"),
            sender_kp.agent_id(),
            24_000,
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(err_body["ok"], false);
        assert_eq!(err_body["error"], "recipient_rejected");
        assert_eq!(err_body["reason"], "queued_pending_approval");
        assert!(err_body["detail"].as_str().is_some());
        let queued_hint = err_body["hint"].as_str().expect("queued hint");
        assert!(queued_hint.contains("holds this message"), "{queued_hint}");
        assert!(queued_hint.contains("do not resend"), "{queued_hint}");
        assert!(queued_hint.contains("second copy"), "{queued_hint}");
        assert!(
            queued_hint.contains("x0x direct requests list"),
            "{queued_hint}"
        );
        assert!(
            queued_hint.contains("x0x direct requests accept <id>"),
            "{queued_hint}"
        );

        let unverified_err = x0x::dm::DmError::RecipientRejected {
            reason: x0x::dm_inbox::DM_ACK_REASON_REJECT_UNVERIFIED_SENDER.to_string(),
        };
        let (status, Json(unverified_body)) = direct_send_error_response(
            &state,
            &unverified_err,
            true,
            Some("logical-2470-unverified"),
            sender_kp.agent_id(),
            24_000,
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(unverified_body["error"], "recipient_rejected");
        assert_eq!(unverified_body["reason"], "reject_unverified_sender");
        let unverified_hint = unverified_body["hint"].as_str().expect("unverified hint");
        assert!(unverified_hint.contains("NOT held"), "{unverified_hint}");
        assert!(
            unverified_hint.contains("x0x announce --include-user --consent"),
            "{unverified_hint}"
        );
        assert!(
            unverified_hint.contains("(needs a user key)"),
            "{unverified_hint}"
        );
        assert!(
            unverified_hint.contains("x0x trust set <id of this agent> trusted"),
            "{unverified_hint}"
        );
        assert!(
            unverified_hint.contains("(x0x agent shows the id)"),
            "{unverified_hint}"
        );
        assert!(unverified_hint.contains("trust"), "{unverified_hint}");
        assert!(unverified_hint.contains("grant dm"), "{unverified_hint}");

        for other_reason in ["reject_blocked", "reject_machine_mismatch"] {
            let other_err = x0x::dm::DmError::RecipientRejected {
                reason: other_reason.to_string(),
            };
            let (status, Json(other_body)) = direct_send_error_response(
                &state,
                &other_err,
                true,
                None,
                sender_kp.agent_id(),
                24_000,
            );
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(other_body["reason"], other_reason);
            assert!(
                other_body.get("hint").is_none(),
                "unexpected hint for {other_reason}: {other_body}"
            );
        }
    }

    #[tokio::test]
    async fn issue2470_non_trusted_co_member_completes_welcome_commit_catchup_plumbing() {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let validator = state
            .agent
            .plumbing_validator()
            .expect("daemon installs server plumbing validator");

        let welcome_offer = serde_json::to_vec(&serde_json::json!({
            "type": "offer",
            "group_id": "group-2470",
            "welcome_id": "welcome-1",
            "byte_len": 16,
            "chunk_size": 16,
            "total_chunks": 1,
            "blake3_hex": "00".repeat(32),
        }))
        .expect("welcome offer json");
        assert!(validator(&welcome_offer));
        let msg = x0x::direct::DirectMessage::new_verified(
            x0x::identity::AgentId([0x41; 32]),
            x0x::identity::MachineId([0x42; 32]),
            welcome_offer,
            true,
            Some(x0x::trust::TrustDecision::Unknown),
        );
        assert!(
            super::super::named_groups::decode_welcome_blob_message(&msg).is_some(),
            "non-Trusted co-member WelcomeBlobMessage must decode after exemption"
        );

        let catchup_bytes = serde_json::to_vec(&serde_json::json!({
            "message_type": "treekem_catchup_request",
            "group_id": "group-2470",
            "requester_agent_id": "aa".repeat(32),
            "from_revision": 0,
            "from_treekem_epoch": 0,
            "current_state_hash": "00".repeat(32),
            "missing_prev_state_hash": null,
            "limit": 10,
        }))
        .expect("catchup json");
        assert!(validator(&catchup_bytes));
        // Incomplete catchup JSON carrying only the message_type tag is rejected.
        assert!(!validator(
            br#"{"message_type":"treekem_catchup_request","group_id":"group-2470"}"#
        ));

        let commit_event_bytes = serde_json::to_vec(&serde_json::json!({
            "event": "member_added",
            "group_id": "group-2470",
            "revision": 2,
            "actor": "aa".repeat(32),
            "agent_id": "bb".repeat(32),
        }))
        .expect("metadata json");
        assert!(validator(&commit_event_bytes));

        // Forged/bare tag smuggling, malformed binary prefixes, file offers, and
        // reports MUST NEVER pass either library or server plumbing validation.
        for rejected in [
            b"hello co-member plain text".as_slice(),
            br#"{"text":"hello json"}"#.as_slice(),
            br#"{"type":"offer","text":"stranger spam"}"#.as_slice(),
            br#"{"event":"member_added","text":"stranger spam"}"#.as_slice(),
            br#"{"type":"file-offer","transfer_id":"t1","filename":"spam.txt","size":10}"#
                .as_slice(),
            br#"{"schema":"x0x-report-bundle","title":"spam"}"#.as_slice(),
            b"X0XEVH1 arbitrary stranger text".as_slice(),
            b"X0XCE1 arbitrary stranger text".as_slice(),
            b"X0XKR1 arbitrary stranger text".as_slice(),
            b"X0X-LTC-CARD-V1\n{\"anything\":1}".as_slice(),
            b"x0x-voice-sig-v1\nnot-json".as_slice(),
        ] {
            assert!(
                !x0x::dm_inbox::is_internal_plumbing_payload(rejected) && !validator(rejected),
                "stranger payload must not bypass gate: {:?}",
                String::from_utf8_lossy(rejected)
            );
        }
    }

    #[tokio::test]
    async fn issue2470_accept_identical_payloads_distinct_history_rows_and_per_entry_revocation() {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let sender1 = x0x::identity::AgentKeypair::generate().expect("sender1");
        let sender2 = x0x::identity::AgentKeypair::generate().expect("sender2");
        let machine_clean = x0x::identity::MachineKeypair::generate().expect("clean machine");
        let machine_revoked = x0x::identity::MachineKeypair::generate().expect("revoked machine");
        let sender1_hex = hex::encode(sender1.agent_id().as_bytes());
        let sender2_hex = hex::encode(sender2.agent_id().as_bytes());
        let owner_hex = hex::encode([0x66u8; 32]);
        let now_ms = now_unix_ms();

        let enqueue =
            |req_id: [u8; 16], sender_hex: &str, machine_hex: &str, pubkey: Vec<u8>, ts: u64| {
                let outcome = state
                    .dm_requests
                    .enqueue(
                        x0x::dm_requests::NewDmRequest {
                            request_id: req_id,
                            sender_agent_id: sender_hex.to_string(),
                            sender_machine_id: machine_hex.to_string(),
                            sender_user_id: owner_hex.clone(),
                            origin_authenticated: true,
                            sender_pubkey: pubkey,
                            payload: b"hello".to_vec(),
                            content_type: "text/plain".to_string(),
                            received_at_ms: ts,
                            protocol_version: 2,
                        },
                        ts,
                    )
                    .expect("enqueue");
                match outcome {
                    x0x::dm_requests::EnqueueOutcome::Inserted(id) => id,
                    other => panic!("expected Inserted, got {other:?}"),
                }
            };

        let clean_hex = hex::encode(machine_clean.machine_id().as_bytes());
        let revoked_hex = hex::encode(machine_revoked.machine_id().as_bytes());
        let id1 = enqueue(
            [0x11; 16],
            &sender1_hex,
            &clean_hex,
            sender1.public_key().0.to_vec(),
            now_ms,
        );
        let id2 = enqueue(
            [0x22; 16],
            &sender1_hex,
            &clean_hex,
            sender1.public_key().0.to_vec(),
            now_ms + 1,
        );
        let id_revoked = enqueue(
            [0x33; 16],
            &sender1_hex,
            &revoked_hex,
            sender1.public_key().0.to_vec(),
            now_ms + 2,
        );
        let id_sender2 = enqueue(
            [0x44; 16],
            &sender2_hex,
            &clean_hex,
            sender2.public_key().0.to_vec(),
            now_ms + 3,
        );

        let rev_rec = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Machine(machine_revoked.machine_id()),
            machine_revoked.public_key(),
            machine_revoked.secret_key(),
            now_ms / 1000,
            None,
        )
        .expect("sign revocation");
        state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(rev_rec, None)
            .expect("insert revocation");

        let mut live_rx = state.agent.subscribe_direct();
        let durable_owner = crate::server::rider_auth::ActorContext::Owner { durable: true };
        let resp = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner.clone()),
            axum::extract::Path(id1.clone()),
            axum::body::Bytes::from_static(
                br#"{"trust_sender":false,"accept_all_from_sender":true}"#,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body"),
        )
        .expect("json");
        assert_eq!(body["accepted_count"], 2);
        let accepted = body["accepted_ids"].as_array().expect("accepted_ids");
        assert_eq!(accepted.len(), 2);
        assert!(accepted.iter().any(|v| v == &id1));
        assert!(accepted.iter().any(|v| v == &id2));
        let failed = body["failed"].as_array().expect("failed");
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0]["id"], id_revoked);
        assert_eq!(failed[0]["restored"], true);

        // Exactly two clean messages fanned out; the revoked-machine row never fanned out.
        assert_eq!(live_rx.try_recv().expect("msg 1").payload, b"hello");
        assert_eq!(live_rx.try_recv().expect("msg 2").payload, b"hello");
        assert!(live_rx.try_recv().is_none());

        // Revoked row was restored so it was not silently lost; clean rows were removed.
        assert!(state
            .dm_requests
            .get(&id_revoked, now_unix_ms())
            .expect("get")
            .is_some());

        // Accept identical "hello" from sender2 -> must also land in history.db.
        let resp2 = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner),
            axum::extract::Path(id_sender2),
            axum::body::Bytes::from_static(br#"{"trust_sender":false}"#),
        )
        .await;
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(live_rx.try_recv().expect("sender2 msg").payload, b"hello");

        let history_rows = state
            .agent
            .history()
            .expect("history enabled")
            .store()
            .query(&x0x::history::HistoryQuery::default())
            .expect("query history");
        assert_eq!(
            history_rows.len(),
            3,
            "all three identical accepted payloads must commit as distinct history rows"
        );
        let req_ids: std::collections::HashSet<[u8; 16]> = history_rows
            .iter()
            .filter_map(|r| r.record.logical_request_id)
            .collect();
        assert!(req_ids.contains(&[0x11; 16]));
        assert!(req_ids.contains(&[0x22; 16]));
        assert!(req_ids.contains(&[0x44; 16]));
        assert!(!req_ids.contains(&[0x33; 16]));
    }

    #[tokio::test]
    async fn issue2470_accept_restores_row_when_history_commit_fails() {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let sender = x0x::identity::AgentKeypair::generate().expect("sender");
        let sender_hex = hex::encode(sender.agent_id().as_bytes());
        let machine_hex = hex::encode([0x55u8; 32]);
        let owner_hex = hex::encode([0x66u8; 32]);
        let now_ms = now_unix_ms();

        // Empty payload fails `HistoryRecord::validate()` inside `record_committed`.
        let x0x::dm_requests::EnqueueOutcome::Inserted(id) = state
            .dm_requests
            .enqueue(
                x0x::dm_requests::NewDmRequest {
                    request_id: [0x99; 16],
                    sender_agent_id: sender_hex,
                    sender_machine_id: machine_hex,
                    sender_user_id: owner_hex,
                    origin_authenticated: true,
                    sender_pubkey: sender.public_key().0.to_vec(),
                    payload: Vec::new(),
                    content_type: "text/plain".to_string(),
                    received_at_ms: now_ms,
                    protocol_version: 2,
                },
                now_ms,
            )
            .expect("enqueue")
        else {
            panic!("expected Inserted");
        };

        let mut live_rx = state.agent.subscribe_direct();
        let durable_owner = crate::server::rider_auth::ActorContext::Owner { durable: true };
        let resp = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner),
            axum::extract::Path(id.clone()),
            axum::body::Bytes::from_static(br#"{"trust_sender":true}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body"),
        )
        .expect("json");
        assert_eq!(body["failed"][0]["restored"], true);
        assert!(live_rx.try_recv().is_none());
        assert_eq!(
            state.contacts.read().await.trust_level(&sender.agent_id()),
            TrustLevel::Unknown,
            "failed commit must not promote sender to Trusted"
        );
        assert!(
            state
                .dm_requests
                .get(&id, now_unix_ms())
                .expect("get")
                .is_some(),
            "failed history commit must restore the row in dm_requests.db"
        );
    }

    #[tokio::test]
    async fn issue2470_accept_reports_restored_false_when_restore_also_fails() {
        let (state, dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let sender = x0x::identity::AgentKeypair::generate().expect("sender");
        let now_ms = now_unix_ms();
        let x0x::dm_requests::EnqueueOutcome::Inserted(id) = state
            .dm_requests
            .enqueue(
                x0x::dm_requests::NewDmRequest {
                    request_id: [0xA1; 16],
                    sender_agent_id: hex::encode(sender.agent_id().as_bytes()),
                    sender_machine_id: hex::encode([0x55u8; 32]),
                    sender_user_id: hex::encode([0x66u8; 32]),
                    origin_authenticated: true,
                    sender_pubkey: sender.public_key().0.to_vec(),
                    payload: Vec::new(),
                    content_type: "text/plain".to_string(),
                    received_at_ms: now_ms,
                    protocol_version: 2,
                },
                now_ms,
            )
            .expect("enqueue")
        else {
            panic!("expected Inserted");
        };

        let db_path = dir.path().join(x0x::dm_requests::DM_REQUESTS_DB_FILE);
        let conn = rusqlite::Connection::open(&db_path).expect("open db");
        conn.execute_batch(
            "CREATE TRIGGER fail_restore BEFORE INSERT ON dm_requests
             BEGIN
                 SELECT RAISE(ABORT, 'simulated restore failure');
             END;",
        )
        .expect("install trigger");
        drop(conn);

        let durable_owner = crate::server::rider_auth::ActorContext::Owner { durable: true };
        let resp = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner),
            axum::extract::Path(id.clone()),
            axum::body::Bytes::from_static(br#"{"trust_sender":true}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body"),
        )
        .expect("json");
        assert_eq!(body["failed"][0]["id"], id);
        assert_eq!(body["failed"][0]["restored"], false);
        assert!(state
            .dm_requests
            .get(&id, now_unix_ms())
            .expect("get")
            .is_none());
    }

    #[tokio::test]
    async fn issue2470_concurrent_double_accept_delivers_once() {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let sender = x0x::identity::AgentKeypair::generate().expect("sender");
        let now_ms = now_unix_ms();
        let x0x::dm_requests::EnqueueOutcome::Inserted(id) = state
            .dm_requests
            .enqueue(
                x0x::dm_requests::NewDmRequest {
                    request_id: [0xB2; 16],
                    sender_agent_id: hex::encode(sender.agent_id().as_bytes()),
                    sender_machine_id: hex::encode([0x55u8; 32]),
                    sender_user_id: hex::encode([0x66u8; 32]),
                    origin_authenticated: true,
                    sender_pubkey: sender.public_key().0.to_vec(),
                    payload: b"concurrent-accept".to_vec(),
                    content_type: "text/plain".to_string(),
                    received_at_ms: now_ms,
                    protocol_version: 2,
                },
                now_ms,
            )
            .expect("enqueue")
        else {
            panic!("expected Inserted");
        };

        let mut live_rx = state.agent.subscribe_direct();
        let durable_owner = crate::server::rider_auth::ActorContext::Owner { durable: true };
        let (r1, r2) = tokio::join!(
            direct_requests_accept(
                State(Arc::clone(&state)),
                axum::extract::Extension(durable_owner.clone()),
                axum::extract::Path(id.clone()),
                axum::body::Bytes::from_static(br#"{"trust_sender":false}"#),
            ),
            direct_requests_accept(
                State(Arc::clone(&state)),
                axum::extract::Extension(durable_owner),
                axum::extract::Path(id),
                axum::body::Bytes::from_static(br#"{"trust_sender":false}"#),
            ),
        );
        let mut statuses = [r1.status(), r2.status()];
        statuses.sort_by_key(|s| s.as_u16());
        assert_eq!(statuses, [StatusCode::OK, StatusCode::NOT_FOUND]);

        assert_eq!(
            live_rx.try_recv().expect("single live delivery").payload,
            b"concurrent-accept"
        );
        assert!(live_rx.try_recv().is_none());
        let history_rows = state
            .agent
            .history()
            .expect("history enabled")
            .store()
            .query(&x0x::history::HistoryQuery::default())
            .expect("query history");
        assert_eq!(history_rows.len(), 1);
    }

    fn enqueue_test_dm_request(
        state: &AppState,
        sender: &x0x::identity::AgentKeypair,
        request_id_byte: u8,
        payload: &[u8],
    ) -> String {
        let now_ms = now_unix_ms();
        let x0x::dm_requests::EnqueueOutcome::Inserted(id) = state
            .dm_requests
            .enqueue(
                x0x::dm_requests::NewDmRequest {
                    request_id: [request_id_byte; 16],
                    sender_agent_id: hex::encode(sender.agent_id().as_bytes()),
                    sender_machine_id: hex::encode([0x55u8; 32]),
                    sender_user_id: hex::encode([0x66u8; 32]),
                    origin_authenticated: true,
                    sender_pubkey: sender.public_key().0.to_vec(),
                    payload: payload.to_vec(),
                    content_type: "text/plain".to_string(),
                    received_at_ms: now_ms,
                    protocol_version: 2,
                },
                now_ms,
            )
            .expect("enqueue")
        else {
            panic!("expected Inserted");
        };
        id
    }

    #[tokio::test]
    async fn blocked_sender_accept_stays_blocked_for_all_trust_sender_values() {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let sender = x0x::identity::AgentKeypair::generate().expect("sender");
        state
            .contacts
            .write()
            .await
            .set_trust(&sender.agent_id(), TrustLevel::Blocked);

        let id1 = enqueue_test_dm_request(&state, &sender, 0xC1, b"blocked-sender-msg-1");
        let id2 = enqueue_test_dm_request(&state, &sender, 0xC4, b"blocked-sender-msg-2");

        let mut live_rx = state.agent.subscribe_direct();
        let durable_owner = crate::server::rider_auth::ActorContext::Owner { durable: true };

        for body_bytes in [
            axum::body::Bytes::new(),
            axum::body::Bytes::from_static(br#"{}"#),
            axum::body::Bytes::from_static(br#"{"trust_sender":true}"#),
            axum::body::Bytes::from_static(br#"{"trust_sender":false}"#),
            axum::body::Bytes::from_static(br#"{"accept_all_from_sender":true}"#),
            axum::body::Bytes::from_static(
                br#"{"trust_sender":true,"accept_all_from_sender":true}"#,
            ),
            axum::body::Bytes::from_static(
                br#"{"trust_sender":false,"accept_all_from_sender":true}"#,
            ),
        ] {
            let resp = direct_requests_accept(
                State(Arc::clone(&state)),
                axum::extract::Extension(durable_owner.clone()),
                axum::extract::Path(id1.clone()),
                body_bytes,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::CONFLICT);
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .expect("read body"),
            )
            .expect("json");
            let err_text = body["error"].as_str().expect("error string");
            assert!(err_text.contains("blocked"), "{err_text}");
            assert!(err_text.contains("PATCH /contacts/:agent_id"), "{err_text}");
            assert!(!err_text.contains("override"), "{err_text}");
            let check_ms = now_unix_ms();
            assert!(
                state
                    .dm_requests
                    .get(&id1, check_ms)
                    .expect("get id1")
                    .is_some(),
                "blocked accept must keep target row queued"
            );
            assert!(
                state
                    .dm_requests
                    .get(&id2, check_ms)
                    .expect("get id2")
                    .is_some(),
                "blocked accept must keep sibling row queued"
            );
            assert_eq!(state.dm_requests.count(check_ms).expect("count"), 2);
            assert!(live_rx.try_recv().is_none());
            assert_eq!(
                state.contacts.read().await.trust_level(&sender.agent_id()),
                TrustLevel::Blocked
            );
            let history_rows = state
                .agent
                .history()
                .expect("history enabled")
                .store()
                .query(&x0x::history::HistoryQuery::default())
                .expect("query history");
            assert!(history_rows.is_empty());
        }

        // Unblocking explicitly via contacts allows a subsequent default accept to succeed
        // without promoting the sender back to Trusted.
        state
            .contacts
            .write()
            .await
            .set_trust(&sender.agent_id(), TrustLevel::Unknown);
        let ok_resp = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner),
            axum::extract::Path(id1.clone()),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let ok_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ok_resp.into_body(), usize::MAX)
                .await
                .expect("read body"),
        )
        .expect("json");
        assert_eq!(ok_body["trusted_sender"], false);
        assert_eq!(
            state.contacts.read().await.trust_level(&sender.agent_id()),
            TrustLevel::Unknown
        );
        let after_ms = now_unix_ms();
        assert!(state
            .dm_requests
            .get(&id1, after_ms)
            .expect("get id1")
            .is_none());
        assert!(state
            .dm_requests
            .get(&id2, after_ms)
            .expect("get id2")
            .is_some());
        assert_eq!(
            live_rx.try_recv().expect("live delivery").payload,
            b"blocked-sender-msg-1"
        );
        assert!(live_rx.try_recv().is_none());
        let history_rows = state
            .agent
            .history()
            .expect("history enabled")
            .store()
            .query(&x0x::history::HistoryQuery::default())
            .expect("query history");
        assert_eq!(history_rows.len(), 1);
    }

    #[tokio::test]
    async fn default_accept_leaves_sender_untrusted_and_delivers_once() {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let known_sender = x0x::identity::AgentKeypair::generate().expect("known sender");
        state
            .contacts
            .write()
            .await
            .set_trust(&known_sender.agent_id(), TrustLevel::Known);
        let unknown_sender = x0x::identity::AgentKeypair::generate().expect("unknown sender");

        let now_ms = now_unix_ms();
        let x0x::dm_requests::EnqueueOutcome::Inserted(id_known) = state
            .dm_requests
            .enqueue(
                x0x::dm_requests::NewDmRequest {
                    request_id: [0xC2; 16],
                    sender_agent_id: hex::encode(known_sender.agent_id().as_bytes()),
                    sender_machine_id: hex::encode([0x55u8; 32]),
                    sender_user_id: hex::encode([0x66u8; 32]),
                    origin_authenticated: true,
                    sender_pubkey: known_sender.public_key().0.to_vec(),
                    payload: b"default-untrusted-known".to_vec(),
                    content_type: "text/plain".to_string(),
                    received_at_ms: now_ms,
                    protocol_version: 2,
                },
                now_ms,
            )
            .expect("enqueue known")
        else {
            panic!("expected Inserted");
        };
        let x0x::dm_requests::EnqueueOutcome::Inserted(id_unknown) = state
            .dm_requests
            .enqueue(
                x0x::dm_requests::NewDmRequest {
                    request_id: [0xC4; 16],
                    sender_agent_id: hex::encode(unknown_sender.agent_id().as_bytes()),
                    sender_machine_id: hex::encode([0x56u8; 32]),
                    sender_user_id: hex::encode([0x67u8; 32]),
                    origin_authenticated: true,
                    sender_pubkey: unknown_sender.public_key().0.to_vec(),
                    payload: b"default-untrusted-unknown".to_vec(),
                    content_type: "text/plain".to_string(),
                    received_at_ms: now_ms + 1,
                    protocol_version: 2,
                },
                now_ms + 1,
            )
            .expect("enqueue unknown")
        else {
            panic!("expected Inserted");
        };

        let mut live_rx = state.agent.subscribe_direct();
        let durable_owner = crate::server::rider_auth::ActorContext::Owner { durable: true };

        for (req_id, body_bytes, sender_id, expected_level, expected_payload) in [
            (
                id_known.clone(),
                axum::body::Bytes::new(),
                known_sender.agent_id(),
                TrustLevel::Known,
                b"default-untrusted-known".as_slice(),
            ),
            (
                id_unknown.clone(),
                axum::body::Bytes::from_static(br#"{}"#),
                unknown_sender.agent_id(),
                TrustLevel::Unknown,
                b"default-untrusted-unknown".as_slice(),
            ),
        ] {
            let resp = direct_requests_accept(
                State(Arc::clone(&state)),
                axum::extract::Extension(durable_owner.clone()),
                axum::extract::Path(req_id.clone()),
                body_bytes,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .expect("read body"),
            )
            .expect("json");
            assert_eq!(body["trusted_sender"], false);
            assert_eq!(
                state.contacts.read().await.trust_level(&sender_id),
                expected_level
            );
            assert!(state
                .dm_requests
                .get(&req_id, now_unix_ms())
                .expect("get")
                .is_none());
            assert_eq!(
                live_rx.try_recv().expect("live delivery").payload,
                expected_payload
            );
            assert!(live_rx.try_recv().is_none());
        }

        let history_rows = state
            .agent
            .history()
            .expect("history enabled")
            .store()
            .query(&x0x::history::HistoryQuery::default())
            .expect("query history");
        assert_eq!(history_rows.len(), 2);
    }

    #[tokio::test]
    async fn explicit_trust_sender_true_promotes_sender_to_trusted() {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let sender = x0x::identity::AgentKeypair::generate().expect("sender");
        state
            .contacts
            .write()
            .await
            .set_trust(&sender.agent_id(), TrustLevel::Known);
        let id = enqueue_test_dm_request(&state, &sender, 0xC5, b"explicit-trust-msg");

        let mut live_rx = state.agent.subscribe_direct();
        let durable_owner = crate::server::rider_auth::ActorContext::Owner { durable: true };
        let resp = direct_requests_accept(
            State(Arc::clone(&state)),
            axum::extract::Extension(durable_owner),
            axum::extract::Path(id.clone()),
            axum::body::Bytes::from_static(br#"{"trust_sender":true}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body"),
        )
        .expect("json");
        assert_eq!(body["trusted_sender"], true);
        assert_eq!(
            state.contacts.read().await.trust_level(&sender.agent_id()),
            TrustLevel::Trusted
        );
        assert!(state
            .dm_requests
            .get(&id, now_unix_ms())
            .expect("get")
            .is_none());
        assert_eq!(
            live_rx.try_recv().expect("live delivery").payload,
            b"explicit-trust-msg"
        );
        assert!(live_rx.try_recv().is_none());
        let history_rows = state
            .agent
            .history()
            .expect("history enabled")
            .store()
            .query(&x0x::history::HistoryQuery::default())
            .expect("query history");
        assert_eq!(history_rows.len(), 1);
    }

    async fn accept_with(
        state: &Arc<AppState>,
        id: &str,
        body: &'static [u8],
    ) -> (StatusCode, serde_json::Value) {
        let resp = direct_requests_accept(
            State(Arc::clone(state)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            axum::extract::Path(id.to_string()),
            axum::body::Bytes::from_static(body),
        )
        .await;
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    #[tokio::test]
    async fn accept_allow_dm_stores_a_record_bound_to_the_request_owner() {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");
        let sender = x0x::identity::AgentKeypair::generate().expect("sender");
        let id = enqueue_test_dm_request(&state, &sender, 0xD1, b"allow me");

        let (status, body) =
            accept_with(&state, &id, br#"{"allow_dm":true,"trust_sender":true}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            state
                .dm_requests
                .get(&id, now_unix_ms())
                .expect("get")
                .is_some(),
            "a refused accept leaves the request queued"
        );
        assert!(!state.contacts.read().await.contains(&sender.agent_id()));

        let (status, body) =
            accept_with(&state, &id, br#"{"allow_dm":true,"trust_sender":false}"#).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["trusted_sender"], false);
        assert_eq!(body["dm_allowed"], true);
        let contacts = state.contacts.read().await;
        assert_eq!(
            contacts.trust_level(&sender.agent_id()),
            TrustLevel::Unknown
        );
        assert_eq!(
            contacts.dm_allow(&sender.agent_id()).expect("record").owner,
            Some(x0x::identity::UserId([0x66; 32]))
        );
    }

    #[tokio::test]
    async fn accept_without_allow_dm_or_of_a_blocked_sender_stores_no_record() {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");
        let sender = x0x::identity::AgentKeypair::generate().expect("sender");
        let id = enqueue_test_dm_request(&state, &sender, 0xD2, b"once");
        let (status, body) = accept_with(&state, &id, b"").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["dm_allowed"], false);
        assert_eq!(
            state.contacts.read().await.dm_allow(&sender.agent_id()),
            None
        );

        let id = enqueue_test_dm_request(&state, &sender, 0xD3, b"blocked");
        state
            .contacts
            .write()
            .await
            .set_trust(&sender.agent_id(), TrustLevel::Blocked);
        let (status, body) = accept_with(&state, &id, br#"{"allow_dm":true}"#).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(
            state.contacts.read().await.trust_level(&sender.agent_id()),
            TrustLevel::Blocked
        );
    }

    #[tokio::test]
    async fn promote_unless_blocked_and_revert_helpers() {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let blocked = x0x::identity::AgentKeypair::generate().expect("blocked");
        state
            .contacts
            .write()
            .await
            .set_trust(&blocked.agent_id(), TrustLevel::Blocked);
        assert_eq!(
            promote_unless_blocked(&state, &blocked.agent_id()).await,
            None
        );
        assert_eq!(
            state.contacts.read().await.trust_level(&blocked.agent_id()),
            TrustLevel::Blocked
        );

        let absent = x0x::identity::AgentKeypair::generate().expect("absent");
        let prev_absent = promote_unless_blocked(&state, &absent.agent_id())
            .await
            .expect("unknown sender promoted");
        assert_eq!(prev_absent, PreviousContactTrust::Absent);
        assert_eq!(
            state.contacts.read().await.trust_level(&absent.agent_id()),
            TrustLevel::Trusted
        );
        revert_promotion_if_still_trusted(&state, &absent.agent_id(), prev_absent).await;
        {
            let contacts = state.contacts.read().await;
            assert!(!contacts.contains(&absent.agent_id()));
            assert_eq!(
                contacts.trust_level(&absent.agent_id()),
                TrustLevel::Unknown
            );
        }

        let known = x0x::identity::AgentKeypair::generate().expect("known");
        state
            .contacts
            .write()
            .await
            .set_trust(&known.agent_id(), TrustLevel::Known);
        let prev_known = promote_unless_blocked(&state, &known.agent_id())
            .await
            .expect("known sender promoted");
        assert_eq!(
            prev_known,
            PreviousContactTrust::Existing {
                trust_level: TrustLevel::Known,
                identity_type: IdentityType::Known,
            }
        );
        assert_eq!(
            state.contacts.read().await.trust_level(&known.agent_id()),
            TrustLevel::Trusted
        );
        revert_promotion_if_still_trusted(&state, &known.agent_id(), prev_known).await;
        assert_eq!(
            state.contacts.read().await.trust_level(&known.agent_id()),
            TrustLevel::Known
        );

        let race_blocked = x0x::identity::AgentKeypair::generate().expect("race_blocked");
        let prev_race = promote_unless_blocked(&state, &race_blocked.agent_id())
            .await
            .expect("unknown sender promoted");
        state
            .contacts
            .write()
            .await
            .set_trust(&race_blocked.agent_id(), TrustLevel::Blocked);
        revert_promotion_if_still_trusted(&state, &race_blocked.agent_id(), prev_race).await;
        assert_eq!(
            state
                .contacts
                .read()
                .await
                .trust_level(&race_blocked.agent_id()),
            TrustLevel::Blocked
        );
    }

    #[tokio::test]
    async fn accept_claimed_requests_read_check_refuses_and_restores_when_sender_blocked_after_claim(
    ) {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let sender = x0x::identity::AgentKeypair::generate().expect("sender");
        let id1 = enqueue_test_dm_request(&state, &sender, 0xC3, b"race-blocked-msg-1");
        let id2 = enqueue_test_dm_request(&state, &sender, 0xC5, b"race-blocked-msg-2");

        let (_, claimed) = state
            .dm_requests
            .take_for_sender_by_id(&id1, now_unix_ms())
            .expect("take_for_sender_by_id")
            .expect("claimed entries");
        assert_eq!(claimed.len(), 2);

        // Set Blocked before calling accept_claimed_requests with None so the read check catches it.
        state
            .contacts
            .write()
            .await
            .set_trust(&sender.agent_id(), TrustLevel::Blocked);

        let mut live_rx = state.agent.subscribe_direct();
        let outcome = accept_claimed_requests(&state, claimed, None).await;

        assert!(outcome.accepted_ids.is_empty());
        assert!(outcome.had_blocked_failure);
        assert!(!outcome.promoted_sender);
        assert_eq!(outcome.failed_entries.len(), 2);
        assert!(outcome
            .failed_entries
            .iter()
            .all(|entry| entry["restored"] == true));
        assert_eq!(
            state.contacts.read().await.trust_level(&sender.agent_id()),
            TrustLevel::Blocked
        );
        let after_ms = now_unix_ms();
        assert!(state
            .dm_requests
            .get(&id1, after_ms)
            .expect("get id1")
            .is_some());
        assert!(state
            .dm_requests
            .get(&id2, after_ms)
            .expect("get id2")
            .is_some());
        assert_eq!(state.dm_requests.count(after_ms).expect("count"), 2);
        assert!(live_rx.try_recv().is_none());
        let history_rows = state
            .agent
            .history()
            .expect("history enabled")
            .store()
            .query(&x0x::history::HistoryQuery::default())
            .expect("query history");
        assert!(history_rows.is_empty());
    }

    #[tokio::test]
    async fn accept_claimed_requests_write_lock_refuses_late_block_without_history_write() {
        let (state, _dir) = super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("test state");

        let sender = x0x::identity::AgentKeypair::generate().expect("sender");
        let id1 = enqueue_test_dm_request(&state, &sender, 0xC6, b"write-lock-blocked-1");
        let id2 = enqueue_test_dm_request(&state, &sender, 0xC7, b"write-lock-blocked-2");

        let (_, claimed) = state
            .dm_requests
            .take_for_sender_by_id(&id1, now_unix_ms())
            .expect("take_for_sender_by_id")
            .expect("claimed entries");
        assert_eq!(claimed.len(), 2);

        let mut live_rx = state.agent.subscribe_direct();
        let mut contacts_guard = state.contacts.write().await;
        let accept_task = tokio::spawn({
            let state = Arc::clone(&state);
            let sender_id = sender.agent_id();
            async move { accept_claimed_requests(&state, claimed, Some(sender_id)).await }
        });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        contacts_guard.set_trust(&sender.agent_id(), TrustLevel::Blocked);
        drop(contacts_guard);

        let outcome = accept_task.await.expect("accept task");

        assert!(outcome.accepted_ids.is_empty());
        assert!(outcome.had_blocked_failure);
        assert!(!outcome.promoted_sender);
        assert_eq!(outcome.failed_entries.len(), 2);
        assert!(outcome
            .failed_entries
            .iter()
            .all(|entry| entry["restored"] == true));
        assert_eq!(
            state.contacts.read().await.trust_level(&sender.agent_id()),
            TrustLevel::Blocked
        );
        let after_ms = now_unix_ms();
        assert!(state
            .dm_requests
            .get(&id1, after_ms)
            .expect("get id1")
            .is_some());
        assert!(state
            .dm_requests
            .get(&id2, after_ms)
            .expect("get id2")
            .is_some());
        assert_eq!(state.dm_requests.count(after_ms).expect("count"), 2);
        assert!(live_rx.try_recv().is_none());
        let history_rows = state
            .agent
            .history()
            .expect("history enabled")
            .store()
            .query(&x0x::history::HistoryQuery::default())
            .expect("query history");
        assert!(history_rows.is_empty());
    }

    fn durable_request(extra: serde_json::Value) -> DirectSendRequest {
        let mut body = serde_json::json!({
            "agent_id": hex::encode(test_agent_id(2).as_bytes()),
            "payload": "aGVsbG8=",
        });
        if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
            body.extend(extra.clone());
        }
        parse_request(body)
    }

    /// WHY: #2378 a durable send that omits `logical_id` gets an `auto:` id
    /// the caller can query receipts by; the opt-out gets none and a
    /// caller's id is used as given.
    #[test]
    fn issue2378_durable_send_without_logical_id_gets_an_auto_id() {
        let (me, peer) = (test_agent_id(1), test_agent_id(2));
        let effective = |req: &DirectSendRequest| {
            let mut config = direct_send_config_for_request(req, me, peer).expect("valid request");
            let id = effective_logical_id(req, &mut config, me, peer);
            (id, config.logical_request_id)
        };

        let (auto, rid) = effective(&durable_request(serde_json::json!({})));
        let auto = auto.expect("a durable send gets an id");
        let uuid = auto.strip_prefix("auto:").expect("auto: prefix");
        assert_eq!(uuid.len(), 36);
        assert_eq!(
            uuid::Uuid::parse_str(uuid).map(|u| u.get_version_num()),
            Ok(4)
        );
        let parsed = x0x::dm::DmLogicalId::parse(&auto).expect("a valid logical id");
        assert_eq!(rid, Some(parsed.request_id(me, peer)));
        let (again, _) = effective(&durable_request(serde_json::json!({})));
        assert_ne!(again.as_deref(), Some(auto.as_str()), "fresh per send");

        let (none, rid) = effective(&durable_request(
            serde_json::json!({"require_durable_app_ack": false}),
        ));
        assert_eq!(none, None);
        assert_eq!(rid, None, "the opt-out keeps a random request id");

        let (given, rid) = effective(&durable_request(
            serde_json::json!({"logical_id": "order-42"}),
        ));
        assert_eq!(given.as_deref(), Some("order-42"));
        let expected = x0x::dm::DmLogicalId::parse("order-42")
            .expect("valid")
            .request_id(me, peer);
        assert_eq!(rid, Some(expected));
    }

    /// WHY: #2378 an `auto:` id is a real key: after the send gives up, the
    /// receipt query derives the same request id and finds the ledger entry.
    #[test]
    fn issue2378_auto_id_resolves_through_the_receipt_query() {
        let (me, peer) = (test_agent_id(1), test_agent_id(2));
        let req = durable_request(serde_json::json!({}));
        let mut config = direct_send_config_for_request(&req, me, peer).expect("valid");
        let auto = effective_logical_id(&req, &mut config, me, peer).expect("auto id");
        let rid = config
            .logical_request_id
            .expect("auto id derives a request id");
        let acks = x0x::dm::InFlightAcks::new();
        let _rx = acks.register_for_protocol(rid, x0x::dm::DM_PROTOCOL_DURABLE_ACK, peer, None);
        acks.abandon(&rid);
        let body = direct_receipt_body(&auto, &hex::encode(peer.as_bytes()), me, &acks)
            .expect("an auto id is a valid receipt key")
            .body;
        assert_eq!(body["status"], "pending");
        assert_eq!(body["request_id"], hex::encode(rid));
        assert_eq!(body["logical_id"], auto);
    }

    /// WHY: #2378 keeps the `deliver_until_requires_logical_id` 400: the
    /// route must check it before it generates an `auto:` id.
    #[tokio::test]
    async fn issue2378_deliver_until_without_logical_id_is_still_400() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let req = durable_request(serde_json::json!({
            "deliver_until_ms": now_unix_ms() + 60_000,
        }));
        let resp = direct_send(
            State(Arc::clone(&state)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Json(req),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("decode body");
        assert_eq!(body["error"], "deliver_until_requires_logical_id");
        assert!(state.direct_send_outbox.snapshot().await.is_empty());
    }

    /// WHY: #2378 a durable 200 echoes the id the send ran under; the
    /// opt-out 200 has no `logical_id`, as before.
    #[tokio::test]
    async fn issue2378_durable_200_echoes_the_auto_id() {
        use base64::Engine as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let send = |durable: bool| {
            let state = Arc::clone(&state);
            async move {
                let req = parse_request(serde_json::json!({
                    "agent_id": hex::encode(state.agent.agent_id().as_bytes()),
                    "payload": base64::engine::general_purpose::STANDARD.encode(b"self"),
                    "require_durable_app_ack": durable,
                }));
                let resp = direct_send(
                    State(state),
                    axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                        durable: true,
                    }),
                    Json(req),
                )
                .await
                .into_response();
                let status = resp.status();
                let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .expect("read body");
                let body: serde_json::Value = serde_json::from_slice(&bytes).expect("decode body");
                (status, body)
            }
        };
        let (status, body) = send(true).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(body["path"], "loopback");
        let id = body["logical_id"].as_str().expect("logical_id echoed");
        assert!(id.starts_with("auto:"), "body: {body}");
        assert!(x0x::dm::DmLogicalId::parse(id).is_ok(), "body: {body}");

        let (status, body) = send(false).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert!(body.get("logical_id").is_none(), "body: {body}");

        // Loopback returns before strict-send diagnostics; a durable send to a
        // remote peer records a `last_durable_send` entry named with `auto:`.
        // Opt out of default 24 h queueing so the unqueued remote 404 still
        // returns synchronously while recording `last_durable_send` with `auto:`.
        let remote_req = parse_request(serde_json::json!({
            "agent_id": hex::encode(test_agent_id(9).as_bytes()),
            "payload": base64::engine::general_purpose::STANDARD.encode(b"remote"),
            "queue_on_ack_timeout_ms": 0,
        }));
        let remote_resp = direct_send(
            State(Arc::clone(&state)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Json(remote_req),
        )
        .await
        .into_response();
        assert_eq!(remote_resp.status(), StatusCode::NOT_FOUND);
        let snap = state.agent.direct_messaging().diagnostics_snapshot();
        let last = snap
            .last_durable_send
            .as_ref()
            .expect("remote durable send records diagnostics");
        assert!(
            last.logical_id
                .as_deref()
                .is_some_and(|v| v.starts_with("auto:")),
            "expected auto logical_id on last_durable_send: {last:?}"
        );
        assert!(
            last.request_id.is_some(),
            "expected request_id on last_durable_send: {last:?}"
        );
    }

    /// WHY: #2378 the default product window is 8 s per attempt, two
    /// attempts and one 8 s backoff: 24 s.
    #[test]
    fn issue2378_configured_ack_window_is_24s_by_default() {
        assert_eq!(
            configured_ack_window_ms(&direct_message_send_config()),
            24_000
        );
        let mut config = direct_message_send_config();
        config.max_retries = 0;
        assert_eq!(configured_ack_window_ms(&config), 8_000);
    }

    /// WHY: #2378 a durable 504 names the recipient, the ACK window and the
    /// attempts when the gossip ACK wait ran, and keeps every legacy field.
    /// A deadline cut omits the window; a non-durable 504 is unchanged.
    #[tokio::test]
    async fn issue2378_durable_504_body_carries_follow_up_fields() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let peer = test_agent_id(9);
        let peer_hex = hex::encode(peer.as_bytes());
        let window = configured_ack_window_ms(&direct_message_send_config());
        let stages = x0x::dm::DurableSendStages {
            strict_gate_ms: 12,
            publish_ms: 3_000,
            ack_wait_ms: 24_000,
            elapsed_ms: 27_012,
        };
        let timeout = |reason, stages| x0x::dm::DmError::Timeout {
            retries: 1,
            elapsed: Duration::from_millis(27_012),
            reason,
            stages,
        };
        let err = timeout(x0x::dm::TimeoutReason::AckTimeout, Some(stages));
        let (status, Json(body)) = direct_send_error_response(
            &state,
            &err,
            true,
            Some("auto:0b6c3e1e-8d43-4f43-9a51-0d2c9f6a7b10"),
            peer,
            window,
        );
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
        let mut legacy = dm_error_body("timeout", &err);
        attach_recipient_ack_diagnostics(&mut legacy, None, 0);
        attach_ack_unknown(
            &mut legacy,
            Some("auto:0b6c3e1e-8d43-4f43-9a51-0d2c9f6a7b10"),
        );
        for (key, value) in legacy.as_object().expect("object") {
            assert_eq!(&body[key], value, "legacy field {key} changed");
        }
        assert_eq!(body["reason"], "ack_timeout");
        assert_eq!(body["outcome"], "ack_unknown");
        assert_eq!(
            body["logical_id"],
            "auto:0b6c3e1e-8d43-4f43-9a51-0d2c9f6a7b10"
        );
        assert_eq!(body["agent_id"], peer_hex);
        assert_eq!(body["ack_window_ms"], 24_000);
        assert_eq!(body["attempts"], 2);
        assert_eq!(body["path"], "gossip_inbox");

        let cut = timeout(
            x0x::dm::TimeoutReason::Deadline,
            Some(x0x::dm::DurableSendStages {
                publish_ms: 30_000,
                elapsed_ms: 30_000,
                ..Default::default()
            }),
        );
        let (_, Json(body)) =
            direct_send_error_response(&state, &cut, true, Some("order-1"), peer, window);
        assert_eq!(body["agent_id"], peer_hex);
        for key in ["ack_window_ms", "attempts", "path"] {
            assert!(body.get(key).is_none(), "{key} must be omitted: {body}");
        }

        let (_, Json(body)) = direct_send_error_response(&state, &err, false, None, peer, window);
        for key in [
            "outcome",
            "logical_id",
            "agent_id",
            "ack_window_ms",
            "attempts",
            "path",
        ] {
            assert!(
                body.get(key).is_none(),
                "non-durable 504 gained {key}: {body}"
            );
        }
    }

    /// WHY: #2378 `ack_timeout_ms` is clamped, not refused, and sets only
    /// the per-attempt timeout of this request; without it the 8 s default
    /// and every other config field stay as they were.
    #[test]
    fn issue2378_ack_timeout_ms_clamps_and_sets_only_the_attempt_timeout() {
        let base = config_ok(serde_json::json!({ "agent_id": "00".repeat(32), "payload": "" }));
        assert_eq!(base.timeout_per_attempt, Duration::from_secs(8));
        for (asked, applied) in [
            (0, 2_000),
            (1_999, 2_000),
            (2_000, 2_000),
            (12_000, 12_000),
            (20_000, 20_000),
            (25_000, 20_000),
            (u64::MAX, 20_000),
        ] {
            let config = config_ok(serde_json::json!({
                "agent_id": "00".repeat(32),
                "payload": "",
                "ack_timeout_ms": asked,
            }));
            assert_eq!(config.timeout_per_attempt, Duration::from_millis(applied));
            let expected = x0x::dm::DmSendConfig {
                timeout_per_attempt: config.timeout_per_attempt,
                ..base.clone()
            };
            assert_eq!(format!("{config:?}"), format!("{expected:?}"));
        }
        assert_eq!(
            direct_message_send_config().timeout_per_attempt,
            Duration::from_secs(8),
            "the shared config other callers use is untouched"
        );
    }

    /// WHY: #2378 the 504 `ack_window_ms` reports the window this request
    /// ran with, and the send's absolute budget is not clipped below it.
    #[test]
    fn issue2378_ack_timeout_ms_sets_the_window_and_fits_the_send_budget() {
        let config = config_ok(serde_json::json!({
            "agent_id": "00".repeat(32),
            "payload": "",
            "ack_timeout_ms": 20_000,
        }));
        assert_eq!(configured_ack_window_ms(&config), 60_000);
        let budget = crate::dm_evidence::ordinary_send_budget(&config, None);
        assert!(budget > config.ack_window(), "budget {budget:?}");
    }

    /// WHY: #2378 the CLI waits `DIRECT_SEND_TIMEOUT` (90 s) for default
    /// `/direct/send` calls and `DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT` (125 s)
    /// when `--ack-timeout-ms` is set (`x0x-client`). Both must cover the
    /// daemon's worst-case `ordinary_send_budget` (not only `ack_window()`)
    /// so the CLI receives the 504 body instead of timing out first.
    #[test]
    fn issue2378_cli_send_timeout_covers_every_route_ack_window() {
        let default_budget =
            crate::dm_evidence::ordinary_send_budget(&direct_message_send_config(), None);
        assert!(
            default_budget <= x0x_client::DIRECT_SEND_TIMEOUT,
            "default direct_message_send_config budget {default_budget:?} exceeds {:?}",
            x0x_client::DIRECT_SEND_TIMEOUT
        );

        for durable in [true, false] {
            for asked in [0, 1_999, 2_000, 8_000, 12_345, 20_000, 25_000, u64::MAX] {
                let config = config_ok(serde_json::json!({
                    "agent_id": "00".repeat(32),
                    "payload": "",
                    "require_durable_app_ack": durable,
                    "ack_timeout_ms": asked,
                }));
                let budget = crate::dm_evidence::ordinary_send_budget(&config, None);
                assert!(
                    budget <= x0x_client::DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT,
                    "durable={durable} ack_timeout_ms={asked}: budget {budget:?} exceeds {:?}",
                    x0x_client::DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT
                );
            }
        }
    }

    /// WHY: #2378 a queued send uses the worker's attempt budget, so the
    /// pair is refused instead of ignored; a non-durable send also waits
    /// per attempt for its ACK, so it takes the field.
    #[test]
    fn issue2378_ack_timeout_ms_with_deliver_until_is_400_and_v1_accepts_it() {
        let rejection = direct_send_config_for_request(
            &durable_request(serde_json::json!({
                "logical_id": "order-1",
                "deliver_until_ms": 1_800_000_000_000u64,
                "ack_timeout_ms": 12_000,
            })),
            test_agent_id(1),
            test_agent_id(2),
        )
        .expect_err("queued send with ack_timeout_ms is refused");
        assert_eq!(rejection.status, StatusCode::BAD_REQUEST);
        assert_eq!(rejection.code, "ack_timeout_with_deliver_until");

        let v1 = config_ok(serde_json::json!({
            "agent_id": "00".repeat(32),
            "payload": "",
            "require_durable_app_ack": false,
            "ack_timeout_ms": 12_000,
        }));
        assert_eq!(v1.timeout_per_attempt, Duration::from_secs(12));
    }

    /// Default durable user DMs receive the 24 h horizon unless `0`, non-durable,
    /// `deliver_until_ms`, or internal protocol payload; explicit non-zero values
    /// clamp to 24 h and are refused only when explicitly paired with
    /// non-durable or `deliver_until_ms`.
    #[test]
    fn issue2378_queue_on_ack_timeout_validation_and_horizon_clamp() {
        let horizon = |extra| explicit_queue_on_ack_timeout_horizon_ms(&durable_request(extra));
        assert_eq!(horizon(serde_json::json!({})), None);
        assert_eq!(
            horizon(serde_json::json!({"queue_on_ack_timeout_ms": 0})),
            None
        );
        assert_eq!(
            horizon(serde_json::json!({"queue_on_ack_timeout_ms": 900_000})),
            Some(900_000)
        );
        assert_eq!(
            horizon(serde_json::json!({"queue_on_ack_timeout_ms": u64::MAX})),
            Some(DIRECT_SEND_MAX_HORIZON_MS)
        );

        let effective = |extra, durable, internal| {
            effective_queue_on_ack_timeout_horizon_ms(&durable_request(extra), durable, internal)
        };
        assert_eq!(
            effective(serde_json::json!({}), true, false),
            Some(DIRECT_SEND_MAX_HORIZON_MS)
        );
        assert_eq!(effective(serde_json::json!({}), true, true), None);
        assert_eq!(effective(serde_json::json!({}), false, false), None);
        assert_eq!(
            effective(
                serde_json::json!({"queue_on_ack_timeout_ms": 0}),
                true,
                false
            ),
            None
        );
        assert_eq!(
            effective(
                serde_json::json!({"queue_on_ack_timeout_ms": 60_000}),
                true,
                true
            ),
            Some(60_000)
        );
        assert_eq!(
            effective(
                serde_json::json!({"queue_on_ack_timeout_ms": u64::MAX}),
                true,
                false
            ),
            Some(DIRECT_SEND_MAX_HORIZON_MS)
        );
        assert_eq!(
            effective(
                serde_json::json!({
                    "logical_id": "order-1",
                    "deliver_until_ms": 1_800_000_000_000u64,
                }),
                true,
                false
            ),
            None
        );

        let refusal = |extra| {
            direct_send_config_for_request(
                &durable_request(extra),
                test_agent_id(1),
                test_agent_id(2),
            )
            .map(|_| ())
            .map_err(|r| (r.status, r.code))
        };
        assert_eq!(
            refusal(serde_json::json!({"require_durable_app_ack": false})),
            Ok(()),
            "omitting queue_on_ack_timeout_ms on non-durable send must not trigger 400"
        );
        assert_eq!(
            refusal(serde_json::json!({
                "logical_id": "order-1",
                "deliver_until_ms": 1_800_000_000_000u64,
            })),
            Ok(()),
            "omitting queue_on_ack_timeout_ms with deliver_until_ms must not trigger 400"
        );
        assert_eq!(
            refusal(serde_json::json!({
                "require_durable_app_ack": false,
                "queue_on_ack_timeout_ms": 60_000,
            })),
            Err((
                StatusCode::BAD_REQUEST,
                "queue_on_ack_timeout_requires_durable_ack"
            ))
        );
        assert_eq!(
            refusal(serde_json::json!({
                "logical_id": "order-1",
                "deliver_until_ms": 1_800_000_000_000u64,
                "queue_on_ack_timeout_ms": 60_000,
            })),
            Err((
                StatusCode::BAD_REQUEST,
                "queue_on_ack_timeout_with_deliver_until"
            ))
        );
        assert_eq!(
            refusal(serde_json::json!({
                "require_durable_app_ack": false,
                "queue_on_ack_timeout_ms": 0,
            })),
            Ok(()),
            "0 is off, so it is not refused"
        );
        assert_eq!(
            refusal(serde_json::json!({"queue_on_ack_timeout_ms": 60_000})),
            Ok(())
        );
    }

    fn published_timeout(ack_wait_ms: u64) -> x0x::dm::DmError {
        x0x::dm::DmError::Timeout {
            retries: 1,
            elapsed: Duration::from_millis(3_012 + ack_wait_ms),
            reason: x0x::dm::TimeoutReason::AckTimeout,
            stages: Some(x0x::dm::DurableSendStages {
                strict_gate_ms: 12,
                publish_ms: 3_000,
                ack_wait_ms,
                elapsed_ms: 3_012 + ack_wait_ms,
            }),
        }
    }

    fn queue_for(horizon_ms: u64) -> Option<QueueOnAckTimeout> {
        Some(QueueOnAckTimeout {
            horizon_ms,
            payload: b"hello".to_vec(),
            options: DirectSendOptions::default(),
            makes_contact: true,
        })
    }

    /// WHY: #2378 an opted-in durable send that published and timed out is
    /// queued under the same logical_id and request id, answers 202
    /// `queued` with `queued_after` and the 504's stage timers, and its
    /// receipt then reads `queued`.
    #[tokio::test]
    async fn issue2378_queue_on_ack_timeout_queues_under_the_same_ids() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let me = state.agent.agent_id();
        let peer = test_agent_id(9);
        let rid = x0x::dm::DmLogicalId::parse("order-2378")
            .expect("valid")
            .request_id(me, peer);
        let err = published_timeout(24_000);
        let before = now_unix_ms();
        let (status, Json(body)) = queue_after_ack_timeout(
            &state,
            &err,
            queue_for(900_000),
            Some("order-2378"),
            Some(rid),
            peer,
        )
        .await
        .expect("an opted-in published timeout is queued");
        let after = now_unix_ms();
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(body["ok"], true);
        assert_eq!(body["outcome"], "queued");
        assert_eq!(body["queued_after"], "ack_timeout");
        assert_eq!(body["logical_id"], "order-2378");
        assert_eq!(body["request_id"], hex::encode(rid));
        assert_eq!(body["agent_id"], hex::encode(peer.as_bytes()));
        let until = body["deliver_until_ms"].as_u64().expect("deadline");
        assert!((before + 900_000..=after + 900_000).contains(&until));
        let timeout_body = dm_error_body("timeout", &err);
        for key in [
            "reason",
            "strict_gate_ms",
            "publish_ms",
            "ack_wait_ms",
            "elapsed_ms",
            "budget_stage",
        ] {
            assert_eq!(body[key], timeout_body[key], "{key}");
        }
        assert_eq!(body["reason"], "ack_timeout");

        let held = state.direct_send_outbox.snapshot().await;
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].logical_id, "order-2378");
        assert_eq!(held[0].request_id, hex::encode(rid));
        assert_eq!(held[0].payload, b"hello");
        assert_eq!(held[0].deliver_until_ms, until);

        let acks = state.agent.dm_inflight_acks();
        let lookup = direct_receipt_body("order-2378", &hex::encode(peer.as_bytes()), me, &acks)
            .expect("valid receipt key");
        let receipt = state
            .direct_send_outbox
            .receipt(&lookup.recipient, &lookup.request_id, lookup.ledger)
            .await;
        assert_eq!(receipt.status, "queued");
    }

    /// WHY: #2378 without opt-in (`queue_on_ack_timeout_ms` absent or 0)
    /// and on non-retryable policy/content errors, the plain error stands
    /// and nothing is stored.
    #[tokio::test]
    async fn issue2378_queue_on_ack_timeout_keeps_the_error_when_not_eligible() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let peer = test_agent_id(9);
        let rid = [0x23; 16];
        let cases = [
            (published_timeout(24_000), None),
            (
                x0x::dm::DmError::PeerLikelyOffline {
                    phi: 9.5,
                    last_seen_ms_ago: Some(5_000_000),
                },
                None,
            ),
            (
                x0x::dm::DmError::RecipientRejected {
                    reason: "reject_blocked".to_string(),
                },
                queue_for(60_000),
            ),
            (
                x0x::dm::DmError::RecipientPairingDenied {
                    denial: x0x::key_move::PairingDenial::BindingRevoked,
                },
                queue_for(60_000),
            ),
            (
                x0x::dm::DmError::RecipientMachineRevoked {
                    machine: x0x::identity::MachineId([0xaa; 32]),
                },
                queue_for(60_000),
            ),
            (
                x0x::dm::DmError::IdempotencyConflict("different bytes".to_string()),
                queue_for(60_000),
            ),
            (
                x0x::dm::DmError::RecipientUpgradeRequired {
                    capability: "durable_ack",
                },
                queue_for(60_000),
            ),
            (
                x0x::dm::DmError::RecipientCapabilityUnavailable {
                    capability: "durable_ack",
                },
                queue_for(60_000),
            ),
            (
                x0x::dm::DmError::PayloadTooLarge {
                    len: 100,
                    max: 50,
                    limit: x0x::dm::DmPayloadLimit::LocalGossip,
                },
                queue_for(60_000),
            ),
            (
                x0x::dm::DmError::EnvelopeConstruction("bad key".to_string()),
                queue_for(60_000),
            ),
        ];
        for (err, queue) in cases {
            let queued =
                queue_after_ack_timeout(&state, &err, queue, Some("order-1"), Some(rid), peer)
                    .await;
            assert!(queued.is_none(), "{err:?} must not queue");
        }
        assert!(state.direct_send_outbox.snapshot().await.is_empty());
    }

    #[test]
    fn payload_too_large_body_names_the_effective_limit_and_the_file_route() {
        let error = x0x::dm::check_gossip_payload(&vec![b'a'; 100_000], Some(65_536))
            .expect_err("over the v0.68 cap");
        let (status, code) = dm_error_status_code(&error);
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let body = dm_error_body(code, &error);
        assert_eq!(body["error"], "payload_too_large");
        assert_eq!(body["max_payload_bytes"], 49_152);
        assert_eq!(body["limit_source"], "peer_max_envelope_bytes");
        assert_eq!(body["peer_max_envelope_bytes"], 65_536);
        let detail = body["detail"].as_str().expect("detail");
        assert!(detail.contains("49152"), "{detail}");
        assert!(detail.contains("POST /files/send"), "{detail}");

        let local = x0x::dm::check_gossip_payload(
            &vec![b'a'; x0x::dm::MAX_PAYLOAD_BYTES + 1],
            Some(x0x::dm::MAX_ENVELOPE_BYTES),
        )
        .expect_err("over the local cap");
        let body = dm_error_body("payload_too_large", &local);
        assert_eq!(body["max_payload_bytes"], 262_144);
        assert_eq!(body["limit_source"], "local_gossip_cap");
        assert!(body.get("peer_max_envelope_bytes").is_none());
    }

    #[tokio::test]
    async fn queueing_over_48_kib_follows_the_recipient_advert() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let me = state.agent.agent_id();
        let peer = test_agent_id(12);
        let now = now_unix_ms();
        let until = now + 60_000;
        let req = parse_request(serde_json::json!({
            "agent_id": hex::encode(peer.as_bytes()),
            "payload": "aGVsbG8=",
            "logical_id": "large-1",
            "deliver_until_ms": until,
        }));
        let rid = direct_send_config_for_request(&req, me, peer)
            .expect("valid")
            .logical_request_id
            .expect("request id");
        let queue = || {
            let obligation = queued_obligation(
                "large-1",
                direct_send_options(&req),
                peer,
                vec![b'a'; 100_000],
                (until, rid),
                now,
            );
            queue_direct_send_with_history(
                &state.agent,
                &state.direct_send_outbox,
                peer,
                rid,
                obligation,
                no_ledger_record(),
            )
        };
        let advertise = |max_envelope_bytes, at| {
            let mut caps = x0x::dm::DmCapabilities::v2_durable_gossip_ready(vec![7; 1184]);
            caps.max_envelope_bytes = max_envelope_bytes;
            assert!(state.agent.capability_store().insert(
                peer,
                x0x::identity::MachineId([9; 32]),
                caps,
                at,
            ));
        };

        let (status, Json(body)) = queue().await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body["limit_source"], "peer_advert_missing");

        advertise(65_536, now);
        let (status, Json(body)) = queue().await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body["limit_source"], "peer_max_envelope_bytes");
        assert!(state.direct_send_outbox.snapshot().await.is_empty());

        advertise(x0x::dm::MAX_ENVELOPE_BYTES, now + 1);
        let (status, _) = queue().await;
        assert_eq!(status, StatusCode::ACCEPTED);

        assert!(state.agent.capability_store().expire_advert_for_test(&peer));
        let (status, _) = queue().await;
        assert_eq!(status, StatusCode::ACCEPTED, "a repeat of a held send");
        assert_eq!(state.direct_send_outbox.snapshot().await.len(), 1);
    }

    #[tokio::test]
    async fn an_oversized_send_without_an_advert_is_not_queued_by_the_route() {
        let error = x0x::dm::check_gossip_payload(&vec![b'a'; 100_000], None)
            .expect_err("over the default cap");
        assert!(is_retryable(&error), "the worker waits for the next advert");
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let queue = QueueOnAckTimeout {
            horizon_ms: 60_000,
            payload: vec![b'a'; 100_000],
            options: DirectSendOptions::default(),
            makes_contact: false,
        };
        let queued = queue_after_ack_timeout(
            &state,
            &error,
            Some(queue),
            Some("order-1"),
            Some([1; 16]),
            test_agent_id(11),
        )
        .await;
        assert!(queued.is_none(), "the caller must get the 413");
    }

    #[tokio::test]
    async fn opt_in_queue_widens_to_retryable_errors_and_pre_publish_timeouts() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let me = state.agent.agent_id();
        let peer = test_agent_id(11);

        let cases = [
            (
                "pre-pub-zero",
                published_timeout(0),
                "ack_timeout",
                true,
                true,
            ),
            (
                "pre-pub-none",
                x0x::dm::DmError::Timeout {
                    retries: 0,
                    elapsed: Duration::from_secs(3),
                    reason: x0x::dm::TimeoutReason::NoLivePath,
                    stages: None,
                },
                "ack_timeout",
                true,
                false,
            ),
            (
                "offline",
                x0x::dm::DmError::PeerLikelyOffline {
                    phi: 9.0,
                    last_seen_ms_ago: Some(4_900_000),
                },
                "peer_likely_offline",
                false,
                false,
            ),
            (
                "disconnected",
                x0x::dm::DmError::PeerDisconnected {
                    reason: "connection closed".to_string(),
                },
                "peer_disconnected",
                false,
                false,
            ),
            (
                "undiscovered",
                x0x::dm::DmError::RecipientUndiscovered("no card".to_string()),
                "recipient_undiscovered",
                false,
                false,
            ),
            (
                "no-conn",
                x0x::dm::DmError::NoConnectivity("sender offline".to_string()),
                "no_connectivity",
                false,
                false,
            ),
            (
                "pub-fail",
                x0x::dm::DmError::PublishFailed("transport error".to_string()),
                "publish_failed",
                false,
                false,
            ),
            (
                "ack-sem",
                x0x::dm::DmError::AckSemanticsUnavailable("no v2 advert".to_string()),
                "recipient_ack_semantics_unavailable",
                false,
                false,
            ),
            (
                "key-unavail",
                x0x::dm::DmError::RecipientKeyUnavailable("no kem".to_string()),
                "recipient_key_unavailable",
                false,
                false,
            ),
            (
                "key-invalid",
                x0x::dm::DmError::RecipientKeyInvalid("bad kem".to_string()),
                "recipient_key_invalid",
                false,
                false,
            ),
            (
                "gossip-unavail",
                x0x::dm::DmError::LocalGossipUnavailable("mesh cold".to_string()),
                "local_gossip_unavailable",
                false,
                false,
            ),
            (
                "backpressure",
                x0x::dm::DmError::ReceiverBackpressured {
                    reason: "queue full".to_string(),
                },
                "receiver_backpressured",
                false,
                false,
            ),
            (
                "cap-pending",
                x0x::dm::DmError::RecipientCapabilityPending {
                    capability: "durable_ack",
                },
                "recipient_capability_pending",
                false,
                false,
            ),
        ];

        let expected_len = cases.len();
        for (lid, err, expected_after, is_timeout, has_stages) in cases {
            let rid = x0x::dm::DmLogicalId::parse(lid)
                .expect("valid")
                .request_id(me, peer);
            let (status, Json(body)) = queue_after_ack_timeout(
                &state,
                &err,
                queue_for(60_000),
                Some(lid),
                Some(rid),
                peer,
            )
            .await
            .unwrap_or_else(|| panic!("{lid} ({err:?}) must queue when opted in"));
            assert_eq!(status, StatusCode::ACCEPTED);
            assert_eq!(body["ok"], true);
            assert_eq!(body["outcome"], "queued");
            assert_eq!(body["queued_after"], expected_after, "{lid}");
            if is_timeout {
                assert!(body.get("reason").is_some(), "{lid} should keep reason");
                assert_eq!(body.get("strict_gate_ms").is_some(), has_stages, "{lid}");
            } else {
                assert!(body.get("strict_gate_ms").is_none(), "{lid}");
            }
        }
        assert_eq!(
            state.direct_send_outbox.snapshot().await.len(),
            expected_len
        );
    }

    #[tokio::test]
    async fn opt_in_queue_keeps_history_delivery_state_consistent_and_restores_on_refusal() {
        use x0x::history::DmDeliveryState;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let history = state.agent.history().expect("history").clone();
        state.direct_send_outbox.mirror_outcomes_to(history.clone());
        let me = state.agent.agent_id();
        let peer = test_agent_id(12);

        let state_of = |rid: [u8; 16]| {
            let msg_id = x0x::history::HistoryRecord::compute_local_send_msg_id(&rid, b"hello");
            history
                .store()
                .dm_delivery_states(&[msg_id])
                .expect("states")
                .get(&msg_id)
                .copied()
        };

        // 1. Existing row in AckUnknown transitions to Pending on opt-in queue.
        let rid_timeout = x0x::dm::DmLogicalId::parse("hist-timeout")
            .expect("valid")
            .request_id(me, peer);
        assert!(state
            .agent
            .record_requeued_dm(&peer, b"hello", rid_timeout)
            .await
            .is_some());
        let msg_timeout =
            x0x::history::HistoryRecord::compute_local_send_msg_id(&rid_timeout, b"hello");
        state.agent.mirror_dm_delivery_for_row(
            rid_timeout,
            msg_timeout,
            DmDeliveryState::AckUnknown,
        );
        // Wait for writer to apply AckUnknown.
        let (status, _) = queue_after_ack_timeout(
            &state,
            &published_timeout(24_000),
            queue_for(60_000),
            Some("hist-timeout"),
            Some(rid_timeout),
            peer,
        )
        .await
        .expect("queues");
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(state_of(rid_timeout), Some(DmDeliveryState::Pending));

        // 2. Existing row in Failed (e.g. PeerDisconnected) transitions to Pending.
        let rid_disc = x0x::dm::DmLogicalId::parse("hist-disc")
            .expect("valid")
            .request_id(me, peer);
        assert!(state
            .agent
            .record_requeued_dm(&peer, b"hello", rid_disc)
            .await
            .is_some());
        let msg_disc = x0x::history::HistoryRecord::compute_local_send_msg_id(&rid_disc, b"hello");
        state
            .agent
            .mirror_dm_delivery_for_row(rid_disc, msg_disc, DmDeliveryState::Failed);
        let (status, _) = queue_after_ack_timeout(
            &state,
            &x0x::dm::DmError::PeerDisconnected {
                reason: "closed".to_string(),
            },
            queue_for(60_000),
            Some("hist-disc"),
            Some(rid_disc),
            peer,
        )
        .await
        .expect("queues");
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(state_of(rid_disc), Some(DmDeliveryState::Pending));

        // 3. Existing row in Delivered stays Delivered.
        let rid_deliv = x0x::dm::DmLogicalId::parse("hist-deliv")
            .expect("valid")
            .request_id(me, peer);
        assert!(state
            .agent
            .record_requeued_dm(&peer, b"hello", rid_deliv)
            .await
            .is_some());
        let msg_deliv =
            x0x::history::HistoryRecord::compute_local_send_msg_id(&rid_deliv, b"hello");
        state
            .agent
            .mirror_dm_delivery_for_row(rid_deliv, msg_deliv, DmDeliveryState::Delivered);
        let (status, _) = queue_after_ack_timeout(
            &state,
            &published_timeout(24_000),
            queue_for(60_000),
            Some("hist-deliv"),
            Some(rid_deliv),
            peer,
        )
        .await
        .expect("queues");
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(state_of(rid_deliv), Some(DmDeliveryState::Delivered));

        // 4. Outbox full on existing row restores fallback state (Failed / AckUnknown).
        let caps = super::super::direct_outbox::DIRECT_SEND_OUTBOX_CAPS;
        for i in 3..caps.per_partition {
            let lid = format!("hist-fill-{i}");
            let rid = x0x::dm::DmLogicalId::parse(&lid)
                .expect("valid")
                .request_id(me, peer);
            let ob = queued_obligation(
                &lid,
                DirectSendOptions::default(),
                peer,
                b"hello".to_vec(),
                (now_unix_ms() + 60_000, rid),
                now_unix_ms(),
            );
            assert_eq!(
                state
                    .direct_send_outbox
                    .enqueue(ob, no_ledger_record())
                    .await,
                EnqueueOutcome::Queued
            );
        }
        let rid_full_existing = x0x::dm::DmLogicalId::parse("hist-full-existing")
            .expect("valid")
            .request_id(me, peer);
        assert!(state
            .agent
            .record_requeued_dm(&peer, b"hello", rid_full_existing)
            .await
            .is_some());
        let msg_full =
            x0x::history::HistoryRecord::compute_local_send_msg_id(&rid_full_existing, b"hello");
        state.agent.mirror_dm_delivery_for_row(
            rid_full_existing,
            msg_full,
            DmDeliveryState::AckUnknown,
        );
        let refused = queue_after_ack_timeout(
            &state,
            &published_timeout(24_000),
            queue_for(60_000),
            Some("hist-full-existing"),
            Some(rid_full_existing),
            peer,
        )
        .await;
        assert!(refused.is_none());
        // Await FIFO writer drain via a committed barrier before reading store.
        let _ = state
            .agent
            .record_requeued_dm(&peer, b"barrier", [0xee; 16])
            .await;
        assert_eq!(
            state_of(rid_full_existing),
            Some(DmDeliveryState::AckUnknown)
        );
    }

    #[tokio::test]
    async fn opt_in_queue_in_flight_refusal_preserves_pending_history_row() {
        use super::super::direct_outbox::{DirectSendNow, DirectSendTransport, TransportFuture};
        use x0x::history::DmDeliveryState;

        struct BlockingTransport {
            started: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }

        impl DirectSendTransport for BlockingTransport {
            fn recipient_blocked(
                &self,
                _recipient: x0x::identity::AgentId,
            ) -> TransportFuture<'_, bool> {
                Box::pin(async { false })
            }

            fn send(
                &self,
                _recipient: x0x::identity::AgentId,
                _payload: Vec<u8>,
                _config: x0x::dm::DmSendConfig,
                _budget: Duration,
            ) -> TransportFuture<'_, Result<(), x0x::dm::DmError>> {
                let started = Arc::clone(&self.started);
                let release = Arc::clone(&self.release);
                Box::pin(async move {
                    started.notify_one();
                    release.notified().await;
                    Ok(())
                })
            }
        }

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let history = state.agent.history().expect("history").clone();
        state.direct_send_outbox.mirror_outcomes_to(history.clone());
        let me = state.agent.agent_id();
        let peer = test_agent_id(13);

        let state_of = |rid: [u8; 16]| {
            let msg_id = x0x::history::HistoryRecord::compute_local_send_msg_id(&rid, b"hello");
            history
                .store()
                .dm_delivery_states(&[msg_id])
                .expect("states")
                .get(&msg_id)
                .copied()
        };

        let lid = "hist-inflight";
        let rid = x0x::dm::DmLogicalId::parse(lid)
            .expect("valid")
            .request_id(me, peer);
        assert!(state
            .agent
            .record_requeued_dm(&peer, b"hello", rid)
            .await
            .is_some());
        assert_eq!(state_of(rid), Some(DmDeliveryState::Pending));

        let obligation = queued_obligation(
            lid,
            DirectSendOptions::default(),
            peer,
            b"other".to_vec(),
            (now_unix_ms() + 60_000, rid),
            now_unix_ms(),
        );
        assert_eq!(
            state
                .direct_send_outbox
                .enqueue(obligation, no_ledger_record())
                .await,
            super::super::direct_outbox::EnqueueOutcome::Queued
        );

        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let transport = BlockingTransport {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        };
        let state_for_step = Arc::clone(&state);
        let step_task = tokio::spawn(async move {
            state_for_step
                .direct_send_outbox
                .step(
                    DirectSendNow::current(),
                    &|_| no_ledger_record(),
                    &transport,
                )
                .await;
        });
        started.notified().await;

        let refused_publish = queue_after_ack_timeout(
            &state,
            &x0x::dm::DmError::PublishFailed(
                "in-flight ACK registry replaced our waiter".to_string(),
            ),
            queue_for(60_000),
            Some(lid),
            Some(rid),
            peer,
        )
        .await;
        assert!(refused_publish.is_none());

        let refused_timeout = queue_after_ack_timeout(
            &state,
            &published_timeout(24_000),
            queue_for(60_000),
            Some(lid),
            Some(rid),
            peer,
        )
        .await;
        assert!(refused_timeout.is_none());

        let _ = state
            .agent
            .record_requeued_dm(&peer, b"barrier", [0xef; 16])
            .await;
        assert_eq!(state_of(rid), Some(DmDeliveryState::Pending));

        release.notify_one();
        step_task.await.expect("step task");
        let _ = state
            .agent
            .record_requeued_dm(&peer, b"barrier-after", [0xed; 16])
            .await;
        assert_eq!(state_of(rid), Some(DmDeliveryState::Delivered));
    }

    #[tokio::test]
    async fn queue_on_ack_timeout_conflict_refusal_rolls_back_pending_row() {
        use x0x::history::DmDeliveryState;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let history = state.agent.history().expect("history").clone();
        let me = state.agent.agent_id();
        let peer = test_agent_id(14);

        let state_of = |rid: [u8; 16], payload: &[u8]| {
            let msg_id = x0x::history::HistoryRecord::compute_local_send_msg_id(&rid, payload);
            history
                .store()
                .dm_delivery_states(&[msg_id])
                .expect("states")
                .get(&msg_id)
                .copied()
        };

        let lid = "hist-conflict-rollback";
        let rid = x0x::dm::DmLogicalId::parse(lid)
            .expect("valid")
            .request_id(me, peer);
        let original = b"original";
        let different = b"different";

        // `(logical_id, original)` exists in the outbox without a history row
        // (e.g. history disabled earlier, pruned, or ephemeral).
        let ob = queued_obligation(
            lid,
            DirectSendOptions::default(),
            peer,
            original.to_vec(),
            (now_unix_ms() + 60_000, rid),
            now_unix_ms(),
        );
        assert_eq!(
            state
                .direct_send_outbox
                .enqueue(ob, no_ledger_record())
                .await,
            EnqueueOutcome::Queued
        );

        let timeout_row = state
            .agent
            .record_requeued_dm(&peer, different, rid)
            .await
            .expect("conflicting row exists");
        assert!(
            timeout_row.1,
            "first record for conflicting payload creates its own row"
        );
        assert_eq!(state_of(rid, different), Some(DmDeliveryState::Pending));

        let refused_timeout = queue_after_ack_timeout(
            &state,
            &published_timeout(24_000),
            Some(QueueOnAckTimeout {
                horizon_ms: 60_000,
                payload: different.to_vec(),
                options: DirectSendOptions::default(),
                makes_contact: true,
            }),
            Some(lid),
            Some(rid),
            peer,
        )
        .await;
        assert!(refused_timeout.is_none());

        let _ = state
            .agent
            .record_requeued_dm(&peer, b"barrier-conflict-1", [0xe1; 16])
            .await;
        assert_eq!(
            state_of(rid, different),
            Some(DmDeliveryState::AckUnknown),
            "conflicting send row must roll back from Pending to AckUnknown on timeout"
        );

        // Re-set the conflicting row to Pending and verify a non-timeout retryable
        // error rolls it back to Failed.
        assert!(state
            .agent
            .record_requeued_dm(&peer, different, rid)
            .await
            .is_some());
        assert_eq!(state_of(rid, different), Some(DmDeliveryState::Pending));
        let refused_publish = queue_after_ack_timeout(
            &state,
            &x0x::dm::DmError::PublishFailed("net".to_string()),
            Some(QueueOnAckTimeout {
                horizon_ms: 60_000,
                payload: different.to_vec(),
                options: DirectSendOptions::default(),
                makes_contact: true,
            }),
            Some(lid),
            Some(rid),
            peer,
        )
        .await;
        assert!(refused_publish.is_none());

        let _ = state
            .agent
            .record_requeued_dm(&peer, b"barrier-conflict-2", [0xe2; 16])
            .await;
        assert_eq!(
            state_of(rid, different),
            Some(DmDeliveryState::Failed),
            "conflicting send row must roll back from Pending to Failed on non-timeout error"
        );
    }

    #[tokio::test]
    async fn direct_send_default_queue_skips_contact_for_unknown_key_and_notes_known_peer() {
        use base64::Engine as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");

        let unqueued_peer = x0x::identity::AgentKeypair::generate()
            .expect("peer keygen")
            .agent_id();
        let queued_peer = x0x::identity::AgentKeypair::generate()
            .expect("peer keygen")
            .agent_id();
        let non_retryable_peer = x0x::identity::AgentKeypair::generate().expect("peer keygen");
        let non_retryable_machine =
            x0x::identity::MachineKeypair::generate().expect("machine keygen");
        let now = x0x::dm::now_unix_ms() / 1_000;
        state
            .agent
            .insert_discovered_agent_for_testing(x0x::DiscoveredAgent {
                self_name: None,
                cert_digest: None,
                agent_id: non_retryable_peer.agent_id(),
                machine_id: non_retryable_machine.machine_id(),
                user_id: None,
                addresses: Vec::new(),
                announced_at: now,
                last_seen: now,
                machine_public_key: non_retryable_machine.public_key().as_bytes().to_vec(),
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
        assert!(state
            .agent
            .revocation_set()
            .write()
            .await
            .union_bundle_retired(&[x0x::revocation::AgentMachineBinding {
                agent: non_retryable_peer.agent_id(),
                machine: non_retryable_machine.machine_id(),
                move_epoch: 1,
            }]));

        let send = |peer: x0x::identity::AgentId, queue_on_ack_timeout_ms: Option<u64>| {
            let state = Arc::clone(&state);
            async move {
                let response = direct_send(
                    State(state),
                    axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                        durable: true,
                    }),
                    Json(DirectSendRequest {
                        agent_id: hex::encode(peer.as_bytes()),
                        payload: base64::engine::general_purpose::STANDARD.encode(b"hi"),
                        prefer_raw_quic_if_connected: None,
                        raw_quic_receive_ack_ms: None,
                        stop_fallback_on_raw_error: false,
                        require_gossip: false,
                        require_gossip_ack: None,
                        require_ack_ms: None,
                        require_durable_app_ack: None,
                        logical_id: None,
                        deliver_until_ms: None,
                        ack_timeout_ms: None,
                        queue_on_ack_timeout_ms,
                        target_sub_agent_id: None,
                    }),
                )
                .await
                .into_response();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .expect("read body");
                let body: serde_json::Value =
                    serde_json::from_slice(&bytes).expect("decode json body");
                (status, body)
            }
        };

        // 1. Explicit opt-out (`0`) preserves 404 and does not note interaction.
        let (status, body) = send(unqueued_peer, Some(0)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "recipient_key_unavailable");
        assert!(!state.contacts.read().await.contains(&unqueued_peer));

        // 2. Default (omitted `queue_on_ack_timeout_ms`) to an unknown/typo'd
        //    agent_id (`recipient_key_unavailable`) queues for 24 h WITHOUT
        //    adding a contact entry.
        let before_default = now_unix_ms();
        let (status, body) = send(queued_peer, None).await;
        let after_default = now_unix_ms();
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(body["ok"], true);
        assert_eq!(body["outcome"], "queued");
        assert_eq!(body["queued_after"], "recipient_key_unavailable");
        assert!(body["logical_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("auto:")));
        let until = body["deliver_until_ms"].as_u64().expect("deliver_until_ms");
        assert!(
            (before_default + DIRECT_SEND_MAX_HORIZON_MS
                ..=after_default + DIRECT_SEND_MAX_HORIZON_MS)
                .contains(&until),
            "default horizon must be 24 h: {body}"
        );
        assert!(
            !state.contacts.read().await.contains(&queued_peer),
            "queued recipient_key_unavailable must not create a contact entry"
        );

        // 3. Default (omitted `queue_on_ack_timeout_ms`) to a peer with known
        //    capabilities whose send fails with a retryable error other than
        //    `recipient_key_unavailable` queues AND notes DM interaction.
        let known_key_peer = x0x::identity::AgentKeypair::generate()
            .expect("peer keygen")
            .agent_id();
        let known_kem = x0x::groups::kem_envelope::AgentKemKeypair::generate().expect("kem");
        state.agent.capability_store().insert(
            known_key_peer,
            x0x::identity::MachineId([0x77; 32]),
            x0x::dm::DmCapabilities::v3_durable_gossip_ready(known_kem.public_bytes),
            now_unix_ms(),
        );
        let (status, body) = send(known_key_peer, None).await;
        assert_eq!(status, StatusCode::ACCEPTED, "body: {body}");
        assert_eq!(body["outcome"], "queued", "body: {body}");
        assert_ne!(
            body["queued_after"], "recipient_key_unavailable",
            "body: {body}"
        );
        assert!(
            state.contacts.read().await.has_interaction(&known_key_peer),
            "queued send to known-key peer must note DM interaction"
        );

        // 4. Explicit override (`60_000`) queues with the requested 60 s horizon.
        let override_peer = x0x::identity::AgentKeypair::generate()
            .expect("peer keygen")
            .agent_id();
        let before_override = now_unix_ms();
        let (status, body) = send(override_peer, Some(60_000)).await;
        let after_override = now_unix_ms();
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(body["outcome"], "queued");
        let override_until = body["deliver_until_ms"].as_u64().expect("deliver_until_ms");
        assert!(
            (before_override + 60_000..=after_override + 60_000).contains(&override_until),
            "override horizon must be 60 s: {body}"
        );

        // 5. Non-retryable 403 error is never queued (even under default) and does not note interaction.
        let (status, body) = send(non_retryable_peer.agent_id(), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "recipient_pairing_denied");
        assert!(!state
            .contacts
            .read()
            .await
            .contains(&non_retryable_peer.agent_id()));
    }

    /// WHY: #2378 a full outbox must not turn the timeout into a refusal the
    /// caller did not ask about: the route answers the plain 504.
    #[tokio::test]
    async fn issue2378_queue_on_ack_timeout_full_outbox_keeps_the_504() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let me = state.agent.agent_id();
        let peer = test_agent_id(9);
        let caps = super::super::direct_outbox::DIRECT_SEND_OUTBOX_CAPS;
        for i in 0..caps.per_partition {
            let logical_id = format!("cap-{i}");
            let rid = x0x::dm::DmLogicalId::parse(&logical_id)
                .expect("valid")
                .request_id(me, peer);
            let obligation = queued_obligation(
                &logical_id,
                DirectSendOptions::default(),
                peer,
                b"hello".to_vec(),
                (now_unix_ms() + 60_000, rid),
                now_unix_ms(),
            );
            assert_eq!(
                state
                    .direct_send_outbox
                    .enqueue(obligation, no_ledger_record())
                    .await,
                EnqueueOutcome::Queued
            );
        }
        let rid = x0x::dm::DmLogicalId::parse("order-over")
            .expect("valid")
            .request_id(me, peer);
        let queued = queue_after_ack_timeout(
            &state,
            &published_timeout(24_000),
            queue_for(60_000),
            Some("order-over"),
            Some(rid),
            peer,
        )
        .await;
        assert!(queued.is_none());
        assert_eq!(
            state.direct_send_outbox.snapshot().await.len(),
            caps.per_partition
        );
    }

    async fn call_direct_send(
        state: Arc<AppState>,
        durable: bool,
        req: DirectSendRequest,
    ) -> (StatusCode, serde_json::Value) {
        let resp = direct_send(
            State(state),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable }),
            Json(req),
        )
        .await
        .into_response();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("decode json body");
        (status, body)
    }

    struct CountingTransport {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl super::super::direct_outbox::DirectSendTransport for CountingTransport {
        fn recipient_blocked(
            &self,
            _recipient: x0x::identity::AgentId,
        ) -> super::super::direct_outbox::TransportFuture<'_, bool> {
            Box::pin(async { false })
        }

        fn send(
            &self,
            _recipient: x0x::identity::AgentId,
            _payload: Vec<u8>,
            _config: x0x::dm::DmSendConfig,
            _budget: Duration,
        ) -> super::super::direct_outbox::TransportFuture<'_, Result<(), x0x::dm::DmError>>
        {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn default_send_with_no_fields_queues_24h_and_expires_past_deadline() {
        use base64::Engine as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let peer = test_agent_id(21);
        let peer_hex = hex::encode(peer.as_bytes());
        let before = now_unix_ms();
        let (status, body) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": peer_hex,
                "payload": base64::engine::general_purpose::STANDARD.encode(b"default-24h"),
            })),
        )
        .await;
        let after = now_unix_ms();
        assert_eq!(status, StatusCode::ACCEPTED, "body: {body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["outcome"], "queued");
        let lid = body["logical_id"].as_str().expect("auto logical_id");
        assert!(lid.starts_with("auto:"), "{body}");
        assert!(body["request_id"].as_str().is_some(), "{body}");
        let until = body["deliver_until_ms"].as_u64().expect("deliver_until_ms");
        assert!(
            (before + DIRECT_SEND_MAX_HORIZON_MS..=after + DIRECT_SEND_MAX_HORIZON_MS)
                .contains(&until),
            "expected 24 h deadline, got {body}"
        );

        let transport = CountingTransport {
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let acks = state.agent.dm_inflight_acks();
        let now = super::super::direct_outbox::DirectSendNow {
            wall_ms: until,
            mono_ms: DIRECT_SEND_MAX_HORIZON_MS,
        };
        state
            .direct_send_outbox
            .step(now, &|rid| LedgerReceipt::of(&acks, rid), &transport)
            .await;
        assert_eq!(
            transport.calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "expired default send must not attempt delivery past 24 h deadline"
        );
        assert!(state.direct_send_outbox.snapshot().await.is_empty());
        let receipt_resp = direct_receipt(
            State(Arc::clone(&state)),
            axum::extract::Path(lid.to_string()),
            axum::extract::Query(DirectReceiptGetQuery {
                agent_id: peer_hex,
                wait: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(receipt_resp.status(), StatusCode::OK);
        let receipt_bytes = axum::body::to_bytes(receipt_resp.into_body(), usize::MAX)
            .await
            .expect("receipt body");
        let receipt_json: serde_json::Value =
            serde_json::from_slice(&receipt_bytes).expect("receipt json");
        assert_eq!(receipt_json["status"], "expired", "{receipt_json}");
    }

    #[tokio::test]
    async fn non_durable_and_opt_out_zero_stay_unqueued_without_400() {
        use base64::Engine as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let peer = test_agent_id(22);
        let peer_hex = hex::encode(peer.as_bytes());
        let kem = x0x::groups::kem_envelope::AgentKemKeypair::generate().expect("kem");
        state.agent.capability_store().insert(
            peer,
            x0x::identity::MachineId([0x22; 32]),
            x0x::dm::DmCapabilities::v1_gossip_ready(kem.public_bytes),
            now_unix_ms(),
        );

        let (status, body) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": peer_hex,
                "payload": base64::engine::general_purpose::STANDARD.encode(b"no-ack"),
                "require_durable_app_ack": false,
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "non-durable send must surface original 503 (never 400 or 202): {body}"
        );
        assert_eq!(body["error"], "no_connectivity");
        assert!(state.direct_send_outbox.snapshot().await.is_empty());

        let (status, body) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": hex::encode(test_agent_id(23).as_bytes()),
                "payload": base64::engine::general_purpose::STANDARD.encode(b"opt-out"),
                "queue_on_ack_timeout_ms": 0,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "opt-out 0: {body}");
        assert_eq!(body["error"], "recipient_key_unavailable");
        assert!(state.direct_send_outbox.snapshot().await.is_empty());
    }

    #[tokio::test]
    async fn default_send_full_outbox_falls_back_to_original_error_and_conflict_never_queues() {
        use base64::Engine as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        let me = state.agent.agent_id();
        let peer = test_agent_id(24);
        let peer_hex = hex::encode(peer.as_bytes());
        let caps = super::super::direct_outbox::DIRECT_SEND_OUTBOX_CAPS;
        for i in 0..caps.per_partition {
            let lid = format!("full-default-{i}");
            let rid = x0x::dm::DmLogicalId::parse(&lid)
                .expect("valid")
                .request_id(me, peer);
            let ob = queued_obligation(
                &lid,
                DirectSendOptions::default(),
                peer,
                b"hello".to_vec(),
                (now_unix_ms() + 60_000, rid),
                now_unix_ms(),
            );
            assert_eq!(
                state
                    .direct_send_outbox
                    .enqueue(ob, no_ledger_record())
                    .await,
                EnqueueOutcome::Queued
            );
        }

        let (status, body) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": peer_hex,
                "payload": base64::engine::general_purpose::STANDARD.encode(b"overflow"),
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "outbox full on default send must fall back to original error (not 429/202): {body}"
        );
        assert_eq!(body["error"], "recipient_key_unavailable");
        assert_eq!(
            state.direct_send_outbox.snapshot().await.len(),
            caps.per_partition
        );

        let conflict_peer = test_agent_id(25);
        let conflict_lid = "conflict-default-1";
        let conflict_rid = x0x::dm::DmLogicalId::parse(conflict_lid)
            .expect("valid")
            .request_id(me, conflict_peer);
        let ob = queued_obligation(
            conflict_lid,
            DirectSendOptions::default(),
            conflict_peer,
            b"original-bytes".to_vec(),
            (now_unix_ms() + 60_000, conflict_rid),
            now_unix_ms(),
        );
        assert_eq!(
            state
                .direct_send_outbox
                .enqueue(ob, no_ledger_record())
                .await,
            EnqueueOutcome::Queued
        );
        let (status, body) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": hex::encode(conflict_peer.as_bytes()),
                "payload": base64::engine::general_purpose::STANDARD.encode(b"different-bytes"),
                "logical_id": conflict_lid,
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "retryable error with conflicting logical_id must not overwrite outbox: {body}"
        );
        assert_eq!(body["error"], "recipient_key_unavailable");
    }

    #[tokio::test]
    async fn internal_protocol_sends_stay_unqueued_while_owner_rider_dm_queues() {
        use base64::Engine as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let owner = x0x::identity::UserKeypair::generate().expect("owner");
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir.path())
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().expect("agent"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_user_key(owner)
                .with_peer_cache_disabled()
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_history(x0x::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(dir.path().join("history.db")),
                    ..x0x::history::HistoryConfig::default()
                })
                .build()
                .await
                .expect("agent"),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            agent,
        )
        .await
        .expect("state");

        let peer_hex = hex::encode(test_agent_id(26).as_bytes());
        let mut exec_bytes = x0x::exec::EXEC_DM_PREFIX.to_vec();
        exec_bytes.extend_from_slice(b"frame");
        let (status, body) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": peer_hex,
                "payload": base64::engine::general_purpose::STANDARD.encode(exec_bytes),
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "exec frame must stay unqueued by default: {body}"
        );

        let mut disclosure_bytes =
            x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX.to_vec();
        disclosure_bytes.extend_from_slice(b"raw-body");
        let (status, body) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": peer_hex,
                "payload": base64::engine::general_purpose::STANDARD.encode(disclosure_bytes),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "cert_disclosure_generic_send_refused");
        assert!(state.direct_send_outbox.snapshot().await.is_empty());

        let proto_json = br#"{"message_type":"treekem_catchup_request","group_id":"aa"}"#;
        let (status, body) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": peer_hex,
                "payload": base64::engine::general_purpose::STANDARD.encode(proto_json),
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "internal protocol frame must stay unqueued by default: {body}"
        );
        assert!(state.direct_send_outbox.snapshot().await.is_empty());

        let rider_peer = test_agent_id(28);
        let kem = x0x::groups::kem_envelope::AgentKemKeypair::generate().expect("kem");
        state.agent.capability_store().insert(
            rider_peer,
            x0x::identity::MachineId([0x28; 32]),
            x0x::dm::DmCapabilities::v3_durable_gossip_ready(kem.public_bytes.clone()),
            now_unix_ms(),
        );
        let sub_hex = hex::encode(test_agent_id(27).as_bytes());
        let (status, body) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": hex::encode(rider_peer.as_bytes()),
                "payload": base64::engine::general_purpose::STANDARD.encode(b"owner->rider"),
                "target_sub_agent_id": sub_hex,
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::ACCEPTED,
            "owner-to-rider DM must inherit default 24 h queue: {body}"
        );
        assert_eq!(body["outcome"], "queued");
        assert_eq!(state.direct_send_outbox.snapshot().await.len(), 1);
    }

    #[tokio::test]
    async fn owner_rider_dm_refuses_verified_different_owner_and_allows_same_or_unknown_owner() {
        use base64::Engine as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let local_owner = x0x::identity::UserKeypair::generate().expect("local owner");
        let local_owner_id = local_owner.user_id();
        let other_owner = x0x::identity::UserKeypair::generate().expect("other owner");
        let same_agent = x0x::identity::AgentKeypair::generate().expect("same agent");
        let same_machine = x0x::identity::MachineKeypair::generate().expect("same machine");
        let same_cert =
            x0x::identity::AgentCertificate::issue(&local_owner, &same_agent).expect("same cert");
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir.path())
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().expect("agent"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_user_key(local_owner)
                .with_peer_cache_disabled()
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_history(x0x::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(dir.path().join("history.db")),
                    ..x0x::history::HistoryConfig::default()
                })
                .build()
                .await
                .expect("agent"),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            agent,
        )
        .await
        .expect("state");

        let now_secs = now_unix_ms() / 1_000;
        let sub_hex = hex::encode(test_agent_id(31).as_bytes());
        let kem = x0x::groups::kem_envelope::AgentKemKeypair::generate().expect("kem");

        let insert_peer =
            |agent_kp: &x0x::identity::AgentKeypair,
             machine_kp: &x0x::identity::MachineKeypair,
             user_id: Option<x0x::identity::UserId>,
             cert: Option<x0x::identity::AgentCertificate>| {
                let state = Arc::clone(&state);
                let agent_id = agent_kp.agent_id();
                let agent_pub = agent_kp.public_key().as_bytes().to_vec();
                let machine_id = machine_kp.machine_id();
                let machine_pub = machine_kp.public_key().as_bytes().to_vec();
                let kem_pub = kem.public_bytes.clone();
                async move {
                    state
                        .agent
                        .insert_discovered_agent_for_testing(x0x::DiscoveredAgent {
                            self_name: None,
                            cert_digest: None,
                            agent_id,
                            machine_id,
                            user_id,
                            addresses: Vec::new(),
                            announced_at: now_secs,
                            last_seen: now_secs,
                            machine_public_key: machine_pub,
                            nat_type: None,
                            can_receive_direct: None,
                            is_relay: None,
                            is_coordinator: None,
                            reachable_via: Vec::new(),
                            relay_candidates: Vec::new(),
                            cert_not_after: None,
                            agent_certificate: cert,
                            agent_public_key: agent_pub,
                        })
                        .await;
                    state.agent.capability_store().insert(
                        agent_id,
                        machine_id,
                        x0x::dm::DmCapabilities::v3_durable_gossip_ready(kem_pub),
                        now_unix_ms(),
                    );
                }
            };

        // 1. Verified different owner -> 403 owner_rider_requires_same_owner, outbox stays empty.
        let other_agent = x0x::identity::AgentKeypair::generate().expect("other agent");
        let other_machine = x0x::identity::MachineKeypair::generate().expect("other machine");
        let other_cert =
            x0x::identity::AgentCertificate::issue(&other_owner, &other_agent).expect("other cert");
        insert_peer(
            &other_agent,
            &other_machine,
            Some(other_owner.user_id()),
            Some(other_cert),
        )
        .await;
        let other_hex = hex::encode(other_agent.agent_id().as_bytes());
        let (status, body) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": other_hex,
                "payload": base64::engine::general_purpose::STANDARD.encode(b"cross-owner"),
                "target_sub_agent_id": sub_hex,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["ok"], false, "{body}");
        assert_eq!(body["error"], "owner_rider_requires_same_owner", "{body}");
        let hint = body["hint"].as_str().expect("hint");
        assert!(
            hint.contains("x0x harness dm --as <label> <daemon_agent_id> <sub_agent_id> <message>"),
            "{hint}"
        );
        assert!(state.direct_send_outbox.snapshot().await.is_empty());

        // Queued send with deliver_until_ms must also refuse before touching the outbox.
        let (status_q, body_q) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": other_hex,
                "payload": base64::engine::general_purpose::STANDARD.encode(b"cross-owner-queued"),
                "logical_id": "cross-owner-queued-1",
                "deliver_until_ms": now_unix_ms() + 60_000,
                "target_sub_agent_id": sub_hex,
            })),
        )
        .await;
        assert_eq!(status_q, StatusCode::FORBIDDEN, "{body_q}");
        assert_eq!(
            body_q["error"], "owner_rider_requires_same_owner",
            "{body_q}"
        );
        assert!(state.direct_send_outbox.snapshot().await.is_empty());

        // Plain send (no target_sub_agent_id) to the different-owner daemon is not refused by this guard.
        let (status_plain, body_plain) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": other_hex,
                "payload": base64::engine::general_purpose::STANDARD.encode(b"plain-dm"),
                "queue_on_ack_timeout_ms": 0,
            })),
        )
        .await;
        assert_ne!(
            body_plain["error"], "owner_rider_requires_same_owner",
            "plain send must not trigger --to-rider owner check (status {status_plain}): {body_plain}"
        );

        // 2. Unknown owner (not in discovery cache) still proceeds/queues.
        let unknown_peer = test_agent_id(32);
        state.agent.capability_store().insert(
            unknown_peer,
            x0x::identity::MachineId([0x32; 32]),
            x0x::dm::DmCapabilities::v3_durable_gossip_ready(kem.public_bytes.clone()),
            now_unix_ms(),
        );
        let (status_unk, body_unk) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": hex::encode(unknown_peer.as_bytes()),
                "payload": base64::engine::general_purpose::STANDARD.encode(b"unknown-owner"),
                "target_sub_agent_id": sub_hex,
            })),
        )
        .await;
        assert_eq!(status_unk, StatusCode::ACCEPTED, "{body_unk}");
        assert_eq!(body_unk["outcome"], "queued", "{body_unk}");

        // 3. Unverified owner claim (user_id set without agent_certificate) still proceeds/queues.
        let unverified_agent = x0x::identity::AgentKeypair::generate().expect("unverified agent");
        let unverified_machine =
            x0x::identity::MachineKeypair::generate().expect("unverified machine");
        insert_peer(
            &unverified_agent,
            &unverified_machine,
            Some(other_owner.user_id()),
            None,
        )
        .await;
        let (status_unv, body_unv) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": hex::encode(unverified_agent.agent_id().as_bytes()),
                "payload": base64::engine::general_purpose::STANDARD.encode(b"unverified-owner"),
                "target_sub_agent_id": sub_hex,
            })),
        )
        .await;
        assert_eq!(status_unv, StatusCode::ACCEPTED, "{body_unv}");
        assert_eq!(body_unv["outcome"], "queued", "{body_unv}");

        // 4. Verified same owner proceeds/queues.
        insert_peer(
            &same_agent,
            &same_machine,
            Some(local_owner_id),
            Some(same_cert),
        )
        .await;
        let (status_same, body_same) = call_direct_send(
            Arc::clone(&state),
            true,
            parse_request(serde_json::json!({
                "agent_id": hex::encode(same_agent.agent_id().as_bytes()),
                "payload": base64::engine::general_purpose::STANDARD.encode(b"same-owner"),
                "target_sub_agent_id": sub_hex,
            })),
        )
        .await;
        assert_eq!(status_same, StatusCode::ACCEPTED, "{body_same}");
        assert_eq!(body_same["outcome"], "queued", "{body_same}");
    }

    async fn owner_rider_guard_test_state(
        dir: &std::path::Path,
        local_owner: x0x::identity::UserKeypair,
    ) -> Arc<AppState> {
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir)
                .with_machine_key(dir.join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().expect("agent"))
                .with_agent_cert_path(dir.join("agent.cert"))
                .with_user_key(local_owner)
                .with_peer_cache_disabled()
                .with_contact_store_path(dir.join("contacts.json"))
                .with_history(x0x::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(dir.join("history.db")),
                    ..x0x::history::HistoryConfig::default()
                })
                .build()
                .await
                .expect("agent"),
        );
        crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(dir, agent)
            .await
            .expect("state")
    }

    async fn insert_discovered_peer_for_guard_test(
        state: &AppState,
        agent_kp: &x0x::identity::AgentKeypair,
        machine_kp: &x0x::identity::MachineKeypair,
        user_id: Option<x0x::identity::UserId>,
        cert: Option<x0x::identity::AgentCertificate>,
        cert_digest: Option<[u8; 32]>,
        ts_secs: u64,
    ) {
        state.agent.identity_discovery_cache().write().await.insert(
            agent_kp.agent_id(),
            x0x::DiscoveredAgent {
                self_name: None,
                cert_digest,
                agent_id: agent_kp.agent_id(),
                machine_id: machine_kp.machine_id(),
                user_id,
                addresses: Vec::new(),
                announced_at: ts_secs,
                last_seen: ts_secs,
                machine_public_key: machine_kp.public_key().as_bytes().to_vec(),
                nat_type: None,
                can_receive_direct: None,
                is_relay: None,
                is_coordinator: None,
                reachable_via: Vec::new(),
                relay_candidates: Vec::new(),
                cert_not_after: cert
                    .as_ref()
                    .and_then(x0x::identity::AgentCertificate::not_after),
                agent_certificate: cert,
                agent_public_key: agent_kp.public_key().as_bytes().to_vec(),
            },
        );
    }

    #[tokio::test]
    async fn check_owner_rider_same_owner_allows_when_authority_machine_is_busy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let local_owner = x0x::identity::UserKeypair::generate().expect("local owner");
        let local_owner_id = local_owner.user_id();
        let other_owner = x0x::identity::UserKeypair::generate().expect("other owner");
        let state = owner_rider_guard_test_state(dir.path(), local_owner).await;

        let now_ms = now_unix_ms();
        let now_secs = now_ms / 1_000;
        let other_agent = x0x::identity::AgentKeypair::generate().expect("other agent");
        let other_machine = x0x::identity::MachineKeypair::generate().expect("other machine");
        let other_cert =
            x0x::identity::AgentCertificate::issue(&other_owner, &other_agent).expect("other cert");
        insert_discovered_peer_for_guard_test(
            &state,
            &other_agent,
            &other_machine,
            Some(other_owner.user_id()),
            Some(other_cert),
            None,
            now_secs,
        )
        .await;

        let policy = Arc::new(x0x::peer_evidence::RuntimePolicy::new(
            state.agent.agent_id(),
            state.agent.owner_trust().clone(),
            state.agent.revocation_set(),
        ));
        let evidence_store = Arc::new(
            x0x::peer_evidence::PeerEvidenceStore::open(
                dir.path(),
                x0x::peer_evidence::EvidenceConfig::default(),
                policy,
                now_ms,
            )
            .expect("open evidence store"),
        );
        let (runtime, ready) =
            x0x::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
        state.agent.owner_trust().install_evidence(&runtime);

        assert!(matches!(
            state
                .agent
                .owner_trust()
                .try_authority_machine(&other_agent.agent_id())
                .await,
            x0x::owner_trust::NonblockingEval::Busy
        ));
        assert!(check_owner_rider_same_owner(
            &state,
            &other_agent.agent_id(),
            &local_owner_id,
            now_secs,
        )
        .await
        .is_ok());

        ready.cancel();
        let err = check_owner_rider_same_owner(
            &state,
            &other_agent.agent_id(),
            &local_owner_id,
            now_secs,
        )
        .await
        .expect_err("once evidence is ready, foreign owner must be refused");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1 .0["error"], "owner_rider_requires_same_owner");
    }

    #[tokio::test]
    async fn check_owner_rider_same_owner_allows_enrolled_same_owner_machine_despite_stale_foreign_cert(
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let local_owner = x0x::identity::UserKeypair::generate().expect("local owner");
        let local_owner_id = local_owner.user_id();
        let other_owner = x0x::identity::UserKeypair::generate().expect("other owner");
        let peer_agent = x0x::identity::AgentKeypair::generate().expect("peer agent");
        let peer_machine = x0x::identity::MachineKeypair::generate().expect("peer machine");
        let now_ms = now_unix_ms();
        let now_secs = now_ms / 1_000;
        let enrollment = x0x::owner_sync::OwnerEnrollment::sign(
            peer_machine.machine_id(),
            &local_owner,
            now_ms,
            None,
        )
        .expect("enrollment");

        let state = owner_rider_guard_test_state(dir.path(), local_owner).await;
        let devices = Arc::new(
            x0x::owner_sync::OwnerSyncStore::load(&dir.path().join("owner-sync"))
                .await
                .expect("owner sync store"),
        );
        devices.enroll(enrollment).await.expect("enroll");
        state.agent.install_owner_device_store(Arc::clone(&devices));

        let foreign_cert = x0x::identity::AgentCertificate::issue(&other_owner, &peer_agent)
            .expect("foreign cert");
        insert_discovered_peer_for_guard_test(
            &state,
            &peer_agent,
            &peer_machine,
            Some(other_owner.user_id()),
            Some(foreign_cert),
            None,
            now_secs,
        )
        .await;

        // Discovery-cache path must allow an enrolled machine of local_owner despite stale foreign cert.
        assert!(check_owner_rider_same_owner(
            &state,
            &peer_agent.agent_id(),
            &local_owner_id,
            now_secs,
        )
        .await
        .is_ok());

        // Authority-machine path must also allow it.
        state
            .agent
            .record_authenticated_machine_binding_for_testing(
                peer_agent.agent_id(),
                peer_machine.machine_id(),
            )
            .await;
        assert!(check_owner_rider_same_owner(
            &state,
            &peer_agent.agent_id(),
            &local_owner_id,
            now_secs,
        )
        .await
        .is_ok());
    }

    #[tokio::test]
    async fn check_owner_rider_same_owner_allows_cert_pending_discovery_entry_over_stale_evidence_cert(
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let local_owner = x0x::identity::UserKeypair::generate().expect("local owner");
        let local_owner_id = local_owner.user_id();
        let other_owner = x0x::identity::UserKeypair::generate().expect("other owner");
        let state = owner_rider_guard_test_state(dir.path(), local_owner).await;

        let now_ms = now_unix_ms();
        let now_secs = now_ms / 1_000;
        let pending_agent = x0x::identity::AgentKeypair::generate().expect("pending agent");
        let pending_machine = x0x::identity::MachineKeypair::generate().expect("pending machine");
        let other_cert = x0x::identity::AgentCertificate::issue(&other_owner, &pending_agent)
            .expect("other cert");
        let rec = x0x::peer_evidence::record_with_certificate_for_test(
            &pending_agent,
            &pending_machine,
            Some(&other_cert),
            now_ms,
            now_ms,
        );
        let policy = Arc::new(x0x::peer_evidence::RuntimePolicy::new(
            state.agent.agent_id(),
            state.agent.owner_trust().clone(),
            state.agent.revocation_set(),
        ));
        policy.set_groups(Arc::new(|_| Some(true)));
        let evidence_store = Arc::new(
            x0x::peer_evidence::PeerEvidenceStore::open(
                dir.path(),
                x0x::peer_evidence::EvidenceConfig::default(),
                policy,
                now_ms,
            )
            .expect("open evidence store"),
        );
        evidence_store
            .ingest(rec, x0x::peer_evidence::IngestSource::Hello, now_ms)
            .expect("ingest evidence");
        let (runtime, ready) =
            x0x::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
        ready.cancel();
        state.agent.owner_trust().install_evidence(&runtime);

        // Sanity check: before a cert-pending discovery entry lands, the evidence-store cert refuses.
        let before = check_owner_rider_same_owner(
            &state,
            &pending_agent.agent_id(),
            &local_owner_id,
            now_secs,
        )
        .await
        .expect_err("evidence store foreign cert must refuse before pending entry");
        assert_eq!(before.0, StatusCode::FORBIDDEN);
        assert_eq!(before.1 .0["error"], "owner_rider_requires_same_owner");

        insert_discovered_peer_for_guard_test(
            &state,
            &pending_agent,
            &pending_machine,
            Some(local_owner_id),
            None,
            Some([0xAB; 32]),
            now_secs,
        )
        .await;
        assert!(check_owner_rider_same_owner(
            &state,
            &pending_agent.agent_id(),
            &local_owner_id,
            now_secs,
        )
        .await
        .is_ok());
    }

    #[tokio::test]
    async fn check_owner_rider_same_owner_ignores_expired_discovery_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let local_owner = x0x::identity::UserKeypair::generate().expect("local owner");
        let local_owner_id = local_owner.user_id();
        let other_owner = x0x::identity::UserKeypair::generate().expect("other owner");
        let state = owner_rider_guard_test_state(dir.path(), local_owner).await;

        let now_secs = now_unix_ms() / 1_000;
        let expired_ts = now_secs.saturating_sub(x0x::IDENTITY_TTL_SECS + 10);
        let expired_agent = x0x::identity::AgentKeypair::generate().expect("expired agent");
        let expired_machine = x0x::identity::MachineKeypair::generate().expect("expired machine");
        let other_cert = x0x::identity::AgentCertificate::issue(&other_owner, &expired_agent)
            .expect("other cert");
        insert_discovered_peer_for_guard_test(
            &state,
            &expired_agent,
            &expired_machine,
            Some(other_owner.user_id()),
            Some(other_cert),
            None,
            expired_ts,
        )
        .await;

        assert!(check_owner_rider_same_owner(
            &state,
            &expired_agent.agent_id(),
            &local_owner_id,
            now_secs,
        )
        .await
        .is_ok());

        state
            .agent
            .record_authenticated_machine_binding_for_testing(
                expired_agent.agent_id(),
                expired_machine.machine_id(),
            )
            .await;
        assert!(check_owner_rider_same_owner(
            &state,
            &expired_agent.agent_id(),
            &local_owner_id,
            now_secs,
        )
        .await
        .is_ok());
    }

    #[tokio::test]
    async fn direct_receipt_wait_returns_immediately_when_terminal_wakes_on_delivery_and_times_out_cleanly(
    ) {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        state
            .direct_send_outbox
            .emit_events_to(state.broadcast_tx.clone());

        let peer = x0x::identity::AgentId([0x6c; 32]);
        let peer_hex = hex::encode(peer.as_bytes());
        let self_id = state.agent.agent_id();
        let now_ms = now_unix_ms();
        let empty_ledger = LedgerReceipt {
            status: x0x::dm::DmReceiptStatus::Unknown,
            digest: None,
            machine: None,
        };

        struct OkTransport;
        impl super::super::direct_outbox::DirectSendTransport for OkTransport {
            fn recipient_blocked(
                &self,
                _recipient: x0x::identity::AgentId,
            ) -> super::super::direct_outbox::TransportFuture<'_, bool> {
                Box::pin(async { false })
            }
            fn send(
                &self,
                _recipient: x0x::identity::AgentId,
                _payload: Vec<u8>,
                _config: x0x::dm::DmSendConfig,
                _budget: Duration,
            ) -> super::super::direct_outbox::TransportFuture<'_, Result<(), x0x::dm::DmError>>
            {
                Box::pin(async { Ok(()) })
            }
        }

        let mk_ob = |lid: &str| {
            let rid = x0x::dm::DmLogicalId::parse(lid)
                .expect("logical id")
                .request_id(self_id, peer);
            queued_obligation(
                lid,
                DirectSendOptions::default(),
                peer,
                format!("payload-{lid}").into_bytes(),
                (now_ms + 60_000, rid),
                now_ms,
            )
        };

        assert_eq!(
            state
                .direct_send_outbox
                .enqueue(mk_ob("wait-already"), empty_ledger)
                .await,
            EnqueueOutcome::Queued
        );
        state
            .direct_send_outbox
            .step(
                super::super::direct_outbox::DirectSendNow {
                    wall_ms: now_ms,
                    mono_ms: 0,
                },
                &|_| empty_ledger,
                &OkTransport,
            )
            .await;

        let t0 = std::time::Instant::now();
        let resp = direct_receipt(
            State(Arc::clone(&state)),
            axum::extract::Path("wait-already".to_string()),
            axum::extract::Query(DirectReceiptGetQuery {
                agent_id: peer_hex.clone(),
                wait: Some(5),
            }),
        )
        .await
        .into_response();
        assert!(t0.elapsed() < Duration::from_millis(500));
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(json["status"], "delivered");
        assert!(json.get("timed_out").is_none());

        assert_eq!(
            state
                .direct_send_outbox
                .enqueue(mk_ob("wait-reactive"), empty_ledger)
                .await,
            EnqueueOutcome::Queued
        );
        let settle_state = Arc::clone(&state);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            settle_state
                .direct_send_outbox
                .step(
                    super::super::direct_outbox::DirectSendNow {
                        wall_ms: now_ms + 100,
                        mono_ms: 100,
                    },
                    &|_| empty_ledger,
                    &OkTransport,
                )
                .await;
        });

        let t1 = std::time::Instant::now();
        let resp = direct_receipt(
            State(Arc::clone(&state)),
            axum::extract::Path("wait-reactive".to_string()),
            axum::extract::Query(DirectReceiptGetQuery {
                agent_id: peer_hex.clone(),
                wait: Some(5),
            }),
        )
        .await
        .into_response();
        assert!(
            t1.elapsed() < Duration::from_secs(2),
            "reactive wait took too long: {:?}",
            t1.elapsed()
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(json["status"], "delivered");
        assert!(json.get("timed_out").is_none());

        assert_eq!(
            state
                .direct_send_outbox
                .enqueue(mk_ob("wait-timeout"), empty_ledger)
                .await,
            EnqueueOutcome::Queued
        );
        let resp = direct_receipt(
            State(Arc::clone(&state)),
            axum::extract::Path("wait-timeout".to_string()),
            axum::extract::Query(DirectReceiptGetQuery {
                agent_id: peer_hex.clone(),
                wait: Some(1),
            }),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(json["status"], "queued");
        assert_eq!(json["timed_out"], true);

        let t_unknown = std::time::Instant::now();
        let resp_unknown = direct_receipt(
            State(Arc::clone(&state)),
            axum::extract::Path("wait-never-sent".to_string()),
            axum::extract::Query(DirectReceiptGetQuery {
                agent_id: peer_hex.clone(),
                wait: Some(5),
            }),
        )
        .await
        .into_response();
        assert!(
            t_unknown.elapsed() < Duration::from_millis(500),
            "unknown logical_id must return immediately without waiting: {:?}",
            t_unknown.elapsed()
        );
        let bytes = axum::body::to_bytes(resp_unknown.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(json["status"], "unknown");
        assert!(json.get("timed_out").is_none());

        let inflight_rid = x0x::dm::DmLogicalId::parse("wait-inflight")
            .expect("logical id")
            .request_id(self_id, peer);
        let peer_machine = x0x::identity::MachineId([0x6d; 32]);
        let inflight_digest: [u8; 32] = blake3::hash(b"inflight-payload").into();
        let acks = state.agent.dm_inflight_acks();
        let _waiter_rx = acks.register_for_protocol(
            inflight_rid,
            x0x::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            Some(peer_machine),
        );
        acks.set_payload_digest(&inflight_rid, inflight_digest);
        let mut sync_bcast_rx = state.broadcast_tx.subscribe();
        let acks_for_task = acks.clone();
        let state_for_sync = Arc::clone(&state);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(acks_for_task.resolve_for_protocol(
                &inflight_rid,
                x0x::dm::DM_PROTOCOL_DURABLE_ACK,
                peer,
                peer_machine,
                x0x::dm::DmAckOutcome::Accepted,
            ));
            state_for_sync.direct_send_outbox.emit_sync_delivered(
                SyncSend {
                    request_id: inflight_rid,
                    logical_id: Some("wait-inflight".to_string()),
                    recipient: peer,
                    payload_digest: inflight_digest,
                    sub_agent_id: None,
                },
                false,
                now_unix_ms(),
            );
        });
        let t_inflight = std::time::Instant::now();
        let resp_inflight = direct_receipt(
            State(Arc::clone(&state)),
            axum::extract::Path("wait-inflight".to_string()),
            axum::extract::Query(DirectReceiptGetQuery {
                agent_id: peer_hex,
                wait: Some(5),
            }),
        )
        .await
        .into_response();
        assert!(
            t_inflight.elapsed() < Duration::from_secs(2),
            "in-time ACK on in-flight send must wake ?wait promptly: {:?}",
            t_inflight.elapsed()
        );
        let bytes = axum::body::to_bytes(resp_inflight.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(json["status"], "delivered");
        assert_eq!(json["payload_digest"], hex::encode(inflight_digest));
        assert!(json.get("timed_out").is_none());

        let ev = tokio::time::timeout(Duration::from_secs(1), sync_bcast_rx.recv())
            .await
            .expect("sync delivered event timeout")
            .expect("sync delivered event");
        assert_eq!(ev.event_type, "direct_send.delivered");
        assert_eq!(ev.data["logical_id"], "wait-inflight");
        assert_eq!(ev.data["late"], false);
        assert_eq!(ev.data["payload_digest"], hex::encode(inflight_digest));
    }

    #[tokio::test]
    async fn late_ack_through_inflight_resolve_late_and_forwarder_settles_held_outbox_emits_once_and_wakes_wait(
    ) {
        use super::super::direct_outbox::{
            forward_late_and_orphan_acks, run_direct_send_worker, DirectSendNow,
            DirectSendTransport, DirectSendWake, TransportFuture,
        };

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        state
            .direct_send_outbox
            .emit_events_to(state.broadcast_tx.clone());
        state
            .direct_send_outbox
            .set_local_agent_id(hex::encode(state.agent.agent_id().as_bytes()));

        let peer = x0x::identity::AgentId([0x7a; 32]);
        let peer_hex = hex::encode(peer.as_bytes());
        let peer_machine = x0x::identity::MachineId([0x7b; 32]);
        let self_id = state.agent.agent_id();
        let now_ms = now_unix_ms();

        let lid = "late-e2e-42";
        let rid = x0x::dm::DmLogicalId::parse(lid)
            .expect("logical id")
            .request_id(self_id, peer);
        let payload = b"tombstoned-then-queued".to_vec();
        let digest: [u8; 32] = blake3::hash(&payload).into();

        let acks = state.agent.dm_inflight_acks();
        let waiter_rx = acks.register_for_protocol(
            rid,
            x0x::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            Some(peer_machine),
        );
        acks.set_payload_digest(&rid, digest);
        drop(waiter_rx);
        acks.abandon(&rid);
        assert_eq!(acks.receipt_status(&rid), x0x::dm::DmReceiptStatus::Pending);

        let obligation = queued_obligation(
            lid,
            DirectSendOptions::default(),
            peer,
            payload,
            (now_ms + 300_000, rid),
            now_ms,
        );
        let ledger = LedgerReceipt::of(&acks, &rid);
        assert_eq!(
            state.direct_send_outbox.enqueue(obligation, ledger).await,
            EnqueueOutcome::Queued
        );
        state
            .direct_send_outbox
            .note_attempts(vec![(rid, peer_hex.clone(), digest, peer_machine)])
            .await
            .expect("note attempt");
        // enqueue resets next_retry_at_ms = 0; one timeout pass at mono_ms = 0
        // schedules backoff >= 1600 ms so the worker's initial tick at mono_ms = 50
        // keeps the obligation held until LateAck wakes settle_late_ack.
        struct TimeoutOnceTransport;
        impl DirectSendTransport for TimeoutOnceTransport {
            fn recipient_blocked(
                &self,
                _recipient: x0x::identity::AgentId,
            ) -> TransportFuture<'_, bool> {
                Box::pin(async { false })
            }
            fn send(
                &self,
                _recipient: x0x::identity::AgentId,
                _payload: Vec<u8>,
                _config: x0x::dm::DmSendConfig,
                _budget: Duration,
            ) -> TransportFuture<'_, Result<(), x0x::dm::DmError>> {
                Box::pin(async {
                    Err(x0x::dm::DmError::Timeout {
                        retries: 0,
                        elapsed: Duration::from_millis(50),
                        reason: x0x::dm::TimeoutReason::AckTimeout,
                        stages: None,
                    })
                })
            }
        }
        struct NoSendTransport;
        impl DirectSendTransport for NoSendTransport {
            fn recipient_blocked(
                &self,
                _recipient: x0x::identity::AgentId,
            ) -> TransportFuture<'_, bool> {
                Box::pin(async { false })
            }
            fn send(
                &self,
                _recipient: x0x::identity::AgentId,
                _payload: Vec<u8>,
                _config: x0x::dm::DmSendConfig,
                _budget: Duration,
            ) -> TransportFuture<'_, Result<(), x0x::dm::DmError>> {
                panic!("worker must settle held obligation via LateAck without resending")
            }
        }
        state
            .direct_send_outbox
            .step(
                DirectSendNow {
                    wall_ms: now_ms,
                    mono_ms: 0,
                },
                &|r| LedgerReceipt::of(&acks, r),
                &TimeoutOnceTransport,
            )
            .await;
        assert_eq!(state.direct_send_outbox.snapshot().await.len(), 1);

        let (wake_tx, wake_rx) = tokio::sync::mpsc::channel::<DirectSendWake>(16);
        let worker_cancel = tokio_util::sync::CancellationToken::new();
        let fwd_handle = tokio::spawn(forward_late_and_orphan_acks(
            acks.subscribe_orphan_acks(),
            acks.subscribe_late_acks(),
            wake_tx,
            worker_cancel.clone(),
        ));
        let worker_state = Arc::clone(&state);
        let worker_acks = acks.clone();
        let worker_stop = worker_cancel.clone();
        let worker_handle = tokio::spawn(async move {
            run_direct_send_worker(
                &worker_state.direct_send_outbox,
                &|r| LedgerReceipt::of(&worker_acks, r),
                &NoSendTransport,
                &|| DirectSendNow {
                    wall_ms: now_ms + 50,
                    mono_ms: 50,
                },
                wake_rx,
                async move { worker_stop.cancelled().await },
            )
            .await;
        });

        let mut bcast_rx = state.broadcast_tx.subscribe();

        let wait_state = Arc::clone(&state);
        let wait_peer_hex = peer_hex.clone();
        let wait_task = tokio::spawn(async move {
            let started = std::time::Instant::now();
            let resp = direct_receipt(
                State(wait_state),
                axum::extract::Path(lid.to_string()),
                axum::extract::Query(DirectReceiptGetQuery {
                    agent_id: wait_peer_hex,
                    wait: Some(5),
                }),
            )
            .await
            .into_response();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("wait body");
            let json: serde_json::Value = serde_json::from_slice(&bytes).expect("wait json");
            (started.elapsed(), json)
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            state.direct_send_outbox.snapshot().await.len(),
            1,
            "obligation must still be held before late ACK arrives"
        );
        assert!(
            !acks.resolve_for_protocol(
                &rid,
                x0x::dm::DM_PROTOCOL_DURABLE_ACK,
                peer,
                peer_machine,
                x0x::dm::DmAckOutcome::Accepted,
            ),
            "resolve_for_protocol returns false when no live waiter exists, while resolve_late settles the tombstone"
        );
        assert_eq!(
            acks.receipt_status(&rid),
            x0x::dm::DmReceiptStatus::DeliveredLate
        );

        let (elapsed, wait_json) = tokio::time::timeout(Duration::from_secs(3), wait_task)
            .await
            .expect("?wait timed out")
            .expect("?wait task panicked");
        assert!(
            elapsed < Duration::from_secs(2),
            "late ACK must wake ?wait promptly: {elapsed:?}"
        );
        assert_eq!(wait_json["status"], "delivered_late");
        assert_eq!(wait_json["payload_digest"], hex::encode(digest));
        assert!(wait_json.get("timed_out").is_none());

        let ev = tokio::time::timeout(Duration::from_secs(2), bcast_rx.recv())
            .await
            .expect("expected direct_send.delivered event from held obligation settlement")
            .expect("broadcast open");
        assert_eq!(ev.event_type, "direct_send.delivered");
        assert_eq!(ev.data["logical_id"], lid);
        assert_eq!(ev.data["request_id"], hex::encode(rid));
        assert_eq!(ev.data["agent_id"], peer_hex);
        assert_eq!(ev.data["late"], true);
        assert_eq!(ev.data["payload_digest"], hex::encode(digest));
        assert!(ev.data.get("payload").is_none());

        assert!(
            state.direct_send_outbox.snapshot().await.is_empty(),
            "held obligation must be removed once late ACK settles it"
        );

        let _ = acks.resolve_for_protocol(
            &rid,
            x0x::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            peer_machine,
            x0x::dm::DmAckOutcome::Accepted,
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(120), bcast_rx.recv())
                .await
                .is_err(),
            "no duplicate direct_send.delivered event may be emitted"
        );

        worker_cancel.cancel();
        let _ = fwd_handle.await;
        let _ = worker_handle.await;
    }

    #[tokio::test]
    async fn late_ack_on_unqueued_sync_send_emits_one_late_delivered_event() {
        use super::super::direct_outbox::{
            forward_late_and_orphan_acks, run_direct_send_worker, AgentDirectSendTransport,
            DirectSendNow, DirectSendWake,
        };
        use base64::Engine as _;

        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("test state");
        state
            .direct_send_outbox
            .emit_events_to(state.broadcast_tx.clone());

        let peer = x0x::identity::AgentId([0x8a; 32]);
        let peer_hex = hex::encode(peer.as_bytes());
        let peer_machine = x0x::identity::MachineId([0x8b; 32]);
        let lid = "late-unqueued-1";
        let rid = x0x::dm::DmLogicalId::parse(lid)
            .expect("logical id")
            .request_id(state.agent.agent_id(), peer);
        let payload = b"never-queued";
        let digest: [u8; 32] = blake3::hash(payload).into();

        let req: DirectSendRequest = serde_json::from_value(serde_json::json!({
            "agent_id": peer_hex,
            "payload": base64::engine::general_purpose::STANDARD.encode(payload),
            "logical_id": lid,
            "queue_on_ack_timeout_ms": 0,
        }))
        .expect("request");
        let resp = direct_send(
            State(Arc::clone(&state)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Json(req),
        )
        .await
        .into_response();
        assert!(
            !resp.status().is_success(),
            "the unreachable peer cannot ACK"
        );
        assert!(state.direct_send_outbox.snapshot().await.is_empty());

        // The tombstone the ACK timeout of a 504 `ack_unknown` leaves.
        let acks = state.agent.dm_inflight_acks();
        let waiter = acks.register_for_protocol(
            rid,
            x0x::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            Some(peer_machine),
        );
        acks.set_payload_digest(&rid, digest);
        drop(waiter);
        acks.abandon(&rid);

        let (wake_tx, wake_rx) = tokio::sync::mpsc::channel::<DirectSendWake>(16);
        let cancel = tokio_util::sync::CancellationToken::new();
        let forwarder = tokio::spawn(forward_late_and_orphan_acks(
            acks.subscribe_orphan_acks(),
            acks.subscribe_late_acks(),
            wake_tx.clone(),
            cancel.clone(),
        ));
        let worker_state = Arc::clone(&state);
        let worker_acks = acks.clone();
        let stop = cancel.clone();
        let worker = tokio::spawn(async move {
            run_direct_send_worker(
                &worker_state.direct_send_outbox,
                &|r| LedgerReceipt::of(&worker_acks, r),
                &AgentDirectSendTransport(&worker_state),
                &DirectSendNow::current,
                wake_rx,
                async move { stop.cancelled().await },
            )
            .await;
        });

        let mut events = state.broadcast_tx.subscribe();
        assert!(!acks.resolve_for_protocol(
            &rid,
            x0x::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            peer_machine,
            x0x::dm::DmAckOutcome::Accepted,
        ));
        assert_eq!(
            acks.receipt_status(&rid),
            x0x::dm::DmReceiptStatus::DeliveredLate
        );
        let event = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("late ACK on an unqueued send must emit an event")
            .expect("broadcast open");
        assert_eq!(event.event_type, "direct_send.delivered");
        assert_eq!(event.data["logical_id"], lid);
        assert_eq!(event.data["request_id"], hex::encode(rid));
        assert_eq!(event.data["agent_id"], peer_hex);
        assert_eq!(event.data["late"], true);
        assert_eq!(event.data["payload_digest"], hex::encode(digest));

        wake_tx
            .send(DirectSendWake::LateAck(x0x::dm::OrphanDurableAck {
                request_id: rid,
                sender: peer,
                machine: peer_machine,
            }))
            .await
            .expect("worker open");
        tokio::time::timeout(Duration::from_secs(5), async {
            while wake_tx.capacity() < wake_tx.max_capacity() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("worker drains the repeated ACK");
        cancel.cancel();
        let _ = forwarder.await;
        let _ = worker.await;
        assert!(
            events.try_recv().is_err(),
            "a repeated late ACK must not emit again"
        );
    }

    struct WireDaemonRig {
        state: Arc<AppState>,
        agent_kp: x0x::identity::AgentKeypair,
        machine_kp: x0x::identity::MachineKeypair,
        owner_kp: x0x::identity::UserKeypair,
        cert: x0x::identity::AgentCertificate,
        kem: Arc<x0x::groups::kem_envelope::AgentKemKeypair>,
        wake_tx: tokio::sync::mpsc::Sender<crate::server::routes::direct_outbox::DirectSendWake>,
        worker_stop: Option<tokio::sync::oneshot::Sender<()>>,
        worker_handle: Option<tokio::task::JoinHandle<()>>,
        _dir: tempfile::TempDir,
    }

    impl WireDaemonRig {
        async fn spawn() -> Self {
            Self::spawn_recording(x0x::history::policy::DmRecording::Inherit).await
        }

        async fn spawn_recording(dm_recording: x0x::history::policy::DmRecording) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let data_dir = dir.path();
            let owner_kp = x0x::identity::UserKeypair::generate().expect("owner");
            let agent_kp = x0x::identity::AgentKeypair::generate().expect("agent");
            let agent_kp_copy = x0x::identity::AgentKeypair::from_bytes(
                agent_kp.public_key().as_bytes(),
                agent_kp.secret_key().as_bytes(),
            )
            .expect("copy agent kp");
            let cert = x0x::identity::AgentCertificate::issue(&owner_kp, &agent_kp).expect("cert");
            let owner_copy = x0x::identity::UserKeypair::from_bytes(
                owner_kp.public_key().as_bytes(),
                owner_kp.secret_key().as_bytes(),
            )
            .expect("copy owner kp");

            let net_cfg = x0x::network::NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..x0x::network::NetworkConfig::default()
            };
            let agent = Arc::new(
                x0x::Agent::builder()
                    .with_identity_dir(data_dir)
                    .with_machine_key(data_dir.join("machine.key"))
                    .with_agent_key(agent_kp_copy)
                    .with_agent_cert_path(data_dir.join("agent.cert"))
                    .with_user_key(owner_copy)
                    .with_peer_cache_disabled()
                    .with_contact_store_path(data_dir.join("contacts.json"))
                    .with_network_config(net_cfg)
                    .with_history(x0x::history::HistoryConfig {
                        enabled: true,
                        db_path: Some(data_dir.join("history.db")),
                        dm_recording,
                        ..x0x::history::HistoryConfig::daemon_default()
                    })
                    .build()
                    .await
                    .expect("build agent"),
            );
            let (m_pub, m_sec) = agent.identity().machine_keypair().to_bytes();
            let machine_kp =
                x0x::identity::MachineKeypair::from_bytes(&m_pub, &m_sec).expect("copy machine kp");
            let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
                data_dir, agent,
            )
            .await
            .expect("build AppState");
            if let Some(history) = state.agent.history() {
                state.direct_send_outbox.mirror_outcomes_to(history.clone());
            }
            state
                .direct_send_outbox
                .emit_events_to(state.broadcast_tx.clone());

            let kem = Arc::new(
                x0x::groups::kem_envelope::AgentKemKeypair::generate().expect("kem keypair"),
            );
            state
                .agent
                .start_dm_inbox(Arc::clone(&kem), x0x::dm_inbox::DmInboxConfig::default())
                .await
                .expect("start_dm_inbox");

            let (wake_tx, wake_rx) = tokio::sync::mpsc::channel::<
                crate::server::routes::direct_outbox::DirectSendWake,
            >(64);
            let mut orphan_rx = state.agent.dm_inflight_acks().subscribe_orphan_acks();
            let wake_tx_orphan = wake_tx.clone();
            tokio::spawn(async move {
                while let Ok(ack) = orphan_rx.recv().await {
                    let _ = wake_tx_orphan
                        .send(crate::server::routes::direct_outbox::DirectSendWake::LateAck(ack))
                        .await;
                }
            });
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let worker_state = Arc::clone(&state);
            let worker_handle = tokio::spawn(async move {
                let acks = worker_state.agent.dm_inflight_acks();
                let ledger = |id: &[u8; 16]| {
                    crate::server::routes::direct_outbox::LedgerReceipt::of(&acks, id)
                };
                let transport =
                    crate::server::routes::direct_outbox::AgentDirectSendTransport(&worker_state);
                let clock = crate::server::routes::direct_outbox::DirectSendNow::current;
                crate::server::routes::direct_outbox::run_direct_send_worker(
                    &worker_state.direct_send_outbox,
                    &ledger,
                    &transport,
                    &clock,
                    wake_rx,
                    async move {
                        let _ = stop_rx.await;
                    },
                )
                .await;
            });

            Self {
                state,
                agent_kp,
                machine_kp,
                owner_kp,
                cert,
                kem,
                wake_tx,
                worker_stop: Some(stop_tx),
                worker_handle: Some(worker_handle),
                _dir: dir,
            }
        }

        async fn shutdown(&mut self) {
            if let Some(stop) = self.worker_stop.take() {
                let _ = stop.send(());
            }
            if let Some(handle) = self.worker_handle.take() {
                let _ = handle.await;
            }
            self.state.agent.stop_dm_inbox().await;
        }
    }

    async fn deliver_dm_inbox_carrier(
        to_pubsub: &x0x::gossip::PubSubManager,
        expected_topic_name: &str,
        topic_id: saorsa_gossip_types::TopicId,
        raw_envelope: bytes::Bytes,
    ) {
        let decoded = x0x::gossip::pubsub::decode_verified_signed_envelope(&raw_envelope)
            .expect("verify signed gossip envelope");
        assert_eq!(decoded.topic, expected_topic_name);
        let msg_id = *blake3::hash(&raw_envelope).as_bytes();
        let outcome = to_pubsub
            .deliver_terminal_local(
                topic_id,
                decoded.sender.expect("verified sender"),
                decoded.sender_public_key.expect("verified sender pubkey"),
                decoded.payload,
                msg_id,
            )
            .await;
        assert!(
            matches!(
                outcome,
                x0x::gossip::pubsub::TerminalLocalDelivery::Delivered(_)
            ),
            "terminal local delivery to {expected_topic_name} failed: {outcome:?}"
        );
    }

    async fn bridge_dm_inbox_wire(
        from: &Arc<x0x::Agent>,
        to: &Arc<x0x::Agent>,
        captured: Option<Arc<std::sync::Mutex<Vec<bytes::Bytes>>>>,
    ) -> tokio::task::JoinHandle<()> {
        let from_pubsub = from.pubsub_for_test().expect("from pubsub");
        let to_pubsub = to.pubsub_for_test().expect("to pubsub");
        let topic_name = x0x::dm_inbox::DmInboxService::inbox_topic_name(&to.agent_id());
        let topic_id = x0x::dm::dm_inbox_topic(&to.agent_id());
        let mut sub = from_pubsub
            .subscribe_topic_id(topic_name.clone(), topic_id)
            .await;
        tokio::spawn(async move {
            while let Some(msg) = sub.recv().await {
                let Some(raw) = msg.raw_envelope else {
                    continue;
                };
                if let Some(cap) = &captured {
                    cap.lock().expect("capture lock").push(msg.payload.clone());
                }
                deliver_dm_inbox_carrier(&to_pubsub, &topic_name, topic_id, raw).await;
            }
        })
    }

    async fn query_receipt_json(
        state: &Arc<AppState>,
        logical_id: &str,
        recipient: x0x::identity::AgentId,
    ) -> serde_json::Value {
        let resp = direct_receipt(
            State(Arc::clone(state)),
            axum::extract::Path(logical_id.to_string()),
            axum::extract::Query(DirectReceiptGetQuery {
                agent_id: hex::encode(recipient.as_bytes()),
                wait: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("receipt body");
        serde_json::from_slice(&bytes).expect("receipt json")
    }

    async fn register_stranger_and_caps(sender: &WireDaemonRig, recipient: &WireDaemonRig) {
        let now_ms = now_unix_ms();
        let now_secs = now_ms / 1_000;
        sender.state.agent.capability_store().insert(
            recipient.state.agent.agent_id(),
            recipient.state.agent.machine_id(),
            x0x::dm::DmCapabilities::v3_durable_gossip_ready(recipient.kem.public_bytes.clone()),
            now_ms,
        );
        insert_discovered_peer_for_guard_test(
            &recipient.state,
            &sender.agent_kp,
            &sender.machine_kp,
            Some(sender.owner_kp.user_id()),
            Some(sender.cert.clone()),
            Some(x0x::announce_v3::cert_digest(
                &Some(sender.owner_kp.user_id()),
                &Some(sender.cert.clone()),
            )),
            now_secs,
        )
        .await;
        recipient
            .state
            .agent
            .record_authenticated_machine_binding_for_testing(
                sender.state.agent.agent_id(),
                sender.state.agent.machine_id(),
            )
            .await;
    }

    fn durable_owner() -> crate::server::rider_auth::ActorContext {
        crate::server::rider_auth::ActorContext::Owner { durable: true }
    }

    async fn post_send(
        from: &WireDaemonRig,
        to: &WireDaemonRig,
        payload: &[u8],
        logical_id: &str,
        deliver_until_ms: Option<u64>,
    ) -> (StatusCode, serde_json::Value) {
        use base64::Engine as _;
        let mut body = serde_json::json!({
            "agent_id": hex::encode(to.state.agent.agent_id().as_bytes()),
            "payload": base64::engine::general_purpose::STANDARD.encode(payload),
            "logical_id": logical_id,
        });
        if let Some(deliver_until_ms) = deliver_until_ms {
            body["deliver_until_ms"] = serde_json::json!(deliver_until_ms);
        }
        call_direct_send(Arc::clone(&from.state), true, parse_request(body)).await
    }

    /// Send as a stranger and return the request id the recipient queued.
    async fn send_queued_for_approval(
        from: &WireDaemonRig,
        to: &WireDaemonRig,
        payload: &[u8],
        logical_id: &str,
    ) -> [u8; 16] {
        let (status, body) = post_send(from, to, payload, logical_id, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "recipient_rejected");
        assert_eq!(body["reason"], "queued_pending_approval");
        assert_eq!(body["logical_id"], logical_id);
        hex::decode(body["request_id"].as_str().expect("request_id in 403 body"))
            .expect("hex")
            .try_into()
            .expect("16 bytes")
    }

    fn only_queued_row(recipient: &WireDaemonRig) -> String {
        let rows = recipient
            .state
            .dm_requests
            .list(None, None, 10, now_unix_ms())
            .expect("list requests");
        assert_eq!(rows.len(), 1);
        rows[0].id.clone()
    }

    async fn accept_only_queued(recipient: &WireDaemonRig) {
        let resp = direct_requests_accept(
            State(Arc::clone(&recipient.state)),
            axum::extract::Extension(durable_owner()),
            axum::extract::Path(only_queued_row(recipient)),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    async fn next_delivered_event(
        events: &mut tokio::sync::broadcast::Receiver<crate::server::sse::SseEvent>,
    ) -> serde_json::Value {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let event = events.recv().await.expect("broadcast open");
                if event.event_type
                    == crate::server::routes::direct_outbox::DIRECT_SEND_DELIVERED_EVENT
                {
                    return event.data;
                }
            }
        })
        .await
        .expect("direct_send.delivered event")
    }

    async fn receipt_status(
        from: &WireDaemonRig,
        to: &WireDaemonRig,
        logical_id: &str,
    ) -> serde_json::Value {
        query_receipt_json(&from.state, logical_id, to.state.agent.agent_id()).await["status"]
            .clone()
    }

    async fn wait_sender_history(rig: &WireDaemonRig, expected: x0x::history::DmDeliveryState) {
        let store = Arc::clone(rig.state.agent.history().expect("history").store());
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let ids: Vec<[u8; 32]> = store
                    .query(&x0x::history::HistoryQuery::default())
                    .expect("query history")
                    .iter()
                    .map(|row| row.record.msg_id)
                    .collect();
                let states = store.dm_delivery_states(&ids).expect("delivery states");
                if states.values().any(|state| *state == expected) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("sender history did not reach {expected:?}"));
    }

    struct WirePair {
        sender: WireDaemonRig,
        recipient: WireDaemonRig,
        captured_acks: Arc<std::sync::Mutex<Vec<bytes::Bytes>>>,
        to_recipient: tokio::task::JoinHandle<()>,
        to_sender: tokio::task::JoinHandle<()>,
    }

    impl WirePair {
        async fn connect(sender: WireDaemonRig, recipient: WireDaemonRig) -> Self {
            register_stranger_and_caps(&sender, &recipient).await;
            let captured_acks = Arc::new(std::sync::Mutex::new(Vec::new()));
            let to_recipient =
                bridge_dm_inbox_wire(&sender.state.agent, &recipient.state.agent, None).await;
            let to_sender = bridge_dm_inbox_wire(
                &recipient.state.agent,
                &sender.state.agent,
                Some(Arc::clone(&captured_acks)),
            )
            .await;
            Self {
                sender,
                recipient,
                captured_acks,
                to_recipient,
                to_sender,
            }
        }

        async fn spawn() -> Self {
            Self::connect(WireDaemonRig::spawn().await, WireDaemonRig::spawn().await).await
        }

        async fn shutdown(mut self) {
            self.to_recipient.abort();
            self.to_sender.abort();
            self.sender.shutdown().await;
            self.recipient.shutdown().await;
        }
    }

    /// An ACK for `acked` signed by `agent` and attested by `machine`.
    fn signed_accepted_ack(
        agent: &x0x::identity::AgentKeypair,
        machine: &x0x::identity::MachineKeypair,
        to: x0x::identity::AgentId,
        acked: [u8; 16],
    ) -> bytes::Bytes {
        let now_ms = now_unix_ms();
        let mut envelope = x0x::dm::DmEnvelope {
            protocol_version: x0x::dm::DM_PROTOCOL_DURABLE_ACK,
            request_id: rand::random(),
            sender_agent_id: *agent.agent_id().as_bytes(),
            sender_machine_id: *machine.machine_id().as_bytes(),
            recipient_agent_id: *to.as_bytes(),
            created_at_unix_ms: now_ms,
            expires_at_unix_ms: now_ms + 60_000,
            body: x0x::dm::EnvelopeBuilder::build_ack_body(acked, x0x::dm::DmAckOutcome::Accepted),
            signature: Vec::new(),
            origin_attestation: None,
        };
        envelope.signature = x0x::gossip::SigningContext::from_keypair(agent)
            .sign(&envelope.signed_bytes().expect("signed bytes"))
            .expect("sign");
        let mut attestation = x0x::dm::DmOriginAttestation::for_envelope(
            &envelope,
            machine.public_key().as_bytes().to_vec(),
        );
        attestation.sign(machine).expect("attest");
        envelope.origin_attestation = Some(attestation);
        bytes::Bytes::from(envelope.to_wire_bytes().expect("encode"))
    }

    fn acked_request_id(wire: &[u8]) -> [u8; 16] {
        match x0x::dm::DmEnvelope::from_wire_bytes(wire)
            .expect("valid DmEnvelope")
            .body
        {
            x0x::dm::DmBody::Ack(ack) => ack.acks_request_id,
            other => panic!("expected an ACK, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn late_ack_after_accept_settles_the_sender_and_old_senders_ignore_it() {
        let pair = WirePair::spawn().await;
        let (sender, recipient) = (&pair.sender, &pair.recipient);
        let mut events = sender.state.broadcast_tx.subscribe();
        let payload = b"secret-stranger-approval-dm";
        let request_id =
            send_queued_for_approval(sender, recipient, payload, "accept-flow-1").await;

        let recipient_id = recipient.state.agent.agent_id();
        let pending = query_receipt_json(&sender.state, "accept-flow-1", recipient_id).await;
        assert_eq!(pending["status"], "pending", "{pending}");
        assert_eq!(pending["reason"], "queued_pending_approval");
        assert!(pending.get("error").is_none(), "{pending}");
        wait_sender_history(sender, x0x::history::DmDeliveryState::PendingApproval).await;

        pair.captured_acks.lock().unwrap().clear();
        let unknown_before = (
            x0x::wire_compat::unknown_variant_count("DmBody"),
            x0x::wire_compat::unknown_variant_count("DmAckOutcome"),
        );
        accept_only_queued(recipient).await;

        let event = next_delivered_event(&mut events).await;
        assert_eq!(event["logical_id"], "accept-flow-1");
        assert_eq!(event["request_id"], hex::encode(request_id));
        assert_eq!(event["agent_id"], hex::encode(recipient_id.as_bytes()));
        assert_eq!(event["status"], "delivered_late");
        assert_eq!(event["late"], true);
        assert_eq!(
            event["payload_digest"],
            hex::encode(blake3::hash(payload).as_bytes())
        );
        assert!(event.get("payload").is_none());
        assert_eq!(
            receipt_status(sender, recipient, "accept-flow-1").await,
            "delivered_late"
        );
        wait_sender_history(sender, x0x::history::DmDeliveryState::Delivered).await;

        // v0.65 and v0.66 decode this exact frame, so it must stay a plain
        // v2 `Ack(Accepted)`.
        let wire = pair
            .captured_acks
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("captured late ACK");
        let envelope = x0x::dm::DmEnvelope::from_wire_bytes(&wire).expect("valid DmEnvelope");
        assert_eq!(envelope.protocol_version, x0x::dm::DM_PROTOCOL_DURABLE_ACK);
        assert!(matches!(
            envelope.body,
            x0x::dm::DmBody::Ack(x0x::dm::DmAckBody {
                acks_request_id,
                outcome: x0x::dm::DmAckOutcome::Accepted,
            }) if acks_request_id == request_id
        ));
        assert_eq!(
            (
                x0x::wire_compat::unknown_variant_count("DmBody"),
                x0x::wire_compat::unknown_variant_count("DmAckOutcome"),
            ),
            unknown_before
        );

        let mut without_record = WireDaemonRig::spawn().await;
        let mut other_events = without_record.state.broadcast_tx.subscribe();
        assert!(
            !without_record
                .state
                .direct_send_outbox
                .settle_late_ack(
                    &request_id,
                    &recipient_id,
                    &recipient.state.agent.machine_id()
                )
                .await
        );
        assert_eq!(
            receipt_status(&without_record, recipient, "accept-flow-1").await,
            "unknown"
        );
        assert!(other_events.try_recv().is_err());
        without_record.shutdown().await;
        pair.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_from_another_agent_or_machine_never_settles_pending_approval() {
        let pair = WirePair::spawn().await;
        let (sender, recipient) = (&pair.sender, &pair.recipient);
        let mut events = sender.state.broadcast_tx.subscribe();
        let request_id =
            send_queued_for_approval(sender, recipient, b"forgery-target", "forged-1").await;
        let sender_id = sender.state.agent.agent_id();
        let mut offered = sender
            .state
            .agent
            .dm_inflight_acks()
            .subscribe_orphan_acks();

        let attacker = x0x::identity::AgentKeypair::generate().expect("attacker");
        let attacker_machine = x0x::identity::MachineKeypair::generate().expect("machine");
        let topic_id = x0x::dm::dm_inbox_topic(&sender_id);
        for (agent, machine) in [
            (&attacker, &attacker_machine),
            (&recipient.agent_kp, &attacker_machine),
        ] {
            let outcome = sender
                .state
                .agent
                .pubsub_for_test()
                .expect("pubsub")
                .deliver_terminal_local(
                    topic_id,
                    agent.agent_id(),
                    agent.public_key().as_bytes().to_vec(),
                    signed_accepted_ack(agent, machine, sender_id, request_id),
                    rand::random(),
                )
                .await;
            assert!(matches!(
                outcome,
                x0x::gossip::pubsub::TerminalLocalDelivery::Delivered(_)
            ));
            let ack = tokio::time::timeout(Duration::from_secs(10), offered.recv())
                .await
                .expect("the forged ACK reached the ACK registry")
                .expect("orphan stream open");
            assert_eq!(ack.sender, agent.agent_id());
            assert!(
                !sender
                    .state
                    .direct_send_outbox
                    .settle_late_ack(&ack.request_id, &ack.sender, &ack.machine)
                    .await
            );
        }
        assert_eq!(
            receipt_status(sender, recipient, "forged-1").await,
            "pending"
        );
        assert!(events.try_recv().is_err());
        pair.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_settles_a_queued_outbox_send_held_for_approval() {
        let pair = WirePair::spawn().await;
        let (sender, recipient) = (&pair.sender, &pair.recipient);
        let mut events = sender.state.broadcast_tx.subscribe();
        let deliver_until_ms = now_unix_ms() + 60_000;
        let (status, body) = post_send(
            sender,
            recipient,
            b"queued-outbox-dm",
            "accept-queued-1",
            Some(deliver_until_ms),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let status = receipt_status(sender, recipient, "accept-queued-1").await;
                assert_ne!(status, "failed");
                if status == "pending" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("outbox send reached pending approval");

        accept_only_queued(recipient).await;
        let event = next_delivered_event(&mut events).await;
        assert_eq!(event["logical_id"], "accept-queued-1");
        assert_eq!(event["status"], "delivered_late");
        assert_eq!(event["late"], true);
        pair.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_is_never_sent_for_a_dropped_request() {
        let pair = WirePair::spawn().await;
        let (sender, recipient) = (&pair.sender, &pair.recipient);
        send_queued_for_approval(sender, recipient, b"drop-silent-dm", "drop-flow-1").await;
        let mut published = recipient
            .state
            .agent
            .pubsub_for_test()
            .expect("pubsub")
            .subscribe_topic_id(
                x0x::dm_inbox::DmInboxService::inbox_topic_name(&sender.state.agent.agent_id()),
                x0x::dm::dm_inbox_topic(&sender.state.agent.agent_id()),
            )
            .await;
        let mut bus = recipient
            .state
            .agent
            .pubsub_for_test()
            .expect("pubsub")
            .subscribe(x0x::dm_inbox::DM_BUS_TOPIC.to_string())
            .await;

        let resp = direct_requests_drop(
            State(Arc::clone(&recipient.state)),
            axum::extract::Extension(durable_owner()),
            axum::extract::Path(only_queued_row(recipient)),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!recipient.state.dm_requests.has_owed_late_acks());

        // An ACK sent by the drop would be queued ahead of this one.
        let fence = [0xFE; 16];
        assert_eq!(
            recipient
                .state
                .agent
                .publish_accepted_request_durable_ack(
                    sender.state.agent.agent_id(),
                    sender.state.agent.machine_id(),
                    fence,
                    x0x::dm::DM_PROTOCOL_DURABLE_ACK,
                    x0x::dm::DmDurableBindingDigest::accepted(2, b"fence"),
                    &mut std::collections::HashSet::new(),
                )
                .await,
            crate::LateAckPublish::Scheduled
        );
        for subscription in [&mut published, &mut bus] {
            let first = tokio::time::timeout(Duration::from_secs(20), subscription.recv())
                .await
                .expect("fence published")
                .expect("subscription open");
            assert_eq!(acked_request_id(&first.payload), fence);
        }
        assert_eq!(
            receipt_status(sender, recipient, "drop-flow-1").await,
            "pending"
        );
        pair.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_follows_a_dm_grant_release() {
        let pair = WirePair::spawn().await;
        let (sender, recipient) = (&pair.sender, &pair.recipient);
        let mut events = sender.state.broadcast_tx.subscribe();
        send_queued_for_approval(sender, recipient, b"grant-release-dm", "grant-flow-1").await;
        let now_secs = now_unix_ms() / 1_000;
        let grant = x0x::share_grant::ShareGrant::sign(
            &recipient.owner_kp,
            [0x77; 32],
            x0x::share_grant::Grantee::Agent(sender.state.agent.agent_id()),
            vec![recipient.state.agent.agent_id()],
            vec![x0x::share_grant::ShareCap::Dm],
            now_secs.saturating_sub(5),
            now_secs + 3600,
        )
        .expect("sign dm grant");
        assert_eq!(
            release_queued_dms_for_grant(&recipient.state, &durable_owner(), &grant).await,
            1
        );
        let event = next_delivered_event(&mut events).await;
        assert_eq!(event["logical_id"], "grant-flow-1");
        assert_eq!(event["status"], "delivered_late");
        pair.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_owed_to_an_offline_sender_is_sent_when_it_reconnects() {
        let mut pair = WirePair::spawn().await;
        let sender_id = pair.sender.state.agent.agent_id();
        let mut events = pair.sender.state.broadcast_tx.subscribe();
        let request_id =
            send_queued_for_approval(&pair.sender, &pair.recipient, b"offline-dm", "offline-1")
                .await;

        pair.to_sender.abort();
        let mut published = pair
            .recipient
            .state
            .agent
            .pubsub_for_test()
            .expect("pubsub")
            .subscribe_topic_id(
                x0x::dm_inbox::DmInboxService::inbox_topic_name(&sender_id),
                x0x::dm::dm_inbox_topic(&sender_id),
            )
            .await;
        accept_only_queued(&pair.recipient).await;
        let lost = tokio::time::timeout(Duration::from_secs(20), published.recv())
            .await
            .expect("first publication")
            .expect("subscription open");
        assert_eq!(acked_request_id(&lost.payload), request_id);
        assert_eq!(
            receipt_status(&pair.sender, &pair.recipient, "offline-1").await,
            "pending"
        );
        assert!(events.try_recv().is_err());
        assert!(pair.recipient.state.dm_requests.has_owed_late_acks());

        pair.to_sender =
            bridge_dm_inbox_wire(&pair.recipient.state.agent, &pair.sender.state.agent, None).await;
        pair.recipient
            .wake_tx
            .send(
                crate::server::routes::direct_outbox::DirectSendWake::PeerConnected(
                    pair.sender.state.agent.machine_id(),
                ),
            )
            .await
            .expect("worker running");
        let event = next_delivered_event(&mut events).await;
        assert_eq!(event["logical_id"], "offline-1");
        assert_eq!(event["status"], "delivered_late");
        pair.shutdown().await;
    }

    fn owed_ack(
        sender: x0x::identity::AgentId,
        machine: x0x::identity::MachineId,
        request_id: [u8; 16],
    ) -> x0x::dm_requests::OwedLateAck {
        x0x::dm_requests::OwedLateAck {
            sender_agent_id: sender,
            sender_machine_id: machine,
            request_id,
            protocol_version: 2,
            binding: x0x::dm::DmDurableBindingDigest::accepted(2, b"b"),
            expires_at_ms: now_unix_ms() + 60_000,
            attempts: 0,
            connected_publishes: 0,
            last_attempt_ms: 0,
        }
    }

    fn owed_to(
        rig: &WireDaemonRig,
        sender: x0x::identity::AgentId,
    ) -> Vec<x0x::dm_requests::OwedLateAck> {
        rig.state
            .dm_requests
            .owed_late_acks_for(x0x::dm_requests::OwedAckPeer::Agent(sender), now_unix_ms())
            .expect("read owed")
    }

    #[tokio::test]
    async fn late_ack_publication_never_marks_the_sender_connected() {
        let mut rig = WireDaemonRig::spawn().await;
        let machine = x0x::identity::MachineId([0x62; 32]);
        let unbound = x0x::identity::AgentId([0x61; 32]);
        let bound = x0x::identity::AgentId([0x63; 32]);
        rig.state
            .agent
            .record_authenticated_machine_binding_for_testing(bound, machine)
            .await;
        for sender in [unbound, bound] {
            super::super::owed_late_acks::record_and_publish(
                &rig.state,
                owed_ack(sender, machine, [0x64; 16]),
            )
            .await;
            let owed = owed_to(&rig, sender);
            assert_eq!(owed.len(), 1);
            assert_eq!(owed[0].attempts, 1, "the ACK was published");
            assert_eq!(owed[0].connected_publishes, 0);
            let dm = rig.state.agent.direct_messaging();
            assert!(!dm.is_connected(&sender).await);
            assert_eq!(dm.get_machine_id(&sender).await, None);
        }
        assert!(rig.state.agent.connected_agents().await.is_empty());
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_to_a_sender_never_connected_retires_after_the_attempt_cap() {
        let mut rig = WireDaemonRig::spawn().await;
        let sender = x0x::identity::AgentId([0x71; 32]);
        let machine = x0x::identity::MachineId([0x72; 32]);
        for (attempts_before, rows_left) in [(62, 1), (63, 0)] {
            let mut ack = owed_ack(sender, machine, [0x73; 16]);
            ack.attempts = attempts_before;
            super::super::owed_late_acks::record_and_publish(&rig.state, ack).await;
            assert_eq!(owed_to(&rig, sender).len(), rows_left);
        }
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_that_stays_refused_backs_off_and_retires() {
        let mut rig = WireDaemonRig::spawn().await;
        let sender = x0x::identity::AgentId([0x81; 32]);
        let machine = x0x::identity::MachineId([0x82; 32]);
        let pinned_elsewhere = x0x::key_move::PlacementRecord::sign(
            sender,
            rig.owner_kp.public_key().as_bytes(),
            x0x::key_move::Placement::Pinned(x0x::identity::MachineId([0x83; 32])),
            1,
            now_unix_ms(),
            rig.owner_kp.secret_key(),
        )
        .expect("sign placement");
        rig.state
            .agent
            .move_state
            .write()
            .await
            .cache_placement(
                pinned_elsewhere,
                x0x::key_move::PlacementAuthority::local_owner(&rig.owner_kp),
            )
            .expect("cache placement");

        let mut ack = owed_ack(sender, machine, [0x84; 16]);
        ack.attempts = 9;
        assert_eq!(
            rig.state
                .agent
                .publish_accepted_request_durable_ack(
                    sender,
                    machine,
                    ack.request_id,
                    ack.protocol_version,
                    ack.binding,
                    &mut std::collections::HashSet::new(),
                )
                .await,
            crate::LateAckPublish::Refused
        );
        super::super::owed_late_acks::record_and_publish(&rig.state, ack).await;
        let refused = owed_to(&rig, sender).remove(0);
        assert_eq!(refused.attempts, 10);
        assert_eq!(refused.connected_publishes, 0);
        assert!(refused.last_attempt_ms > 0);

        let peer = x0x::dm_requests::OwedAckPeer::Agent(sender);
        super::super::owed_late_acks::wake(&rig.state, peer, true).await;
        assert_eq!(
            owed_to(&rig, sender),
            vec![refused.clone()],
            "a wake inside the retry delay must not try again"
        );

        let mut last = refused;
        last.attempts = 63;
        last.last_attempt_ms = 1;
        rig.state
            .dm_requests
            .update_owed_late_ack(&last)
            .expect("make the row due");
        super::super::owed_late_acks::wake(&rig.state, peer, true).await;
        assert!(owed_to(&rig, sender).is_empty());
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_that_can_never_be_sent_is_forgotten_at_once() {
        let mut rig = WireDaemonRig::spawn().await;
        let machine = x0x::identity::MachineId([0x86; 32]);
        let mut v1 = owed_ack(x0x::identity::AgentId([0x85; 32]), machine, [0x87; 16]);
        v1.protocol_version = 1;
        let to_self = owed_ack(rig.state.agent.agent_id(), machine, [0x88; 16]);
        for ack in [v1, to_self] {
            super::super::owed_late_acks::record_and_publish(&rig.state, ack).await;
            assert!(!rig.state.dm_requests.has_owed_late_acks());
        }
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_topics_are_warmed_once_per_sender() {
        let mut rig = WireDaemonRig::spawn().await;
        let sender = x0x::identity::AgentId([0x89; 32]);
        let machine = x0x::identity::MachineId([0x8A; 32]);
        let inbox = x0x::dm_inbox::DmInboxService::inbox_topic_name(&sender);
        let pubsub = rig.state.agent.pubsub_for_test().expect("pubsub");
        let already_warm = std::collections::HashSet::from([(sender, None)]);
        for (mut warmed, subscribes) in [
            (already_warm.clone(), false),
            (std::collections::HashSet::new(), true),
        ] {
            assert_eq!(
                rig.state
                    .agent
                    .publish_accepted_request_durable_ack(
                        sender,
                        machine,
                        [0x8B; 16],
                        2,
                        x0x::dm::DmDurableBindingDigest::accepted(2, b"b"),
                        &mut warmed,
                    )
                    .await,
                crate::LateAckPublish::Scheduled
            );
            assert_eq!(warmed, already_warm);
            assert_eq!(pubsub.is_topic_subscribed(&inbox).await, subscribes);
        }
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn durable_send_outside_the_route_does_not_leave_history_pending() {
        let pair = WirePair::spawn().await;
        let (sender, recipient) = (&pair.sender, &pair.recipient);
        let error = sender
            .state
            .agent
            .send_direct_with_config(
                &recipient.state.agent.agent_id(),
                b"library-send".to_vec(),
                x0x::dm::DmSendConfig {
                    require_durable_app_ack: true,
                    prefer_raw_quic_if_connected: false,
                    ..x0x::dm::DmSendConfig::default()
                },
            )
            .await
            .expect_err("held for approval");
        assert!(
            matches!(
                &error,
                x0x::dm::DmError::RecipientRejected { reason }
                    if reason == "queued_pending_approval"
            ),
            "{error}"
        );
        wait_sender_history(sender, x0x::history::DmDeliveryState::PendingApproval).await;
        pair.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_owed_to_a_blocked_sender_is_forgotten() {
        let pair = WirePair::spawn().await;
        let (sender, recipient) = (&pair.sender, &pair.recipient);
        let sender_id = sender.state.agent.agent_id();
        send_queued_for_approval(sender, recipient, b"then-blocked", "blocked-1").await;
        accept_only_queued(recipient).await;
        assert_eq!(owed_to(recipient, sender_id).len(), 1);
        recipient.state.contacts.write().await.set_trust(
            &sender.state.agent.agent_id(),
            x0x::contacts::TrustLevel::Blocked,
        );
        let mut published = recipient
            .state
            .agent
            .pubsub_for_test()
            .expect("pubsub")
            .subscribe_topic_id(
                x0x::dm_inbox::DmInboxService::inbox_topic_name(&sender_id),
                x0x::dm::dm_inbox_topic(&sender_id),
            )
            .await;

        let mut due = owed_to(recipient, sender_id).remove(0);
        due.last_attempt_ms = 1;
        recipient
            .state
            .dm_requests
            .update_owed_late_ack(&due)
            .expect("make the row due");
        super::super::owed_late_acks::wake(
            &recipient.state,
            x0x::dm_requests::OwedAckPeer::Agent(sender_id),
            true,
        )
        .await;
        assert!(owed_to(recipient, sender_id).is_empty());

        // Publications are ordered, so this fence would come second if the
        // wake had published the ACK.
        let fence = [0xB1; 16];
        recipient
            .state
            .contacts
            .write()
            .await
            .set_trust(&sender_id, x0x::contacts::TrustLevel::Known);
        super::super::owed_late_acks::record_and_publish(
            &recipient.state,
            owed_ack(sender_id, sender.state.agent.machine_id(), fence),
        )
        .await;
        let first = tokio::time::timeout(Duration::from_secs(20), published.recv())
            .await
            .expect("fence publication")
            .expect("subscription open");
        assert_eq!(acked_request_id(&first.payload), fence);
        pair.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_without_a_history_commit_needs_a_live_subscriber() {
        let recipient =
            WireDaemonRig::spawn_recording(x0x::history::policy::DmRecording::Ephemeral).await;
        let pair = WirePair::connect(WireDaemonRig::spawn().await, recipient).await;
        let (sender, recipient) = (&pair.sender, &pair.recipient);
        let mut events = sender.state.broadcast_tx.subscribe();

        send_queued_for_approval(sender, recipient, b"nobody-listens", "ephemeral-1").await;
        accept_only_queued(recipient).await;
        assert!(!recipient.state.dm_requests.has_owed_late_acks());
        assert_eq!(
            receipt_status(sender, recipient, "ephemeral-1").await,
            "pending"
        );

        let mut live = recipient.state.agent.subscribe_direct();
        send_queued_for_approval(sender, recipient, b"live-only", "ephemeral-2").await;
        accept_only_queued(recipient).await;
        let message = tokio::time::timeout(Duration::from_secs(10), live.recv())
            .await
            .expect("released to the live subscriber")
            .expect("subscription open");
        assert_eq!(message.payload, b"live-only");
        assert_eq!(message.msg_id(), None);
        let event = next_delivered_event(&mut events).await;
        assert_eq!(event["logical_id"], "ephemeral-2");
        pair.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_settles_pending_approval_behind_a_timed_out_resend() {
        let pair = WirePair::spawn().await;
        let (sender, recipient) = (&pair.sender, &pair.recipient);
        let mut events = sender.state.broadcast_tx.subscribe();
        let request_id =
            send_queued_for_approval(sender, recipient, b"resent-dm", "resend-1").await;
        let acks = sender.state.agent.dm_inflight_acks();
        let _resend = acks.register_for_protocol(
            request_id,
            x0x::dm::DM_PROTOCOL_DURABLE_ACK,
            recipient.state.agent.agent_id(),
            Some(recipient.state.agent.machine_id()),
        );
        acks.abandon(&request_id);

        accept_only_queued(recipient).await;
        let event = next_delivered_event(&mut events).await;
        assert_eq!(event["logical_id"], "resend-1");
        assert_eq!(event["status"], "delivered_late");
        assert!(!sender
            .state
            .direct_send_outbox
            .is_pending_approval(&request_id));
        pair.shutdown().await;
    }

    #[tokio::test]
    async fn unrecorded_pending_approval_reads_ack_unknown_in_history() {
        let mut rig = WireDaemonRig::spawn().await;
        let peer = x0x::identity::AgentId([0x55; 32]);
        let request_id = [0x56; 16];
        rig.state
            .agent
            .record_requeued_dm(&peer, b"held", request_id)
            .await
            .expect("history row");
        record_pending_approval(&rig.state, request_id, "unrecorded-1", peer, [0x57; 32]).await;
        assert!(!rig
            .state
            .direct_send_outbox
            .is_pending_approval(&request_id));
        wait_sender_history(&rig, x0x::history::DmDeliveryState::AckUnknown).await;
        rig.shutdown().await;
    }

    #[tokio::test]
    async fn late_ack_that_beats_the_pending_approval_record_still_settles_it() {
        let mut rig = WireDaemonRig::spawn().await;
        let mut events = rig.state.broadcast_tx.subscribe();
        let peer = x0x::identity::AgentId([0x51; 32]);
        let machine = x0x::identity::MachineId([0x52; 32]);
        let request_id = [0x53; 16];
        let acks = rig.state.agent.dm_inflight_acks();
        let _waiter = acks.register_for_protocol(
            request_id,
            x0x::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            Some(machine),
        );
        for outcome in [
            x0x::dm::DmAckOutcome::RejectedByPolicy {
                reason: x0x::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            },
            x0x::dm::DmAckOutcome::Accepted,
        ] {
            acks.resolve_for_protocol(
                &request_id,
                x0x::dm::DM_PROTOCOL_DURABLE_ACK,
                peer,
                machine,
                outcome,
            );
        }
        record_pending_approval(&rig.state, request_id, "raced-1", peer, [0x54; 32]).await;
        let event = next_delivered_event(&mut events).await;
        assert_eq!(event["logical_id"], "raced-1");
        assert_eq!(event["status"], "delivered_late");
        rig.shutdown().await;
    }

    /// #2658: only "no direct connection" probe errors are reclassified.
    #[test]
    fn issue2658_only_no_direct_connection_probe_errors_are_reclassified() {
        let peer = ant_quic::PeerId([7; 32]);
        assert!(super::probe_error_means_no_direct_connection(
            &ant_quic::NodeError::Endpoint(ant_quic::EndpointError::PeerNotFound(peer))
        ));
        assert!(super::probe_error_means_no_direct_connection(
            &ant_quic::NodeError::Endpoint(ant_quic::EndpointError::NotSupported)
        ));
        assert!(!super::probe_error_means_no_direct_connection(
            &ant_quic::NodeError::Endpoint(ant_quic::EndpointError::ProbeTimeout)
        ));
        assert!(!super::probe_error_means_no_direct_connection(
            &ant_quic::NodeError::Endpoint(ant_quic::EndpointError::ProbeOverBudget)
        ));
    }

    /// #2658: a gossip-only peer whose durable send was acked gets the durable
    /// ACK counted as liveness, with the send-to-ACK RTT.
    #[test]
    fn issue2658_durable_ack_counts_as_liveness_without_direct_connection() {
        let v = super::require_ack_without_direct_connection(
            Some(std::time::Duration::from_millis(412)),
            "gossip_inbox",
        );
        assert_eq!(v["ok"], serde_json::json!(true));
        assert_eq!(v["rtt_ms"], serde_json::json!(412));
        assert_eq!(v["source"], serde_json::json!("durable_ack"));
        assert_eq!(v["path"], serde_json::json!("gossip_inbox"));
        assert!(v.get("error").is_none());
    }

    /// #2658: without a durable ACK, the answer is a machine-readable
    /// `no_direct_connection` rather than `probe failed: ... Peer not found`.
    #[test]
    fn issue2658_non_durable_send_reports_no_direct_connection() {
        let v = super::require_ack_without_direct_connection(None, "gossip_inbox");
        assert_eq!(v["ok"], serde_json::json!(false));
        assert_eq!(v["error"], serde_json::json!("no_direct_connection"));
        assert_eq!(v["path"], serde_json::json!("gossip_inbox"));
        assert!(v.get("rtt_ms").is_none());
    }
    /// #2659: a probe answered from recent activity (Duration::ZERO) must not
    /// be reported as a 0 ms round trip.
    #[test]
    fn issue2659_recent_activity_probe_reports_null_rtt() {
        let v = super::require_ack_probe_success(std::time::Duration::ZERO);
        assert_eq!(v["ok"], serde_json::json!(true));
        assert!(v["rtt_ms"].is_null());
        assert_eq!(v["source"], serde_json::json!("recent_activity"));
    }

    /// #2659: a measured probe RTT is still reported as a number.
    #[test]
    fn issue2659_measured_probe_reports_rtt() {
        let v = super::require_ack_probe_success(std::time::Duration::from_millis(37));
        assert_eq!(v["ok"], serde_json::json!(true));
        assert_eq!(v["rtt_ms"], serde_json::json!(37));
        assert_eq!(v["source"], serde_json::json!("probe"));
    }
}
