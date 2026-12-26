//! Contact requests ("knocks", [`crate::connect_requests`]): send one, list the
//! open ones, and accept or dismiss a received one.
//!
//! Every change needs the durable owner token. Accepting decides who may send
//! direct messages to the owner, and sending one gives the owner's signed card
//! away.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use super::super::rider_auth::ActorContext;
use super::super::state::AppState;
use super::super::{api_error, bad_request, parse_agent_id_hex};
use super::contacts::{not_durable_owner, sync_contact_relationship};
use super::direct::{dm_error_body, dm_error_status_code, release_queued_dms_for_dm_allow};
use super::identity::{build_base_card, finish_signed_card};
use crate::connect_requests::{
    sanitize_note, AcceptError, ConnectError, ConnectRequestError, ConnectRequestQueue,
    OutboundError, OutboundKnock, PendingConnectRequest,
};
use crate::identity::{AgentId, UserId};

/// Request body for `POST /contact-requests`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct SendContactRequestBody {
    /// Agent to send the request to (64 hex chars).
    agent_id: String,
    /// Owner that the agent must have, or it drops the request (64 hex chars).
    #[serde(default)]
    to_user_id: Option<String>,
    /// Plain-text introduction, at most 280 characters.
    #[serde(default)]
    note: Option<String>,
    /// This agent's own signed card as a compact v3 link. The daemon makes one
    /// when it is omitted.
    #[serde(default)]
    card_link: Option<String>,
}

/// Request body for `POST /contact-requests/:agent_id/accept`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct AcceptContactRequestBody {
    /// The request that the user approved (64 hex chars). A newer one from the
    /// same agent is not accepted in its place.
    request_id: String,
}

type Refusal = (StatusCode, Json<serde_json::Value>);

fn hex32(field: &str, value: &str) -> Result<[u8; 32], Refusal> {
    parse_agent_id_hex(value)
        .map(|id| id.0)
        .map_err(|error| bad_request(format!("{field}: {error}")))
}

fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, Refusal> {
    body.map(|Json(body)| body).map_err(|rejection| {
        let status = match rejection.status() {
            StatusCode::PAYLOAD_TOO_LARGE => StatusCode::PAYLOAD_TOO_LARGE,
            _ => StatusCode::BAD_REQUEST,
        };
        api_error(status, rejection.body_text())
    })
}

fn unix_now() -> u64 {
    crate::dm::now_unix_ms() / 1_000
}

/// The response for a failed operation on the requests exchanged with `agent`.
async fn failure(state: &AppState, agent: &AgentId, error: ConnectError) -> Refusal {
    let revoked = matches!(error, ConnectError::Blocked) && is_revoked(state, agent).await;
    let status = match &error {
        ConnectError::UnsupportedByPeer(cause) => {
            let (status, reason) = dm_error_status_code(cause);
            let body = serde_json::json!({
                "ok": false,
                "error": "unsupported_by_peer",
                "reason": reason,
                "detail": cause.to_string(),
            });
            return (status, Json(body));
        }
        ConnectError::Send(cause) => {
            let (status, kind) = dm_error_status_code(cause);
            return (status, Json(dm_error_body(kind, cause)));
        }
        ConnectError::Accept(AcceptError::RequestIdMismatch { pending_request_id }) => {
            let body = serde_json::json!({
                "ok": false,
                "error": error.to_string(),
                "pending_request_id": hex::encode(pending_request_id),
            });
            return (StatusCode::CONFLICT, Json(body));
        }
        ConnectError::Blocked if revoked => StatusCode::FORBIDDEN,
        ConnectError::NotInstalled
        | ConnectError::QueueUnavailable
        | ConnectError::OwnerUnknown => StatusCode::SERVICE_UNAVAILABLE,
        ConnectError::ToSelf => StatusCode::BAD_REQUEST,
        ConnectError::SenderMismatch | ConnectError::InvalidOwner => StatusCode::FORBIDDEN,
        ConnectError::Accept(AcceptError::NotPending) => StatusCode::NOT_FOUND,
        ConnectError::Outbound(OutboundError::Full) => StatusCode::TOO_MANY_REQUESTS,
        ConnectError::Blocked
        | ConnectError::MayNotSign
        | ConnectError::Outbound(
            OutboundError::NoMatch | OutboundError::AlreadyConsumed | OutboundError::Duplicate,
        ) => StatusCode::CONFLICT,
        ConnectError::Invalid(ConnectRequestError::Oversized) => StatusCode::PAYLOAD_TOO_LARGE,
        ConnectError::Invalid(
            ConnectRequestError::InvalidSignature | ConnectRequestError::Malformed,
        ) => StatusCode::INTERNAL_SERVER_ERROR,
        ConnectError::Invalid(_) => StatusCode::BAD_REQUEST,
        ConnectError::Accept(AcceptError::Store(_))
        | ConnectError::Outbound(OutboundError::Store(_))
        | ConnectError::Store(_)
        | ConnectError::Contacts(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    api_error(status, error.to_string())
}

async fn is_revoked(state: &AppState, agent: &AgentId) -> bool {
    let revocations = state.agent.revocation_set();
    if revocations.read().await.is_agent_revoked(agent) {
        return true;
    }
    state.contacts.read().await.is_revoked(agent)
}

fn pending_json(pending: &PendingConnectRequest) -> serde_json::Value {
    let request = &pending.request;
    serde_json::json!({
        "agent_id": hex::encode(request.from_agent_id),
        "request_id": hex::encode(request.request_id),
        "owner_verified": pending.verified_owner.is_some(),
        "owner_user_id": pending.verified_owner.map(|owner| hex::encode(owner.0)),
        // The sender chose this name. Nothing checks it.
        "display_name": sanitize_note(&pending.card.display_name),
        "note": request.note,
        "to_user_id": request.to_user_id.map(hex::encode),
        "card_link": request.card_link,
        "created_at": request.created_at,
        "expires_at": request.expires_at,
    })
}

fn outbound_json(knock: &OutboundKnock) -> serde_json::Value {
    serde_json::json!({
        "agent_id": hex::encode(knock.to_agent_id.0),
        "request_id": hex::encode(knock.request_id),
        "to_user_id": knock.to_user_id.map(|owner| hex::encode(owner.0)),
        "created_at": knock.created_at,
        "reply_until": knock.reply_until,
    })
}

async fn listing(
    state: &AppState,
    actor: &ActorContext,
    rows: impl FnOnce(&mut ConnectRequestQueue) -> Vec<serde_json::Value> + Send + 'static,
) -> Response {
    if matches!(actor, ActorContext::Rider { .. }) {
        return api_error(
            StatusCode::FORBIDDEN,
            "riders may not access contact requests",
        )
        .into_response();
    }
    let listed = match state.agent.connect_requests() {
        Ok(service) => service.with_queue(rows).await,
        Err(error) => Err(error),
    };
    match listed {
        Ok(requests) => Json(serde_json::json!({
            "ok": true,
            "count": requests.len(),
            "requests": requests,
        }))
        .into_response(),
        Err(error) => failure(state, &state.agent.agent_id(), error)
            .await
            .into_response(),
    }
}

/// `GET /contact-requests` — the received requests that wait for a decision,
/// newest first (owner only).
pub(in crate::server) async fn contact_requests_list(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
) -> Response {
    listing(&state, &actor, |queue| {
        let mut pending = queue.list(unix_now());
        pending.sort_by_key(|p| std::cmp::Reverse(p.request.created_at));
        pending.into_iter().map(pending_json).collect()
    })
    .await
}

/// `GET /contact-requests/outbound` — the requests this daemon sent that an
/// accept can still answer, newest first (owner only). A dismissed or dropped
/// one is listed too, because its recipient never says so.
pub(in crate::server) async fn contact_requests_outbound(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
) -> Response {
    listing(&state, &actor, |queue| {
        let mut open = queue.outbound(unix_now());
        open.retain(|knock| knock.consumed_at.is_none());
        open.sort_by_key(|knock| std::cmp::Reverse(knock.created_at));
        open.into_iter().map(outbound_json).collect()
    })
    .await
}

/// `POST /contact-requests` — send a contact request (durable owner token only).
/// `sent` means that it was handed to the mesh. The recipient never answers a
/// request that it does not accept.
pub(in crate::server) async fn contact_requests_send(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
    body: Result<Json<SendContactRequestBody>, JsonRejection>,
) -> Response {
    if let Some(refusal) = not_durable_owner(&actor) {
        return refusal;
    }
    match send(&state, body).await {
        Ok(sent) => sent.into_response(),
        Err(refusal) => refusal.into_response(),
    }
}

async fn send(
    state: &Arc<AppState>,
    body: Result<Json<SendContactRequestBody>, JsonRejection>,
) -> Result<Json<serde_json::Value>, Refusal> {
    let body = json_body(body)?;
    let to = AgentId(hex32("agent_id", &body.agent_id)?);
    let to_user = match &body.to_user_id {
        Some(owner) => Some(UserId(hex32("to_user_id", owner)?)),
        None => None,
    };
    let card_link = match body.card_link {
        Some(link) => link,
        None => {
            let mut card = build_base_card(state, None, false, false).await;
            finish_signed_card(state, &mut card, false, true)
                .await
                .map_err(|error| api_error(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
        }
    };
    let sent = state
        .agent
        .send_connect_request(to, to_user, card_link, body.note.as_deref())
        .await;
    match sent {
        Ok(request_id) => Ok(Json(serde_json::json!({
            "ok": true,
            "status": "sent",
            "agent_id": hex::encode(to.0),
            "request_id": hex::encode(request_id),
        }))),
        Err(error) => Err(failure(state, &to, error).await),
    }
}

/// `POST /contact-requests/:agent_id/accept` — accept the pending request
/// `request_id` of an agent (durable owner token only). The agent becomes at most
/// a `Known` contact whose direct messages are allowed, and gets this daemon's
/// signed card back.
pub(in crate::server) async fn contact_requests_accept(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
    Path(agent_id): Path<String>,
    body: Result<Json<AcceptContactRequestBody>, JsonRejection>,
) -> Response {
    if let Some(refusal) = not_durable_owner(&actor) {
        return refusal;
    }
    let parsed = hex32("agent_id", &agent_id).and_then(|sender| {
        let body = json_body(body)?;
        Ok((AgentId(sender), hex32("request_id", &body.request_id)?))
    });
    let (sender, request_id) = match parsed {
        Ok(parsed) => parsed,
        Err(refusal) => return refusal.into_response(),
    };
    // Its own task: a client that disconnects must not stop an accept between
    // the contact change and the release of the queued messages.
    match tokio::spawn(accept(state, sender, request_id)).await {
        Ok(response) => response,
        Err(error) => {
            api_error(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response()
        }
    }
}

async fn accept(state: Arc<AppState>, sender: AgentId, request_id: [u8; 32]) -> Response {
    let accepted = match state.agent.accept_connect_request(sender, request_id).await {
        Ok(accepted) => accepted,
        Err(error) => return failure(&state, &sender, error).await.into_response(),
    };
    sync_contact_relationship(&state, sender).await;
    let released = release_queued_dms_for_dm_allow(&state, sender).await;
    let mut body = serde_json::json!({
        "ok": true,
        "agent_id": hex::encode(sender.0),
        "request_id": hex::encode(request_id),
        "owner_user_id": accepted.verified_owner.map(|owner| hex::encode(owner.0)),
    });
    if released > 0 {
        body["released_queued_dms"] = serde_json::json!(released);
    }
    Json(body).into_response()
}

/// `DELETE /contact-requests/:agent_id` — dismiss the pending request of an agent
/// (durable owner token only). The agent is not told, and more requests from it,
/// or from its verified owner, are dropped for 30 days.
pub(in crate::server) async fn contact_requests_dismiss(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
    Path(agent_id): Path<String>,
) -> Response {
    if let Some(refusal) = not_durable_owner(&actor) {
        return refusal;
    }
    let sender = match hex32("agent_id", &agent_id) {
        Ok(id) => AgentId(id),
        Err(refusal) => return refusal.into_response(),
    };
    match state.agent.reject_connect_request(sender).await {
        Ok(()) => Json(serde_json::json!({
            "ok": true,
            "agent_id": hex::encode(sender.0),
        }))
        .into_response(),
        Err(error) => failure(&state, &sender, error).await.into_response(),
    }
}

#[cfg(test)]
mod tests;
