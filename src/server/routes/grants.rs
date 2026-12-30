//! Route handlers for ADR-0070 §2 share grants (`category: "grants"` in
//! `src/api/mod.rs`): issue, list and revoke grants this install's owner
//! signed, and list grants this install received.
//!
//! Every route is owner/durable-token only. `auth_middleware` refuses
//! session bearers and riders before any extractor runs
//! (`requires_durable_owner`); the handlers re-check as defense in depth.

use super::super::api_error;
use super::super::rider_auth::ActorContext;
use super::super::sse::emit_broadcast;
use super::super::state::AppState;
use crate as x0x;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::sync::Arc;
use x0x::identity::{AgentId, UserId};
use x0x::share_grant::{
    GrantDelivery, GrantRole, Grantee, RefusedGrantDelivery, ShareCap, ShareGrant, ShareGrantError,
    MAX_SHARE_GRANT_LIFETIME_SECS,
};

const GRANT_ISSUED_EVENT: &str = "grant.issued";
const GRANT_RENEWED_EVENT: &str = "grant.renewed";
const GRANT_RECEIVED_EVENT: &str = "grant.received";
const GRANT_REVOKED_EVENT: &str = "grant.revoked";
const GRANT_REFUSED_EVENT: &str = "grant.refused";

fn role_name(role: GrantRole) -> &'static str {
    match role {
        GrantRole::Issued => "issued",
        GrantRole::Received => "received",
    }
}

/// The `GET /grants` object of a grant that was just stored.
fn stored_grant_view(state: &AppState, grant: &ShareGrant) -> serde_json::Value {
    let now = unix_now_secs();
    match state.agent.share_grant_store() {
        Some(store) => store.grant_view(grant, now, false),
        None => grant.to_view(now, false),
    }
}

/// `grant.refused`: a recipient refused a grant this owner issued for good,
/// in the first delivery or in a later one from the redelivery outbox.
pub(in crate::server) fn emit_grant_refused(state: &AppState, refused: &RefusedGrantDelivery) {
    emit_broadcast(
        state,
        GRANT_REFUSED_EVENT,
        serde_json::json!({
            "grant_id": hex::encode(refused.grant_id),
            "recipient": hex::encode(refused.recipient.as_bytes()),
            "reason": refused.refusal,
        }),
    );
}

/// `grant.received`: a peer delivered a grant and this install stored it.
/// `role` is `issued` when the local owner signed it on another install.
pub(in crate::server) fn emit_grant_received(
    state: &AppState,
    grant: &ShareGrant,
    sender: &AgentId,
) {
    let role = state
        .agent
        .share_grant_store()
        .and_then(|store| store.classify(grant));
    let mut data = stored_grant_view(state, grant);
    data["role"] = serde_json::json!(role.map(role_name));
    data["sender"] = serde_json::json!(hex::encode(sender.as_bytes()));
    emit_broadcast(state, GRANT_RECEIVED_EVENT, data);
}

/// `grant.revoked`, only for a grant this install issued or received.
/// Gossip also carries revocations of grants between other parties.
pub(in crate::server) fn emit_grant_revoked(
    state: &AppState,
    grant: &x0x::revocation::ShareGrantRevocation,
    revoked_at: u64,
) {
    let role =
        if state.agent.user_id() == Some(grant.owner) {
            GrantRole::Issued
        } else if state.agent.share_grant_store().is_some_and(|store| {
            store.matches_received_for_revocation(&grant.grant_id, &grant.owner)
        }) {
            GrantRole::Received
        } else {
            return;
        };
    emit_broadcast(
        state,
        GRANT_REVOKED_EVENT,
        serde_json::json!({
            "grant_id": hex::encode(grant.grant_id),
            "owner": hex::encode(grant.owner.as_bytes()),
            "role": role_name(role),
            "revoked_at": revoked_at,
        }),
    );
}

const DURABLE_REQUIRED: &str =
    "share-grant management requires the durable API token (not a session or rider token)";

fn forbidden() -> Response {
    api_error(StatusCode::FORBIDDEN, DURABLE_REQUIRED).into_response()
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_id32(field: &str, raw: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(raw).map_err(|e| format!("{field}: invalid hex: {e}"))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("{field}: expected 32 bytes (64 hex chars)"))
}

fn bad_request(msg: String) -> Response {
    api_error(StatusCode::BAD_REQUEST, msg).into_response()
}

/// Parse a list of 64-hex agent ids; the error names `field` and the
/// first bad id.
fn parse_agent_ids(field: &str, raw: &[String]) -> Result<Vec<AgentId>, String> {
    raw.iter()
        .map(|id| parse_id32(field, id).map(AgentId))
        .collect()
}

/// The `409` answer when this install has no owner key to sign grants
/// with; `None` when it has one.
fn missing_owner_key(state: &AppState) -> Option<Response> {
    state.agent.identity().user_keypair().is_none().then(|| {
        api_error(
            StatusCode::CONFLICT,
            "share grants need an owner identity (user key) on this install",
        )
        .into_response()
    })
}

fn grant_error(err: &ShareGrantError) -> Response {
    let status = match err {
        ShareGrantError::Invalid(_)
        | ShareGrantError::BadSignature(_)
        | ShareGrantError::Malformed(_)
        | ShareGrantError::Expired => StatusCode::BAD_REQUEST,
        ShareGrantError::NotForUs | ShareGrantError::Conflict => StatusCode::CONFLICT,
        ShareGrantError::Store(_) => StatusCode::SERVICE_UNAVAILABLE,
    };
    api_error(status, err.to_string()).into_response()
}

/// `POST /grants` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct GrantIssueRequest {
    /// Grantee user id (hex). Exactly one of `grantee_user` /
    /// `grantee_agent`.
    #[serde(default)]
    grantee_user: Option<String>,
    /// Grantee agent id (hex), for a grantee with no user identity.
    #[serde(default)]
    grantee_agent: Option<String>,
    /// This owner's agents to share (hex, non-empty unless `all_own_agents` is true).
    /// When combined with `all_own_agents: true`, these explicit owner-certified
    /// agents (such as local harness `sub_agent_id`s) are unioned with the
    /// resolved own daemons.
    #[serde(default)]
    agents: Vec<String>,
    /// Automatically include this daemon plus every non-revoked own daemon
    /// with a cached owner certificate (excluding riders). May be combined with
    /// explicit `agents` to include specific harness sub-agents.
    #[serde(default)]
    all_own_agents: bool,
    /// Capabilities: `"dm"`, `"exec"`, `"group_invite"`, `"call"`,
    /// `{"connect":{"ports":[22]}}`,
    /// `{"data":{"group":"<stable id>","store":"scratch","access":"ro"|"rw"}}`.
    caps: Vec<ShareCap>,
    /// Unix seconds the grant starts (default: now).
    #[serde(default)]
    not_before: Option<u64>,
    /// Unix seconds the grant ends. Exactly one of `expiry` / `ttl_secs`.
    #[serde(default)]
    expiry: Option<u64>,
    /// Lifetime from `not_before`, in seconds.
    #[serde(default)]
    ttl_secs: Option<u64>,
    /// Extra agents (hex) to deliver the grant to, beyond the grantee's
    /// known agents and the shared agents' daemons.
    #[serde(default)]
    deliver_to: Vec<String>,
    /// ADR 0079: carry the owner's name and the shared machines' names to
    /// capable grantees in the v2 envelope (default). `false` (the CLI's
    /// `--no-names`) withholds both and sends every recipient the plain v1
    /// grant.
    #[serde(default = "default_include_names")]
    include_names: bool,
    /// The grant id (hex) this grant renews: one this install issued to the
    /// same grantee and has not revoked. Information only; the named grant
    /// stays valid to its own expiry.
    #[serde(default)]
    supersedes: Option<String>,
}

fn default_include_names() -> bool {
    true
}

/// GET /grants — grants this install's owner issued, with status.
pub(in crate::server) async fn grants_list(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
) -> Response {
    if !actor.is_durable_owner() {
        return forbidden();
    }
    list_role(&state, GrantRole::Issued).await
}

/// GET /grants/received — grants naming this install as grantee.
pub(in crate::server) async fn grants_received(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
) -> Response {
    if !actor.is_durable_owner() {
        return forbidden();
    }
    list_role(&state, GrantRole::Received).await
}

async fn list_role(state: &AppState, role: GrantRole) -> Response {
    let Some(store) = state.agent.share_grant_store() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "share-grant store not installed",
        )
        .into_response();
    };
    let now = unix_now_secs();
    let mut views = Vec::new();
    for grant in store.grants(role) {
        let revoked = state.agent.is_share_grant_revoked(&grant).await;
        views.push(store.grant_view(&grant, now, revoked));
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "grants": views,
            "store_error": store.load_error(),
            "outbox_error": state
                .agent
                .share_grant_outbox()
                .and_then(|outbox| outbox.load_error().map(str::to_string)),
        })),
    )
        .into_response()
}

/// POST /grants — sign a grant with the owner key, store it, and deliver it
/// by durable DM to the grantee's known agents and to each shared agent's
/// daemon. `delivery` reports each recipient (delivered = its durable ACK
/// arrived). A failed delivery does not undo the grant; a shared agent's
/// daemon that did not receive it simply grants nothing (fail closed).
/// `409` with the refusal code when a recipient refuses the grant for good.
pub(in crate::server) async fn grants_issue(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
    Json(req): Json<GrantIssueRequest>,
) -> Response {
    if !actor.is_durable_owner() {
        return forbidden();
    }
    if let Some(resp) = missing_owner_key(&state) {
        return resp;
    }
    let grantee = match (&req.grantee_user, &req.grantee_agent) {
        (Some(user), None) => match parse_id32("grantee_user", user) {
            Ok(id) => Grantee::User(UserId(id)),
            Err(msg) => return bad_request(msg),
        },
        (None, Some(agent)) => match parse_id32("grantee_agent", agent) {
            Ok(id) => Grantee::Agent(AgentId(id)),
            Err(msg) => return bad_request(msg),
        },
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "set exactly one of grantee_user / grantee_agent",
            )
            .into_response()
        }
    };
    if !req.all_own_agents && req.agents.is_empty() {
        return bad_request("agents must be non-empty unless all_own_agents is true".to_string());
    }
    let explicit_agents = match parse_agent_ids("agents", &req.agents) {
        Ok(ids) => ids,
        Err(msg) => return bad_request(msg),
    };
    {
        let revoked_arc = state.agent.revocation_set();
        let revoked = revoked_arc.read().await;
        if revoked.revocation_resync_required() {
            return bad_request(
                "cannot issue share grant while revocation resync is required".to_string(),
            );
        }
        for id in &explicit_agents {
            if revoked.is_agent_revoked(id) {
                return bad_request(format!("agent {} is revoked", hex::encode(id.as_bytes())));
            }
        }
    }
    let (agents, skipped_agents) = if req.all_own_agents {
        match state.agent.resolve_own_grant_agents().await {
            Ok(mut resolved) => {
                if !explicit_agents.is_empty() {
                    let mut merged: std::collections::BTreeSet<[u8; 32]> =
                        resolved.agents.into_iter().map(|a| a.0).collect();
                    let explicit_hex: std::collections::HashSet<String> = explicit_agents
                        .iter()
                        .map(|a| hex::encode(a.as_bytes()))
                        .collect();
                    for id in explicit_agents {
                        merged.insert(id.0);
                    }
                    resolved.agents = merged.into_iter().map(AgentId).collect();
                    resolved
                        .skipped
                        .retain(|entry| !explicit_hex.contains(&entry.agent_id));
                }
                (resolved.agents, Some(resolved.skipped))
            }
            Err(err) => return grant_error(&err),
        }
    } else {
        (explicit_agents, None)
    };
    let deliver_to = match parse_agent_ids("deliver_to", &req.deliver_to) {
        Ok(ids) => ids,
        Err(msg) => return bad_request(msg),
    };
    let supersedes = match req
        .supersedes
        .as_deref()
        .map(|id| parse_id32("supersedes", id))
        .transpose()
    {
        Ok(id) => id,
        Err(msg) => return bad_request(msg),
    };
    let not_before = req.not_before.unwrap_or_else(unix_now_secs);
    let expiry = match (req.expiry, req.ttl_secs) {
        (Some(expiry), None) => expiry,
        (None, Some(ttl)) => not_before.saturating_add(ttl),
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "set exactly one of expiry / ttl_secs (grants must expire)",
            )
            .into_response()
        }
    };
    let grant = match state
        .agent
        .issue_share_grant_superseding(grantee, agents, req.caps, not_before, expiry, supersedes)
        .await
    {
        Ok(grant) => grant,
        Err(err) => return grant_error(&err),
    };
    let released_count = super::direct::release_queued_dms_for_grant(&state, &actor, &grant).await;
    deliver_new_grant(
        &state,
        grant,
        &deliver_to,
        req.include_names,
        None,
        skipped_agents,
        released_count,
    )
    .await
}

fn queued_capability_delivery_hint(
    delivery: &[x0x::share_grant::GrantDelivery],
) -> Option<&'static str> {
    let held_for_advert = delivery.iter().any(|d| {
        d.queued
            && d.error.as_deref().is_some_and(|e| {
                e.starts_with("recipient_capability_pending: share_grant")
                    || e.starts_with("recipient_capability_unavailable: share_grant")
            })
    });
    held_for_advert.then_some(
        "The grant is active locally and queued for automatic delivery; the peer's signed capability advert (share_grant_v1) has not arrived yet, so x0xd will deliver it automatically once the peer is online and its advert arrives (no need to re-run grant).",
    )
}

/// Deliver a newly signed and stored grant (issue or renewal) and build the
/// response. `renews` names the grant a renewal replaces.
async fn deliver_new_grant(
    state: &AppState,
    grant: ShareGrant,
    deliver_to: &[AgentId],
    include_names: bool,
    renews: Option<[u8; 32]>,
    skipped_agents: Option<Vec<x0x::share_grant::SkippedOwnAgent>>,
    released_count: usize,
) -> Response {
    let mut event = stored_grant_view(state, &grant);
    let event_type = match renews {
        Some(old) => {
            event["renews"] = serde_json::json!(hex::encode(old));
            GRANT_RENEWED_EVENT
        }
        None => GRANT_ISSUED_EVENT,
    };
    emit_broadcast(state, event_type, event);

    let recipients = state
        .agent
        .share_grant_recipients_classified(&grant, deliver_to)
        .await;
    // ADR 0079: build and sign the names section once; recipients whose
    // verified advert sets bit 14 (and only grantee-side ones) get the v2
    // envelope, everyone else the unchanged v1 payload.
    let envelope = if include_names {
        let (owner_name, own_machine_name) = {
            let profile = state.profile.read().await;
            (profile.human_name.clone(), profile.machine_name.clone())
        };
        let devices = state.owner_sync.as_ref().map(|s| &**s.store());
        match state
            .agent
            .grant_names_for(devices, owner_name, own_machine_name, &grant)
            .await
        {
            None => None,
            Some(names) => match state.agent.sign_grant_names(grant.clone(), names) {
                Ok(envelope) => Some(envelope),
                Err(err) => {
                    // Names are a default, not the grant: deliver v1 and say so.
                    tracing::warn!("grant names not signed; delivering v1 only: {err}");
                    None
                }
            },
        }
    } else {
        None
    };
    let delivery = state
        .agent
        .deliver_share_grant_with_names(&grant, &recipients, envelope.as_ref())
        .await;
    let user_identity_consented = state.agent.user_identity_consented();
    let mut body = serde_json::json!({
        "ok": true,
        "grant": stored_grant_view(state, &grant),
        "delivery": delivery,
        "user_identity_consented": user_identity_consented,
    });
    if matches!(grant.grantee, Grantee::User(_)) && !user_identity_consented {
        body["warning"] = serde_json::json!(
            "user identity is not announced on this daemon; run `x0x announce --include-user --consent` (or POST /announce with include_user_identity=true, human_consent=true) on each of your daemons so peer daemons can verify your certificate"
        );
    }
    if let Some(hint) = queued_capability_delivery_hint(&delivery) {
        body["delivery_hint"] = serde_json::json!(hint);
    }
    if let Some(skipped) = skipped_agents {
        body["skipped_agents"] = serde_json::json!(skipped);
    }
    if let Some(old) = renews {
        body["renews"] = serde_json::json!(hex::encode(old));
    }
    if released_count > 0 {
        body["released_count"] = serde_json::json!(released_count);
    }
    let status = report_refusals(state, &grant, &delivery, &mut body);
    (status, Json(body)).into_response()
}

/// Emit `grant.refused` for each recipient that refused the grant, and turn
/// the response into the `409` that names the refusal. The body keeps `grant`
/// and `delivery`: the grant is still issued, and other recipients may hold
/// it, so the owner needs its id to revoke it.
fn report_refusals(
    state: &AppState,
    grant: &ShareGrant,
    delivery: &[GrantDelivery],
    body: &mut serde_json::Value,
) -> StatusCode {
    let mut first = None;
    for entry in delivery {
        let Some(refusal) = &entry.refused else {
            continue;
        };
        if let Ok(recipient) = parse_id32("agent", &entry.agent) {
            emit_grant_refused(
                state,
                &RefusedGrantDelivery {
                    grant_id: grant.grant_id,
                    recipient: AgentId(recipient),
                    refusal: refusal.clone(),
                },
            );
        }
        first.get_or_insert((refusal, &entry.agent));
    }
    let Some((refusal, agent)) = first else {
        return StatusCode::OK;
    };
    body["ok"] = serde_json::json!(false);
    body["error"] = serde_json::json!(refusal);
    body["detail"] = serde_json::json!(format!(
        "recipient {agent} refused grant {}; it is not retried there, but the grant is still \
         issued: revoke it if no recipient should hold it",
        grant.id_hex()
    ));
    StatusCode::CONFLICT
}

/// `POST /grants/:id/renew` body. Every field is optional; an empty body
/// takes every default.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct GrantRenewRequest {
    /// Lifetime of the renewal from now, in seconds (default and maximum:
    /// 90 days, [`MAX_SHARE_GRANT_LIFETIME_SECS`]).
    #[serde(default)]
    ttl_secs: Option<u64>,
    /// Extra agents (hex) to deliver the renewal to, as for `POST /grants`.
    #[serde(default)]
    deliver_to: Vec<String>,
    /// As for `POST /grants` (default `true`).
    #[serde(default = "default_include_names")]
    include_names: bool,
}

/// POST /grants/:id/renew — renew an issued grant (#1350): sign a new grant
/// with the same grantee, agents and capabilities, valid from now for
/// `ttl_secs` (default 90 days), store it and deliver it as `POST /grants`
/// does. The old grant is not changed and stays valid to its own expiry, so
/// a renewal delivered before then leaves no gap. `404` when this install
/// did not issue the grant; `400` when it is revoked or `ttl_secs` is out
/// of range.
pub(in crate::server) async fn grants_renew(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if !actor.is_durable_owner() {
        return forbidden();
    }
    // An empty body takes every default; a body that is not a valid
    // request is refused, never read as the defaults.
    let raw: &[u8] = if body.iter().all(u8::is_ascii_whitespace) {
        b"{}"
    } else {
        &body
    };
    let req = match serde_json::from_slice::<GrantRenewRequest>(raw) {
        Ok(req) => req,
        Err(e) => return bad_request(format!("invalid renew body: {e}")),
    };
    let grant_id = match parse_id32("id", &id) {
        Ok(id) => id,
        Err(msg) => return bad_request(msg),
    };
    if let Some(resp) = missing_owner_key(&state) {
        return resp;
    }
    let deliver_to = match parse_agent_ids("deliver_to", &req.deliver_to) {
        Ok(ids) => ids,
        Err(msg) => return bad_request(msg),
    };
    let ttl = req.ttl_secs.unwrap_or(MAX_SHARE_GRANT_LIFETIME_SECS);
    let grant = match state
        .agent
        .renew_share_grant(&grant_id, ttl, unix_now_secs())
        .await
    {
        Ok(grant) => grant,
        Err(ShareGrantError::NotForUs) => {
            return api_error(
                StatusCode::NOT_FOUND,
                "no grant with this id was issued by this install",
            )
            .into_response()
        }
        Err(err) => return grant_error(&err),
    };
    deliver_new_grant(
        &state,
        grant,
        &deliver_to,
        req.include_names,
        Some(grant_id),
        None,
        0,
    )
    .await
}

/// DELETE /grants/:id — revoke a grant with the owner key. Effective locally
/// at once; gossiped on `x0x.revocation.v3`. Answers success only once the
/// revocation and the removal of the grant's queued redeliveries (#926) are
/// durable; otherwise `503` (retry is idempotent, and only a successful
/// DELETE schedules pushes). `push` reports the best-effort direct
/// revocation pushes scheduled to capable recipients (#1003); the DELETE
/// does not wait for them, and gossip remains the backstop.
pub(in crate::server) async fn grants_revoke(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
    Path(id): Path<String>,
) -> Response {
    if !actor.is_durable_owner() {
        return forbidden();
    }
    let grant_id = match parse_id32("id", &id) {
        Ok(id) => id,
        Err(msg) => return bad_request(msg),
    };
    if state.agent.identity().user_keypair().is_none() {
        return api_error(
            StatusCode::CONFLICT,
            "revoking a grant needs the owner key on this install",
        )
        .into_response();
    }
    let known = state
        .agent
        .share_grant_store()
        .is_some_and(|store| store.issued(&grant_id).is_some());
    match x0x::share_grant::revoke_share_grant_pushing(&state.agent, grant_id, None).await {
        Ok((_record, push)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "grant_id": hex::encode(grant_id),
                "revoked": true,
                "known": known,
                "push": push,
            })),
        )
            .into_response(),
        Err(err) => grant_error(&err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::Request;
    use axum::routing::{delete, get};
    use tower::ServiceExt;

    const DURABLE: &str = "test-token";

    fn grants_router(state: Arc<AppState>, with_auth: bool) -> axum::Router {
        let router = axum::Router::new()
            .route("/grants", get(grants_list).post(grants_issue))
            .route("/grants/received", get(grants_received))
            .route("/grants/:id", delete(grants_revoke))
            .route("/grants/:id/renew", axum::routing::post(grants_renew));
        let router = if with_auth {
            router.layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                crate::server::auth::auth_middleware,
            ))
        } else {
            router
        };
        router.with_state(state)
    }

    async fn send(
        app: &axum::Router,
        req: Request<axum::body::Body>,
    ) -> anyhow::Result<(StatusCode, serde_json::Value)> {
        let resp = app.clone().oneshot(req).await?;
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await?;
        Ok((status, serde_json::from_slice(&bytes).unwrap_or_default()))
    }

    fn owner_req(
        method: &str,
        path: &str,
        body: &str,
    ) -> anyhow::Result<Request<axum::body::Body>> {
        Ok(Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .extension(ActorContext::Owner { durable: true })
            .body(axum::body::Body::from(body.to_string()))?)
    }

    fn issue_body() -> String {
        serde_json::json!({
            "grantee_user": "bb".repeat(32),
            "agents": ["aa".repeat(32)],
            "caps": ["dm", {"connect": {"ports": [22]}}],
            "ttl_secs": 3600,
        })
        .to_string()
    }

    /// WHY: every `/grants` route is wired and answers the ADR-0070 §2
    /// contract on an ownerless install: lists work (empty), issuing and
    /// revoking are refused (only an owner key can sign or revoke a grant),
    /// a malformed body or id is a client error, and a grant must expire.
    #[tokio::test]
    async fn grant_routes_wired() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        state.agent.install_share_grant_store(Arc::new(
            x0x::share_grant::ShareGrantStore::in_memory(state.agent.agent_id(), None),
        ));
        let app = grants_router(Arc::clone(&state), false);

        for path in ["/grants", "/grants/received"] {
            let (status, body) = send(&app, owner_req("GET", path, "")?).await?;
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            assert_eq!(body["grants"], serde_json::json!([]), "{path}: {body}");
        }
        let (status, body) = send(&app, owner_req("POST", "/grants", &issue_body())?).await?;
        assert_eq!(status, StatusCode::CONFLICT, "ownerless issue: {body}");
        let (status, _) = send(
            &app,
            owner_req("POST", "/grants", r#"{"agents":[],"caps":[],"bogus":1}"#)?,
        )
        .await?;
        assert!(status.is_client_error(), "unknown field must be rejected");
        let (status, body) = send(
            &app,
            owner_req("DELETE", &format!("/grants/{}", "cc".repeat(32)), "")?,
        )
        .await?;
        assert_eq!(status, StatusCode::CONFLICT, "ownerless revoke: {body}");
        let (status, _) = send(&app, owner_req("DELETE", "/grants/not-hex", "")?).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        Ok(())
    }

    /// WHY: grants decide who reaches the owner's agents; a session or rider
    /// token must never read, issue or revoke them.
    #[tokio::test]
    async fn grant_routes_refuse_session_and_rider_tokens() -> anyhow::Result<()> {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state().await?;
        let app = grants_router(Arc::clone(&state), true);
        let session = state.sessions.issue();
        let rider = {
            let mut store = state.rider_tokens.lock().await;
            let (token, _record) = store
                .issue(
                    "aa".repeat(32),
                    Vec::new(),
                    None,
                    60,
                    String::new(),
                    None,
                    None,
                    crate::server::rider_auth::unix_now_secs(),
                    Vec::new(),
                )
                .await
                .map_err(|e| anyhow::anyhow!("rider token issue: {e}"))?;
            token
        };
        let surfaces = [
            ("GET", "/grants".to_string(), String::new()),
            ("GET", "/grants/received".to_string(), String::new()),
            ("POST", "/grants".to_string(), issue_body()),
            (
                "DELETE",
                format!("/grants/{}", "cc".repeat(32)),
                String::new(),
            ),
            (
                "POST",
                format!("/grants/{}/renew", "cc".repeat(32)),
                String::new(),
            ),
        ];
        for (method, path, body) in &surfaces {
            for (who, bearer) in [("session", session.as_str()), ("rider", rider.as_str())] {
                let req = Request::builder()
                    .method(*method)
                    .uri(path.as_str())
                    .header("authorization", format!("Bearer {bearer}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body.clone()))?;
                let (status, json) = send(&app, req).await?;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{who} {method} {path}: {json}"
                );
            }
            let req = Request::builder()
                .method(*method)
                .uri(path.as_str())
                .header("authorization", format!("Bearer {DURABLE}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.clone()))?;
            let (status, json) = send(&app, req).await?;
            assert_ne!(
                status,
                StatusCode::FORBIDDEN,
                "durable {method} {path} must clear the gate: {json}"
            );
        }
        Ok(())
    }

    /// Advertise `bits` for `agent` as a verified capability advert, as the
    /// gossip advert service would ingest it.
    fn advertise(state: &AppState, agent: &x0x::identity::AgentId, bits: u64) {
        let mut caps = x0x::dm::DmCapabilities::v1_gossip_ready(vec![42; 1184]);
        caps.application_registry = x0x::dm::CapabilityRegistry { version: 1, bits };
        assert!(
            state.agent.capability_store.insert(
                *agent,
                x0x::identity::MachineId([0x5e; 32]),
                caps,
                x0x::dm_capability::now_unix_ms(),
            ),
            "the verified advert inserts"
        );
    }

    /// WHY (ADR 0079 §1, #1831 review): on an install WITH an owner, the
    /// default `POST /grants` (no `include_names`) signs the names and the
    /// delivery report says `v2` for a grantee whose verified advert sets
    /// bit 14, through the daemon's real capability gate. `include_names:
    /// false` sends v1. A grantee with no verified advert, and a
    /// `deliver_to` agent that is not the grantee, get v1.
    #[tokio::test]
    async fn grant_issue_sends_v2_only_to_a_bit_14_grantee_unless_names_are_withheld(
    ) -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let agent = Arc::new(
            crate::Agent::builder()
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key_path(dir.path().join("agent.key"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_user_key(crate::identity::UserKeypair::from_seed(&[0x31; 32])?)
                .with_contact_store_path(dir.path().join("contacts.json"))
                .build()
                .await?,
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            agent,
        )
        .await?;
        state.agent.install_share_grant_store(Arc::new(
            x0x::share_grant::ShareGrantStore::in_memory(
                state.agent.agent_id(),
                state.agent.user_id(),
            ),
        ));
        state.profile.write().await.human_name = Some("Bob Smith".to_string());
        let capable = x0x::identity::AgentId([0xc1; 32]);
        let old = x0x::identity::AgentId([0xc2; 32]);
        advertise(
            &state,
            &capable,
            x0x::dm::CapabilityRegistry::current().bits,
        );
        let app = grants_router(Arc::clone(&state), false);
        let own = hex::encode(state.agent.agent_id().as_bytes());
        let issue = |grantee: &x0x::identity::AgentId, extra: serde_json::Value| {
            let mut body = serde_json::json!({
                "grantee_agent": hex::encode(grantee.as_bytes()),
                "agents": [own.clone()],
                "caps": ["dm"],
                "ttl_secs": 3600,
            });
            if let (Some(obj), Some(more)) = (body.as_object_mut(), extra.as_object()) {
                for (k, v) in more {
                    obj.insert(k.clone(), v.clone());
                }
            }
            body.to_string()
        };
        let envelope_for = |body: &serde_json::Value, agent: &x0x::identity::AgentId| {
            body["delivery"]
                .as_array()
                .and_then(|rows| {
                    rows.iter()
                        .find(|r| r["agent"] == hex::encode(agent.as_bytes()))
                })
                .map(|r| r["envelope"].clone())
        };

        let (status, body) = send(
            &app,
            owner_req("POST", "/grants", &issue(&capable, serde_json::json!({})))?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            envelope_for(&body, &capable),
            Some(serde_json::json!("v2")),
            "default include_names: {body}"
        );

        let (status, body) = send(
            &app,
            owner_req(
                "POST",
                "/grants",
                &issue(&capable, serde_json::json!({"include_names": false})),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            envelope_for(&body, &capable),
            Some(serde_json::json!("v1")),
            "include_names=false: {body}"
        );

        let (status, body) = send(
            &app,
            owner_req(
                "POST",
                "/grants",
                &issue(
                    &old,
                    serde_json::json!({"deliver_to": [hex::encode(capable.as_bytes())]}),
                ),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            envelope_for(&body, &old),
            Some(serde_json::json!("v1")),
            "no verified advert: {body}"
        );
        assert_eq!(
            envelope_for(&body, &capable),
            Some(serde_json::json!("v1")),
            "a deliver_to agent that is not the grantee: {body}"
        );
        Ok(())
    }

    /// WHY: #1003 — a successful DELETE reports its best-effort push
    /// scheduling: a held grant's recipients are counted and scheduled
    /// (an unknown-capability recipient counts as scheduled: it waits
    /// behind one targeted advert refresh), and a revocation for a grant
    /// this install does not hold schedules NO push (`push` all zeros) —
    /// its recipients are unknown here, and gossip is the only carrier.
    #[tokio::test]
    async fn grant_revoke_reports_push_scheduling() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let user = x0x::identity::UserKeypair::from_seed(&[0x51; 32])
            .map_err(|e| anyhow::anyhow!("user key: {e}"))?;
        let user_id = user.user_id();
        let grant_id = [0x52u8; 32];
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let grant = x0x::share_grant::ShareGrant::sign(
            &user,
            grant_id,
            x0x::share_grant::Grantee::Agent(x0x::identity::AgentId([0xBB; 32])),
            vec![x0x::identity::AgentId([0xBC; 32])],
            vec![x0x::share_grant::ShareCap::Dm],
            now - 60,
            now + 3600,
        )
        .map_err(|e| anyhow::anyhow!("sign grant: {e}"))?;
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir.path().join("identity"))
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(
                    x0x::identity::AgentKeypair::generate()
                        .map_err(|e| anyhow::anyhow!("agent key: {e}"))?,
                )
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_user_key(user)
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .build()
                .await
                .map_err(|e| anyhow::anyhow!("agent: {e}"))?,
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await?;
        let store = Arc::new(x0x::share_grant::ShareGrantStore::in_memory(
            agent.agent_id(),
            Some(user_id),
        ));
        store
            .accept(grant, now)
            .await
            .map_err(|e| anyhow::anyhow!("accept grant: {e}"))?;
        agent.install_share_grant_store(store);
        let app = grants_router(Arc::clone(&state), false);

        // A held grant: two recipients (the grantee agent and the shared
        // agent), capability unknown for both, so each is scheduled behind
        // the refresh-and-wait gate.
        let (status, body) = send(
            &app,
            owner_req("DELETE", &format!("/grants/{}", hex::encode(grant_id)), "")?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["revoked"], serde_json::json!(true), "{body}");
        assert_eq!(body["known"], serde_json::json!(true), "{body}");
        assert_eq!(body["push"]["recipients"], serde_json::json!(2), "{body}");
        assert_eq!(body["push"]["scheduled"], serde_json::json!(2), "{body}");
        assert_eq!(
            body["push"]["skipped_not_capable"],
            serde_json::json!(0),
            "{body}"
        );
        assert_eq!(
            body["push"]["skipped_bound"],
            serde_json::json!(0),
            "{body}"
        );

        // A grant this install does not hold: revoked (by id, gossip-only,
        // `grant_expiry` unknown) and NO push is scheduled.
        let (status, body) = send(
            &app,
            owner_req("DELETE", &format!("/grants/{}", "dd".repeat(32)), "")?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["known"], serde_json::json!(false), "{body}");
        for field in [
            "recipients",
            "scheduled",
            "skipped_not_capable",
            "skipped_bound",
        ] {
            assert_eq!(body["push"][field], serde_json::json!(0), "{field}: {body}");
        }
        Ok(())
    }

    async fn next_event(
        events: &mut tokio::sync::broadcast::Receiver<crate::server::sse::SseEvent>,
        event_type: &str,
    ) -> anyhow::Result<serde_json::Value> {
        loop {
            let event =
                tokio::time::timeout(std::time::Duration::from_secs(5), events.recv()).await??;
            if event.event_type == event_type {
                return Ok(event.data);
            }
        }
    }

    #[tokio::test]
    async fn revocations_of_other_parties_grants_send_no_grant_event() -> anyhow::Result<()> {
        let (state, _dir) = owner_state().await?;
        let mut events = state.broadcast_tx.subscribe();
        let foreign = x0x::revocation::ShareGrantRevocation {
            grant_id: [0x61; 32],
            owner: UserId([0x62; 32]),
            grant_expiry: 0,
        };
        emit_grant_revoked(&state, &foreign, 1);
        assert!(events.try_recv().is_err());
        Ok(())
    }

    /// An install with an owner key and an in-memory grant store.
    async fn owner_state() -> anyhow::Result<(Arc<AppState>, tempfile::TempDir)> {
        let dir = tempfile::tempdir()?;
        let agent = Arc::new(
            crate::Agent::builder()
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key_path(dir.path().join("agent.key"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_user_key(crate::identity::UserKeypair::from_seed(&[0x35; 32])?)
                .with_contact_store_path(dir.path().join("contacts.json"))
                .build()
                .await?,
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            agent,
        )
        .await?;
        state.agent.install_share_grant_store(Arc::new(
            x0x::share_grant::ShareGrantStore::in_memory(
                state.agent.agent_id(),
                state.agent.user_id(),
            ),
        ));
        Ok((state, dir))
    }

    /// WHY (#1350, D35): a grant may last at most 90 days. `POST /grants`
    /// refuses a longer window (by `ttl_secs` or by `expiry`) and stores
    /// nothing; exactly 90 days is accepted.
    #[tokio::test]
    async fn issue1350_issue_refuses_a_grant_longer_than_90_days() -> anyhow::Result<()> {
        let (state, _dir) = owner_state().await?;
        let app = grants_router(Arc::clone(&state), false);
        let own = hex::encode(state.agent.agent_id().as_bytes());
        let body = |window: serde_json::Value| {
            let mut b = serde_json::json!({
                "grantee_agent": "c3".repeat(32),
                "agents": [own.clone()],
                "caps": ["dm"],
                "include_names": false,
            });
            if let (Some(obj), Some(more)) = (b.as_object_mut(), window.as_object()) {
                for (k, v) in more {
                    obj.insert(k.clone(), v.clone());
                }
            }
            b.to_string()
        };
        let max = MAX_SHARE_GRANT_LIFETIME_SECS;
        assert_eq!(max, 7_776_000, "90 days");
        for window in [
            serde_json::json!({"ttl_secs": max + 1}),
            serde_json::json!({"not_before": 1_000, "expiry": 1_000 + max + 1}),
            serde_json::json!({"ttl_secs": 365 * 86_400}),
        ] {
            let (status, json) =
                send(&app, owner_req("POST", "/grants", &body(window.clone()))?).await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{window}: {json}");
            assert!(
                json["error"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("90 days"),
                "{window}: {json}"
            );
        }
        // #1350 follow-up: a grant that starts a day from now is refused.
        let tomorrow = unix_now_secs() + 86_400;
        let (status, json) = send(
            &app,
            owner_req(
                "POST",
                "/grants",
                &body(serde_json::json!({"not_before": tomorrow, "ttl_secs": 3_600})),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "future start: {json}");
        assert!(
            json["error"]
                .as_str()
                .unwrap_or_default()
                .contains("in the future"),
            "{json}"
        );
        let (status, json) = send(&app, owner_req("GET", "/grants", "")?).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            json["grants"],
            serde_json::json!([]),
            "nothing stored: {json}"
        );
        let (status, json) = send(
            &app,
            owner_req(
                "POST",
                "/grants",
                &body(serde_json::json!({"ttl_secs": max})),
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "exactly 90 days: {json}");
        Ok(())
    }

    /// XX-312 G3, G4 and G5 over the real path: two daemons on loopback, the
    /// issuer's HTTP routes, the recipient's DM inbox and its production grant
    /// dispatch.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn xx312_renewal_links_and_a_full_recipient_answers_409_promptly() -> anyhow::Result<()> {
        use crate::server::routes::named_groups::tests as rig;
        use x0x::share_grant::{outbox::GrantRedeliveryOutbox, ShareGrantStore};

        let plane = format!("xx312-grants-{}", rand::random::<u32>());
        let seed = [0x36; 32];
        let owner = crate::identity::UserKeypair::from_seed(&seed)?;
        let (a, _a_dir) = rig::networked_owner_test_state(&plane, &seed).await?;
        let (b, _b_dir) = rig::networked_test_state_with_history(&plane).await?;
        let (a_id, b_id) = (a.agent.agent_id(), b.agent.agent_id());

        a.agent
            .install_share_grant_store(Arc::new(ShareGrantStore::in_memory(
                a_id,
                Some(owner.user_id()),
            )));
        let outbox = Arc::new(GrantRedeliveryOutbox::in_memory(Some(owner.user_id())));
        a.agent.install_share_grant_outbox(Arc::clone(&outbox));
        let received = Arc::new(ShareGrantStore::in_memory(b_id, None));
        b.agent.install_share_grant_store(Arc::clone(&received));
        let now = unix_now_secs();
        // Leaves room for exactly the two deliveries below.
        for id in 2..x0x::share_grant::MAX_RECEIVED_GRANTS_PER_OWNER {
            let filler = ShareGrant::sign(
                &owner,
                [id as u8; 32],
                Grantee::Agent(b_id),
                vec![a_id],
                vec![x0x::share_grant::ShareCap::Dm],
                now - 5,
                now + 3_600,
            )?;
            received.accept(filler, now).await?;
        }
        b.agent.set_contact_trusted_for_testing(a_id).await;

        let mut caps = x0x::dm::DmCapabilities::v2_durable_gossip_ready(
            b.agent_kem_keypair.public_bytes.clone(),
        );
        caps.application_registry.bits |= x0x::dm::CapabilityRegistry::SHARE_GRANT_SUPERSEDES_V1;
        assert!(a.agent.capability_store().insert(
            b_id,
            b.agent.machine_id(),
            caps,
            x0x::dm_capability::now_unix_ms(),
        ));
        let (route_tx, mut route_rx) = tokio::sync::mpsc::channel(8);
        let config = [
            x0x::share_grant::SHARE_GRANT_DM_PREFIX,
            x0x::share_grant::names::SHARE_GRANT_V2_DM_PREFIX,
            x0x::share_grant::supersedes::SHARE_GRANT_V3_DM_PREFIX,
        ]
        .into_iter()
        .fold(x0x::dm_inbox::DmInboxConfig::default(), |config, prefix| {
            config.with_durable_typed_payload_route(prefix, route_tx.clone())
        });
        b.agent
            .start_dm_inbox(Arc::clone(&b.agent_kem_keypair), config)
            .await?;
        a.agent
            .start_dm_inbox(
                Arc::clone(&a.agent_kem_keypair),
                x0x::dm_inbox::DmInboxConfig::default(),
            )
            .await?;
        let b_worker = Arc::clone(&b);
        let worker = tokio::spawn(async move {
            while let Some(typed) = route_rx.recv().await {
                let _ = crate::server::dispatch_share_grant_typed(&b_worker, typed).await;
            }
        });
        rig::wait_connected(&a.agent, &b.agent).await?;
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

        let app = grants_router(Arc::clone(&a), false);
        let issue = serde_json::json!({
            "grantee_agent": hex::encode(b_id.as_bytes()),
            "agents": [hex::encode(a_id.as_bytes())],
            "caps": ["dm"],
            "ttl_secs": 3_600,
        })
        .to_string();
        let row = |json: &serde_json::Value| {
            json["delivery"]
                .as_array()
                .and_then(|rows| {
                    rows.iter()
                        .find(|r| r["agent"] == hex::encode(b_id.as_bytes()))
                })
                .cloned()
                .unwrap_or_default()
        };
        let id_of = |json: &serde_json::Value| {
            json["grant"]["grant_id"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| anyhow::anyhow!("grant_id: {json}"))
        };

        let (status, json) = send(&app, owner_req("POST", "/grants", &issue)?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(row(&json)["delivered"], true, "{json}");
        assert!(json["grant"].get("supersedes").is_none(), "{json}");
        let old_id = id_of(&json)?;

        let renew = format!("/grants/{old_id}/renew");
        let (status, json) = send(&app, owner_req("POST", &renew, "")?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(row(&json)["delivered"], true, "{json}");
        assert_eq!(row(&json)["envelope"], "v3", "{json}");
        assert_eq!(json["grant"]["supersedes"], old_id.as_str(), "{json}");
        let new_id = id_of(&json)?;
        let received_app = grants_router(Arc::clone(&b), false);
        for (app, path) in [(&app, "/grants"), (&received_app, "/grants/received")] {
            let (_, json) = send(app, owner_req("GET", path, "")?).await?;
            let view = |id: &str| {
                json["grants"]
                    .as_array()
                    .and_then(|grants| grants.iter().find(|g| g["grant_id"] == id))
                    .cloned()
                    .unwrap_or_default()
            };
            assert_eq!(view(&new_id)["supersedes"], old_id.as_str(), "{path}");
            assert_eq!(view(&old_id)["status"], "active", "{path}: {json}");
        }

        let mut events = a.broadcast_tx.subscribe();
        let started = std::time::Instant::now();
        let (status, json) = send(&app, owner_req("POST", "/grants", &issue)?).await?;
        assert!(
            started.elapsed() < x0x::share_grant::outbox::GRANT_SEND_DEADLINE / 2,
            "a refusal took {:?}",
            started.elapsed()
        );
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"], "recipient_store_full", "{json}");
        let refused = row(&json);
        assert_eq!(refused["refused"], "recipient_store_full", "{json}");
        assert_eq!(refused["delivered"], false, "{json}");
        assert_eq!(refused["queued"], false, "{json}");
        assert!(outbox.pending().iter().all(|entry| entry.recipient != b_id));
        let event = next_event(&mut events, GRANT_REFUSED_EVENT).await?;
        assert_eq!(event["grant_id"], id_of(&json)?.as_str());
        assert_eq!(event["recipient"], hex::encode(b_id.as_bytes()));
        assert_eq!(event["reason"], "recipient_store_full");
        worker.abort();
        Ok(())
    }

    /// XX-312 G3: `supersedes` must name a live grant of this owner to the
    /// same grantee, and a refused request issues nothing.
    #[tokio::test]
    async fn xx312_issue_checks_supersedes() -> anyhow::Result<()> {
        let (state, _dir) = owner_state().await?;
        let app = grants_router(Arc::clone(&state), false);
        let own = hex::encode(state.agent.agent_id().as_bytes());
        let body = |grantee: &str, supersedes: serde_json::Value| {
            serde_json::json!({
                "grantee_agent": grantee.repeat(32),
                "agents": [own.clone()],
                "caps": ["dm"],
                "ttl_secs": 3_600,
                "include_names": false,
                "supersedes": supersedes,
            })
            .to_string()
        };
        let issue = |body: String| owner_req("POST", "/grants", &body);
        let (status, json) = send(&app, issue(body("c5", serde_json::Value::Null))?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        let old_id = json["grant"]["grant_id"].clone();

        for (grantee, supersedes) in [
            ("c6", old_id.clone()),
            ("c5", serde_json::json!("ab".repeat(32))),
            ("c5", serde_json::json!("not-hex")),
        ] {
            let (status, json) = send(&app, issue(body(grantee, supersedes.clone()))?).await?;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{grantee} {supersedes}: {json}"
            );
        }
        let (_, json) = send(&app, owner_req("GET", "/grants", "")?).await?;
        assert_eq!(json["grants"].as_array().map(Vec::len), Some(1), "{json}");

        let (status, json) = send(&app, issue(body("c5", old_id.clone()))?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["grant"]["supersedes"], old_id);
        Ok(())
    }

    /// WHY (#1350): `POST /grants/:id/renew` signs a NEW grant with the
    /// same grantee, agents and caps, valid from now for at most 90 days,
    /// and leaves the old grant active, so the grantee has no gap. An
    /// unknown id is 404; a revoked grant, `ttl_secs` 0 or above 90 days,
    /// and a malformed body are 400.
    #[tokio::test]
    async fn issue1350_renew_issues_a_new_grant_with_no_gap() -> anyhow::Result<()> {
        let (state, _dir) = owner_state().await?;
        let app = grants_router(Arc::clone(&state), false);
        let mut events = state.broadcast_tx.subscribe();
        let bridge = crate::server::push_bridges::spawn_revocation_bridge(
            Arc::clone(&state),
            state.shutdown_notify.subscribe(),
        )
        .await;
        let own = hex::encode(state.agent.agent_id().as_bytes());
        let issue = serde_json::json!({
            "grantee_agent": "c4".repeat(32),
            "agents": [own.clone()],
            "caps": ["dm", {"connect": {"ports": [22, 80]}}],
            "ttl_secs": 3_600,
            "include_names": false,
        })
        .to_string();
        let (status, json) = send(&app, owner_req("POST", "/grants", &issue)?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        let old_id = json["grant"]["grant_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("grant_id: {json}"))?
            .to_string();
        let event = next_event(&mut events, GRANT_ISSUED_EVENT).await?;
        assert_eq!(event["grant_id"], old_id.as_str());
        assert_eq!(event["agents"], serde_json::json!([own]));
        let old_raw = parse_id32("id", &old_id).map_err(|e| anyhow::anyhow!(e))?;
        let store = state
            .agent
            .share_grant_store()
            .ok_or_else(|| anyhow::anyhow!("store"))?;
        let old = store
            .issued(&old_raw)
            .ok_or_else(|| anyhow::anyhow!("old held"))?;

        let before = unix_now_secs();
        let renew_path = format!("/grants/{old_id}/renew");
        let (status, json) = send(&app, owner_req("POST", &renew_path, "")?).await?;
        let after = unix_now_secs();
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["renews"], serde_json::json!(old_id), "{json}");
        let new_id = json["grant"]["grant_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("new grant_id: {json}"))?;
        assert_ne!(new_id, old_id, "a renewal is a new grant");
        let event = next_event(&mut events, GRANT_RENEWED_EVENT).await?;
        assert_eq!(event["grant_id"], new_id);
        assert_eq!(event["renews"], old_id.as_str());
        let new = store
            .issued(&parse_id32("id", new_id).map_err(|e| anyhow::anyhow!(e))?)
            .ok_or_else(|| anyhow::anyhow!("renewal held"))?;
        new.verify()?;
        assert_eq!(new.grantee, old.grantee);
        assert_eq!(new.agents, old.agents);
        assert_eq!(new.caps, old.caps);
        assert!(
            before <= new.not_before && new.not_before <= after,
            "{new:?}"
        );
        assert_eq!(
            new.expiry - new.not_before,
            MAX_SHARE_GRANT_LIFETIME_SECS,
            "default renewal is 90 days"
        );
        // No gap: the renewal starts while the old grant is active, and
        // both are active at the moment the renewal starts.
        assert!(new.not_before < old.expiry);
        assert!(old.is_active_at(new.not_before) && new.is_active_at(new.not_before));
        assert!(
            new.is_active_at(old.expiry),
            "still active after the old expiry"
        );
        assert!(store.issued(&old_raw).is_some(), "the old grant is kept");

        // An explicit shorter lifetime.
        let (status, json) = send(
            &app,
            owner_req(
                "POST",
                &renew_path,
                r#"{"ttl_secs":600,"include_names":false}"#,
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            json["grant"]["expiry"].as_u64().unwrap_or_default()
                - json["grant"]["not_before"].as_u64().unwrap_or_default(),
            600
        );

        // Refusals.
        for (body, want) in [
            (r#"{"ttl_secs":0}"#.to_string(), StatusCode::BAD_REQUEST),
            (
                format!(r#"{{"ttl_secs":{}}}"#, MAX_SHARE_GRANT_LIFETIME_SECS + 1),
                StatusCode::BAD_REQUEST,
            ),
            (r#"{"ttl":60}"#.to_string(), StatusCode::BAD_REQUEST),
            ("{not json".to_string(), StatusCode::BAD_REQUEST),
        ] {
            let (status, json) = send(&app, owner_req("POST", &renew_path, &body)?).await?;
            assert_eq!(status, want, "{body}: {json}");
        }
        let (status, json) = send(
            &app,
            owner_req("POST", &format!("/grants/{}/renew", "dd".repeat(32)), "")?,
        )
        .await?;
        assert_eq!(status, StatusCode::NOT_FOUND, "unknown id: {json}");
        let (status, _) = send(&app, owner_req("POST", "/grants/not-hex/renew", "")?).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, json) =
            send(&app, owner_req("DELETE", &format!("/grants/{old_id}"), "")?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        let event = next_event(&mut events, GRANT_REVOKED_EVENT).await?;
        assert_eq!(event["grant_id"], old_id.as_str());
        assert_eq!(event["role"], "issued");
        bridge.abort();
        let held = store.grants(GrantRole::Issued).len();
        let (status, json) = send(&app, owner_req("POST", &renew_path, "")?).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "revoked: {json}");
        assert!(
            json["error"]
                .as_str()
                .unwrap_or_default()
                .contains("revoked"),
            "{json}"
        );
        assert_eq!(
            store.grants(GrantRole::Issued).len(),
            held,
            "no grant signed"
        );
        Ok(())
    }

    #[tokio::test]
    async fn grants_issue_all_own_agents_resolves_local_and_cached_daemons_excluding_riders(
    ) -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let user = crate::identity::UserKeypair::from_seed(&[0x36; 32])?;
        let owner = crate::identity::UserKeypair::from_seed(&[0x36; 32])?;
        let user_id = user.user_id();
        let agent = Arc::new(
            crate::Agent::builder()
                .with_identity_dir(dir.path().join("identity"))
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key_path(dir.path().join("agent.key"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_user_key(user)
                .with_contact_store_path(dir.path().join("contacts.json"))
                .build()
                .await?,
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await?;
        state.agent.install_share_grant_store(Arc::new(
            x0x::share_grant::ShareGrantStore::in_memory(
                state.agent.agent_id(),
                state.agent.user_id(),
            ),
        ));

        let now = unix_now_secs();
        let cached_kp = crate::identity::AgentKeypair::generate()?;
        let offline_kp = crate::identity::AgentKeypair::generate()?;
        let rider_kp = crate::identity::AgentKeypair::generate()?;
        let revoked_kp = crate::identity::AgentKeypair::generate()?;

        let cached_cert = crate::identity::AgentCertificate::issue(&owner, &cached_kp)?;
        let offline_cert = crate::identity::AgentCertificate::issue(&owner, &offline_kp)?;
        let rider_cert = crate::identity::AgentCertificate::issue(&owner, &rider_kp)?;
        let revoked_cert = crate::identity::AgentCertificate::issue(&owner, &revoked_kp)?;

        let discovered_entry =
            |kp: &crate::identity::AgentKeypair, cert: crate::identity::AgentCertificate| {
                x0x::DiscoveredAgent {
                    agent_id: kp.agent_id(),
                    machine_id: crate::identity::MachineId([0x77; 32]),
                    user_id: Some(user_id),
                    addresses: Vec::new(),
                    announced_at: now,
                    last_seen: now,
                    machine_public_key: Vec::new(),
                    nat_type: None,
                    can_receive_direct: None,
                    is_relay: None,
                    is_coordinator: None,
                    reachable_via: Vec::new(),
                    relay_candidates: Vec::new(),
                    cert_not_after: cert.not_after(),
                    cert_digest: Some(x0x::announce_v3::cert_digest(
                        &Some(user_id),
                        &Some(cert.clone()),
                    )),
                    agent_certificate: Some(cert),
                    agent_public_key: kp.public_key().as_bytes().to_vec(),
                    self_name: None,
                }
            };
        state
            .agent
            .insert_discovered_agent_for_testing(discovered_entry(&cached_kp, cached_cert))
            .await;
        state
            .agent
            .insert_discovered_agent_for_testing(discovered_entry(&revoked_kp, revoked_cert))
            .await;

        let jp = state
            .agent
            .cert_journal_path()
            .ok_or_else(|| anyhow::anyhow!("missing cert journal path"))?;
        for (cert, mode) in [
            (&offline_cert, crate::profile::CertMode::Acp),
            (&rider_cert, crate::profile::CertMode::Rider),
        ] {
            let rec = crate::profile::IssuedCertRecord::from_cert_with_mode(
                &user_id,
                cert,
                mode,
                Some("peer".to_string()),
            )
            .ok_or_else(|| anyhow::anyhow!("journal record"))?;
            crate::profile::IssuedCertRecord::append(jp, &rec).await?;
        }
        let rev_rec = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(revoked_kp.agent_id()),
            revoked_kp.public_key(),
            revoked_kp.secret_key(),
            now,
            None,
        )?;
        state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(rev_rec, None)?;

        let app = grants_router(Arc::clone(&state), false);
        let req_body = serde_json::json!({
            "grantee_user": "bb".repeat(32),
            "all_own_agents": true,
            "caps": ["dm"],
            "ttl_secs": MAX_SHARE_GRANT_LIFETIME_SECS,
            "include_names": false,
        })
        .to_string();
        let (status, json) = send(&app, owner_req("POST", "/grants", &req_body)?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");

        let mut expected_agents = vec![
            hex::encode(state.agent.agent_id().as_bytes()),
            hex::encode(cached_kp.agent_id().as_bytes()),
        ];
        expected_agents.sort();
        let actual_agents: Vec<String> = json["grant"]["agents"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("agents array: {json}"))?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        assert_eq!(actual_agents, expected_agents, "{json}");

        let skipped: std::collections::BTreeMap<String, String> = json["skipped_agents"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("skipped_agents array: {json}"))?
            .iter()
            .filter_map(|v| {
                Some((
                    v["agent_id"].as_str()?.to_string(),
                    v["reason"].as_str()?.to_string(),
                ))
            })
            .collect();
        assert_eq!(
            skipped.get(&hex::encode(offline_kp.agent_id().as_bytes())),
            Some(&"certificate_not_in_cache".to_string())
        );
        assert_eq!(
            skipped.get(&hex::encode(rider_kp.agent_id().as_bytes())),
            Some(&"rider_excluded".to_string())
        );
        assert_eq!(
            skipped.get(&hex::encode(revoked_kp.agent_id().as_bytes())),
            Some(&"revoked".to_string())
        );

        let combined_body = serde_json::json!({
            "grantee_user": "bb".repeat(32),
            "agents": [hex::encode(rider_kp.agent_id().as_bytes())],
            "all_own_agents": true,
            "caps": ["dm"],
            "ttl_secs": 3600,
            "include_names": false,
        })
        .to_string();
        let (status, json) = send(&app, owner_req("POST", "/grants", &combined_body)?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        let mut expected_combined = expected_agents.clone();
        expected_combined.push(hex::encode(rider_kp.agent_id().as_bytes()));
        expected_combined.sort();
        let actual_combined: Vec<String> = json["grant"]["agents"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("agents array: {json}"))?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        assert_eq!(actual_combined, expected_combined, "{json}");
        assert!(
            json["skipped_agents"].as_array().is_some_and(|arr| !arr
                .iter()
                .any(|v| v["agent_id"] == hex::encode(rider_kp.agent_id().as_bytes()))),
            "explicitly requested rider sub-agent must not be reported as skipped: {json}"
        );

        let foreign_extra_body = serde_json::json!({
            "grantee_user": "bb".repeat(32),
            "agents": ["ff".repeat(32)],
            "all_own_agents": true,
            "caps": ["dm"],
            "ttl_secs": 3600,
            "include_names": false,
        })
        .to_string();
        let (status, json) = send(&app, owner_req("POST", "/grants", &foreign_extra_body)?).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        Ok(())
    }

    #[tokio::test]
    async fn grants_issue_rejects_empty_agents_without_all_own_agents() -> anyhow::Result<()> {
        let (state, _dir) = owner_state().await?;
        let app = grants_router(Arc::clone(&state), false);

        for body in [
            serde_json::json!({
                "grantee_user": "bb".repeat(32),
                "caps": ["dm"],
                "ttl_secs": 3600,
            }),
            serde_json::json!({
                "grantee_user": "bb".repeat(32),
                "agents": [],
                "all_own_agents": false,
                "caps": ["dm"],
                "ttl_secs": 3600,
            }),
        ] {
            let (status, json) =
                send(&app, owner_req("POST", "/grants", &body.to_string())?).await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {json}");
            assert!(
                json["error"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("all_own_agents"),
                "{json}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn grants_issue_rejects_unknown_fields_excessive_ttl_and_allows_unannounced_grantee(
    ) -> anyhow::Result<()> {
        let (state, _dir) = owner_state().await?;
        let app = grants_router(Arc::clone(&state), false);
        let own = hex::encode(state.agent.agent_id().as_bytes());

        let unknown = serde_json::json!({
            "grantee_user": "bb".repeat(32),
            "agents": [own.clone()],
            "caps": ["dm"],
            "ttl_secs": 3600,
            "unexpected_field": true,
        });
        let (status, _) = send(&app, owner_req("POST", "/grants", &unknown.to_string())?).await?;
        assert!(
            status.is_client_error(),
            "unknown field must be rejected: {status}"
        );

        let too_long = serde_json::json!({
            "grantee_user": "bb".repeat(32),
            "agents": [own.clone()],
            "caps": ["dm"],
            "ttl_secs": MAX_SHARE_GRANT_LIFETIME_SECS + 1,
        });
        let (status, json) =
            send(&app, owner_req("POST", "/grants", &too_long.to_string())?).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");

        let unannounced = serde_json::json!({
            "grantee_user": "bb".repeat(32),
            "agents": [own],
            "caps": ["dm"],
            "ttl_secs": 3600,
            "include_names": false,
        });
        let (status, json) = send(
            &app,
            owner_req("POST", "/grants", &unannounced.to_string())?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["delivery"], serde_json::json!([]), "{json}");
        Ok(())
    }

    #[tokio::test]
    async fn grants_issue_reports_user_identity_consented_and_warning_when_unannounced(
    ) -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let user = crate::identity::UserKeypair::from_seed(&[0x37; 32])?;
        let config = crate::network::NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse()?),
            bootstrap_nodes: Vec::new(),
            network_id: Some(format!("grants-consent-{}", rand::random::<u32>())),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..crate::network::NetworkConfig::default()
        };
        let agent = Arc::new(
            crate::Agent::builder()
                .with_identity_dir(dir.path().join("identity"))
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key_path(dir.path().join("agent.key"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_user_key(user)
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .with_network_config(config)
                .build()
                .await?,
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            Arc::clone(&agent),
        )
        .await?;
        state.agent.install_share_grant_store(Arc::new(
            x0x::share_grant::ShareGrantStore::in_memory(
                state.agent.agent_id(),
                state.agent.user_id(),
            ),
        ));
        let app = axum::Router::new()
            .route("/grants", get(grants_list).post(grants_issue))
            .route(
                "/announce",
                axum::routing::post(crate::server::routes::identity::announce_identity),
            )
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&state),
                crate::server::auth::auth_middleware,
            ))
            .with_state(Arc::clone(&state));

        let req_with_token = |method: &str, path: &str, body: &str| {
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {DURABLE}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
        };

        let user_grant_body = serde_json::json!({
            "grantee_user": "bb".repeat(32),
            "all_own_agents": true,
            "caps": ["dm"],
            "ttl_secs": 3600,
            "include_names": false,
        })
        .to_string();
        let (status, json) =
            send(&app, req_with_token("POST", "/grants", &user_grant_body)?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["user_identity_consented"], false, "{json}");
        assert!(
            json["warning"]
                .as_str()
                .is_some_and(|w| w.contains("x0x announce --include-user --consent")),
            "{json}"
        );

        let agent_grant_body = serde_json::json!({
            "grantee_agent": "cc".repeat(32),
            "all_own_agents": true,
            "caps": ["dm"],
            "ttl_secs": 3600,
            "include_names": false,
        })
        .to_string();
        let (status, json) =
            send(&app, req_with_token("POST", "/grants", &agent_grant_body)?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["user_identity_consented"], false, "{json}");
        assert!(json.get("warning").is_none(), "{json}");

        let (status, json) = send(
            &app,
            req_with_token(
                "POST",
                "/announce",
                r#"{"include_user_identity":true,"human_consent":true}"#,
            )?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");

        let (status, json) =
            send(&app, req_with_token("POST", "/grants", &user_grant_body)?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["user_identity_consented"], true, "{json}");
        assert!(json.get("warning").is_none(), "{json}");

        state.agent.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn grants_issue_refuses_session_and_rider_tokens_with_403() -> anyhow::Result<()> {
        let (state, _dir) = owner_state().await?;
        let app = grants_router(Arc::clone(&state), true);
        let session = state.sessions.issue();
        let rider = {
            let mut store = state.rider_tokens.lock().await;
            let (token, _record) = store
                .issue(
                    "aa".repeat(32),
                    Vec::new(),
                    None,
                    60,
                    String::new(),
                    None,
                    None,
                    crate::server::rider_auth::unix_now_secs(),
                    Vec::new(),
                )
                .await
                .map_err(|e| anyhow::anyhow!("rider token issue: {e}"))?;
            token
        };
        let body = serde_json::json!({
            "grantee_user": "bb".repeat(32),
            "all_own_agents": true,
            "caps": ["dm"],
            "ttl_secs": 3600,
        })
        .to_string();
        for bearer in [session.as_str(), rider.as_str()] {
            let req = Request::builder()
                .method("POST")
                .uri("/grants")
                .header("authorization", format!("Bearer {bearer}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.clone()))?;
            let (status, json) = send(&app, req).await?;
            assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        }
        Ok(())
    }

    async fn owner_state_with_history() -> anyhow::Result<(Arc<AppState>, tempfile::TempDir)> {
        let dir = tempfile::tempdir()?;
        let agent = Arc::new(
            crate::Agent::builder()
                .with_identity_dir(dir.path().join("identity"))
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key_path(dir.path().join("agent.key"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_user_key(crate::identity::UserKeypair::from_seed(&[0x39; 32])?)
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .with_history(x0x::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(dir.path().join("history.db")),
                    ..x0x::history::HistoryConfig::default()
                })
                .build()
                .await?,
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            dir.path(),
            agent,
        )
        .await?;
        state.agent.install_share_grant_store(Arc::new(
            x0x::share_grant::ShareGrantStore::in_memory(
                state.agent.agent_id(),
                state.agent.user_id(),
            ),
        ));
        Ok((state, dir))
    }

    fn enqueue_test_dm_request(
        state: &AppState,
        sender: &x0x::identity::AgentKeypair,
        machine: x0x::identity::MachineId,
        user: &x0x::identity::UserId,
        request_id: [u8; 16],
        payload: &[u8],
        received_at_ms: u64,
    ) {
        let outcome = state
            .dm_requests
            .enqueue(
                x0x::dm_requests::NewDmRequest {
                    request_id,
                    sender_agent_id: hex::encode(sender.agent_id().0),
                    sender_machine_id: hex::encode(machine.0),
                    sender_user_id: hex::encode(user.0),
                    origin_authenticated: true,
                    sender_pubkey: sender.public_key().as_bytes().to_vec(),
                    payload: payload.to_vec(),
                    content_type: "text/plain".to_string(),
                    received_at_ms,
                    protocol_version: 2,
                },
                received_at_ms,
            )
            .expect("enqueue");
        assert!(
            matches!(outcome, x0x::dm_requests::EnqueueOutcome::Inserted(_)),
            "{outcome:?}"
        );
    }

    fn discovered_peer_entry(
        kp: &x0x::identity::AgentKeypair,
        machine: x0x::identity::MachineId,
        cert: Option<x0x::identity::AgentCertificate>,
        user_id: Option<x0x::identity::UserId>,
        now_secs: u64,
    ) -> x0x::DiscoveredAgent {
        x0x::DiscoveredAgent {
            agent_id: kp.agent_id(),
            machine_id: machine,
            user_id,
            addresses: Vec::new(),
            announced_at: now_secs,
            last_seen: now_secs,
            machine_public_key: Vec::new(),
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            cert_not_after: cert.as_ref().and_then(|c| c.not_after()),
            cert_digest: Some(x0x::announce_v3::cert_digest(&user_id, &cert)),
            agent_certificate: cert,
            agent_public_key: kp.public_key().as_bytes().to_vec(),
            self_name: None,
        }
    }

    #[tokio::test]
    async fn grants_issue_releases_queued_dms_for_admitted_senders_only() -> anyhow::Result<()> {
        let (state, _dir) = owner_state_with_history().await?;
        let app = grants_router(Arc::clone(&state), true);
        let now_secs = unix_now_secs();
        let now_ms = crate::server::routes::direct_outbox::now_unix_ms();

        let bob_owner = x0x::identity::UserKeypair::from_seed(&[0xB1; 32])?;
        let bob_user = bob_owner.user_id();
        let carol_owner = x0x::identity::UserKeypair::from_seed(&[0xC1; 32])?;
        let carol_user = carol_owner.user_id();

        let bob_agent_1 = x0x::identity::AgentKeypair::generate()?;
        let bob_agent_2 = x0x::identity::AgentKeypair::generate()?;
        let blocked_bob = x0x::identity::AgentKeypair::generate()?;
        let revoked_bob = x0x::identity::AgentKeypair::generate()?;
        let unannounced_bob = x0x::identity::AgentKeypair::generate()?;
        let carol_agent = x0x::identity::AgentKeypair::generate()?;
        let harness_only = x0x::identity::AgentKeypair::generate()?;

        let harness_cert = x0x::identity::AgentCertificate::issue(
            &x0x::identity::UserKeypair::from_seed(&[0x39; 32])?,
            &harness_only,
        )?;
        let jp = state.agent.cert_journal_path().unwrap();
        let harness_rec = x0x::profile::IssuedCertRecord::from_cert_with_mode(
            &state.agent.user_id().unwrap(),
            &harness_cert,
            x0x::profile::CertMode::Acp,
            Some("claude".to_string()),
        )
        .unwrap();
        x0x::profile::IssuedCertRecord::append(jp, &harness_rec).await?;

        let machine = x0x::identity::MachineId([0x44; 32]);
        for kp in [&bob_agent_1, &bob_agent_2, &blocked_bob, &revoked_bob] {
            let cert = x0x::identity::AgentCertificate::issue(&bob_owner, kp)?;
            state
                .agent
                .insert_discovered_agent_for_testing(discovered_peer_entry(
                    kp,
                    machine,
                    Some(cert),
                    Some(bob_user),
                    now_secs,
                ))
                .await;
        }
        let carol_cert = x0x::identity::AgentCertificate::issue(&carol_owner, &carol_agent)?;
        state
            .agent
            .insert_discovered_agent_for_testing(discovered_peer_entry(
                &carol_agent,
                machine,
                Some(carol_cert),
                Some(carol_user),
                now_secs,
            ))
            .await;
        // Peer currently in discovery cache without an announced user certificate: must fail closed for Grantee::User.
        state
            .agent
            .insert_discovered_agent_for_testing(discovered_peer_entry(
                &unannounced_bob,
                machine,
                None,
                None,
                now_secs,
            ))
            .await;

        state
            .contacts
            .write()
            .await
            .set_trust(&blocked_bob.agent_id(), x0x::contacts::TrustLevel::Blocked);
        let rev_rec = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Agent(revoked_bob.agent_id()),
            revoked_bob.public_key(),
            revoked_bob.secret_key(),
            now_secs,
            None,
        )?;
        state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(rev_rec, None)?;

        enqueue_test_dm_request(
            &state,
            &bob_agent_1,
            machine,
            &bob_user,
            [0x01; 16],
            b"bob1-a",
            now_ms,
        );
        enqueue_test_dm_request(
            &state,
            &bob_agent_1,
            machine,
            &bob_user,
            [0x02; 16],
            b"bob1-b",
            now_ms + 10,
        );
        enqueue_test_dm_request(
            &state,
            &bob_agent_2,
            machine,
            &bob_user,
            [0x03; 16],
            b"bob2-a",
            now_ms + 20,
        );
        enqueue_test_dm_request(
            &state,
            &blocked_bob,
            machine,
            &bob_user,
            [0x04; 16],
            b"blocked",
            now_ms + 30,
        );
        enqueue_test_dm_request(
            &state,
            &revoked_bob,
            machine,
            &bob_user,
            [0x05; 16],
            b"revoked",
            now_ms + 40,
        );
        enqueue_test_dm_request(
            &state,
            &unannounced_bob,
            machine,
            &bob_user,
            [0x06; 16],
            b"unannounced",
            now_ms + 50,
        );
        enqueue_test_dm_request(
            &state,
            &carol_agent,
            machine,
            &carol_user,
            [0x07; 16],
            b"carol",
            now_ms + 60,
        );

        let dur_req = |body: serde_json::Value| {
            Request::builder()
                .method("POST")
                .uri("/grants")
                .header("authorization", format!("Bearer {DURABLE}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let own_hex = hex::encode(state.agent.agent_id().as_bytes());
        let bob1_hex = hex::encode(bob_agent_1.agent_id().as_bytes());
        let bob2_hex = hex::encode(bob_agent_2.agent_id().as_bytes());

        // 1. Non-dm cap ("exec") releases nothing and omits released_count.
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_agent": bob1_hex,
                "agents": [own_hex],
                "caps": ["exec"],
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(json.get("released_count").is_none(), "{json}");

        // 2. Future not_before (not yet active) releases nothing.
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_agent": bob1_hex,
                "agents": [own_hex],
                "caps": ["dm"],
                "not_before": now_secs + 300,
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(json.get("released_count").is_none(), "{json}");

        // 3. Grant covering only a harness sub-agent (not local daemon) releases nothing.
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_agent": bob1_hex,
                "agents": [hex::encode(harness_only.agent_id().as_bytes())],
                "caps": ["dm"],
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(json.get("released_count").is_none(), "{json}");
        assert_eq!(state.dm_requests.count(now_ms + 100).unwrap(), 7);

        // 4. Active Grantee::Agent(bob_agent_1) dm grant releases only bob_agent_1's 2 DMs oldest-first.
        let mut live_rx = state.agent.subscribe_direct();
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_agent": bob1_hex,
                "agents": [own_hex],
                "caps": ["dm"],
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["released_count"], 2, "{json}");
        assert_eq!(live_rx.try_recv().unwrap().payload, b"bob1-a");
        assert_eq!(live_rx.try_recv().unwrap().payload, b"bob1-b");
        assert!(live_rx.try_recv().is_none());
        assert_ne!(
            state
                .contacts
                .read()
                .await
                .trust_level(&bob_agent_1.agent_id()),
            x0x::contacts::TrustLevel::Trusted,
            "grant release must not promote contact to Trusted"
        );
        let history_rows =
            state
                .agent
                .history()
                .unwrap()
                .store()
                .query(&x0x::history::HistoryQuery {
                    scope: Some(x0x::history::Scope::Dm(bob1_hex.clone())),
                    ..Default::default()
                })?;
        assert_eq!(history_rows.len(), 2);
        assert_eq!(state.dm_requests.count(now_ms + 100).unwrap(), 5);

        // 5. Active Grantee::User(bob_user) dm grant releases only bob_agent_2 (leaving blocked, revoked, unannounced, and carol queued).
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_user": hex::encode(bob_user.as_bytes()),
                "all_own_agents": true,
                "caps": ["dm"],
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["released_count"], 1, "{json}");
        assert_eq!(live_rx.try_recv().unwrap().payload, b"bob2-a");
        assert!(live_rx.try_recv().is_none());

        let remaining = state
            .dm_requests
            .list(None, None, 20, now_ms + 100)
            .unwrap();
        let remaining_senders: std::collections::BTreeSet<String> =
            remaining.into_iter().map(|r| r.sender_agent_id).collect();
        let expected_remaining: std::collections::BTreeSet<String> = [
            hex::encode(blocked_bob.agent_id().as_bytes()),
            hex::encode(revoked_bob.agent_id().as_bytes()),
            hex::encode(unannounced_bob.agent_id().as_bytes()),
            hex::encode(carol_agent.agent_id().as_bytes()),
        ]
        .into_iter()
        .collect();
        assert_eq!(remaining_senders, expected_remaining);
        assert!(!remaining_senders.contains(&bob2_hex));

        // 6. Re-issuing when 0 queued DMs match omits released_count.
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_agent": bob2_hex,
                "agents": [own_hex],
                "caps": ["dm"],
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(json.get("released_count").is_none(), "{json}");
        Ok(())
    }

    #[tokio::test]
    async fn grants_issue_session_and_rider_tokens_cannot_trigger_dm_release() -> anyhow::Result<()>
    {
        let (state, _dir) = owner_state_with_history().await?;
        let app = grants_router(Arc::clone(&state), true);
        let now_ms = crate::server::routes::direct_outbox::now_unix_ms();

        let sender = x0x::identity::AgentKeypair::generate()?;
        let sender_user = x0x::identity::UserId([0x77; 32]);
        let machine = x0x::identity::MachineId([0x88; 32]);
        enqueue_test_dm_request(
            &state,
            &sender,
            machine,
            &sender_user,
            [0xaa; 16],
            b"held-dm",
            now_ms,
        );

        let session = state.sessions.issue();
        let rider = {
            let mut store = state.rider_tokens.lock().await;
            let (token, _record) = store
                .issue(
                    "aa".repeat(32),
                    Vec::new(),
                    None,
                    60,
                    String::new(),
                    None,
                    None,
                    crate::server::rider_auth::unix_now_secs(),
                    Vec::new(),
                )
                .await
                .map_err(|e| anyhow::anyhow!("rider token issue: {e}"))?;
            token
        };

        let mut live_rx = state.agent.subscribe_direct();
        let body = serde_json::json!({
            "grantee_agent": hex::encode(sender.agent_id().as_bytes()),
            "all_own_agents": true,
            "caps": ["dm"],
            "ttl_secs": 3600,
            "include_names": false,
        })
        .to_string();
        for bearer in [session.as_str(), rider.as_str()] {
            let req = Request::builder()
                .method("POST")
                .uri("/grants")
                .header("authorization", format!("Bearer {bearer}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.clone()))?;
            let (status, json) = send(&app, req).await?;
            assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        }

        // Defense-in-depth: even if release_queued_dms_for_grant were called directly
        // with a non-durable owner or rider ActorContext, it refuses to release.
        let synthetic_grant = state
            .agent
            .issue_share_grant(
                x0x::share_grant::Grantee::Agent(sender.agent_id()),
                vec![state.agent.agent_id()],
                vec![x0x::share_grant::ShareCap::Dm],
                unix_now_secs().saturating_sub(5),
                unix_now_secs() + 3600,
            )
            .await?;
        for non_durable in [
            ActorContext::Owner { durable: false },
            ActorContext::Rider {
                sub_agent_id: "bb".repeat(32),
                token_id: 1,
                token_hash: "cc".repeat(32),
                groups: Vec::new(),
                scopes: Vec::new(),
                stores: Vec::new(),
            },
        ] {
            let count = super::super::direct::release_queued_dms_for_grant(
                &state,
                &non_durable,
                &synthetic_grant,
            )
            .await;
            assert_eq!(count, 0);
        }
        assert_eq!(state.dm_requests.count(now_ms + 100).unwrap(), 1);
        assert!(live_rx.try_recv().is_none());

        // Durable owner token POST /grants releases the queued DM.
        let dur = Request::builder()
            .method("POST")
            .uri("/grants")
            .header("authorization", format!("Bearer {DURABLE}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body))?;
        let (status, json) = send(&app, dur).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["released_count"], 1, "{json}");
        assert_eq!(live_rx.try_recv().unwrap().payload, b"held-dm");
        assert_eq!(state.dm_requests.count(now_ms + 100).unwrap(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn grants_issue_release_gate_rejects_expired_user_cert_uncached_user_and_unauthenticated_agent(
    ) -> anyhow::Result<()> {
        let (state, _dir) = owner_state_with_history().await?;
        let app = grants_router(Arc::clone(&state), true);
        let now_secs = unix_now_secs();
        let now_ms = crate::server::routes::direct_outbox::now_unix_ms();

        let bob_owner = x0x::identity::UserKeypair::from_seed(&[0xB2; 32])?;
        let bob_user = bob_owner.user_id();
        let machine_a = x0x::identity::MachineId([0x44; 32]);
        let machine_b = x0x::identity::MachineId([0x45; 32]);

        let valid_bob = x0x::identity::AgentKeypair::generate()?;
        let expired_bob = x0x::identity::AgentKeypair::generate()?;
        let uncached_bob = x0x::identity::AgentKeypair::generate()?;
        let claim_agent = x0x::identity::AgentKeypair::generate()?;
        let mismatched_agent = x0x::identity::AgentKeypair::generate()?;

        let valid_cert = x0x::identity::AgentCertificate::issue(&bob_owner, &valid_bob)?;
        state
            .agent
            .insert_discovered_agent_for_testing(discovered_peer_entry(
                &valid_bob,
                machine_a,
                Some(valid_cert),
                Some(bob_user),
                now_secs,
            ))
            .await;

        let expired_cert = x0x::identity::AgentCertificate::issue_with_expiry(
            &bob_owner,
            &expired_bob,
            Some(now_secs.saturating_sub(x0x::identity::EXPIRY_CLOCK_SKEW_SECS + 60)),
        )?;
        state
            .agent
            .insert_discovered_agent_for_testing(discovered_peer_entry(
                &expired_bob,
                machine_a,
                Some(expired_cert),
                Some(bob_user),
                now_secs,
            ))
            .await;

        // `uncached_bob` is intentionally omitted from discovery cache (and evidence is None).
        // Even with origin_authenticated: true and sender_user_id == bob_user, Grantee::User must fail closed.

        // `mismatched_agent` has an authenticated machine binding to `machine_b`, while the queued row claims `machine_a`.
        state
            .agent
            .record_authenticated_machine_binding_for_testing(
                mismatched_agent.agent_id(),
                machine_b,
            )
            .await;

        enqueue_test_dm_request(
            &state,
            &valid_bob,
            machine_a,
            &bob_user,
            [0x11; 16],
            b"valid-bob",
            now_ms,
        );
        enqueue_test_dm_request(
            &state,
            &expired_bob,
            machine_a,
            &bob_user,
            [0x12; 16],
            b"expired-bob",
            now_ms + 10,
        );
        enqueue_test_dm_request(
            &state,
            &uncached_bob,
            machine_a,
            &bob_user,
            [0x13; 16],
            b"uncached-bob",
            now_ms + 20,
        );
        state
            .dm_requests
            .enqueue(
                x0x::dm_requests::NewDmRequest {
                    request_id: [0x14; 16],
                    sender_agent_id: hex::encode(claim_agent.agent_id().0),
                    sender_machine_id: hex::encode(machine_a.0),
                    sender_user_id: String::new(),
                    origin_authenticated: false,
                    sender_pubkey: claim_agent.public_key().as_bytes().to_vec(),
                    payload: b"claim-only".to_vec(),
                    content_type: "text/plain".to_string(),
                    received_at_ms: now_ms + 30,
                    protocol_version: 2,
                },
                now_ms + 30,
            )
            .expect("enqueue claim");
        enqueue_test_dm_request(
            &state,
            &mismatched_agent,
            machine_a,
            &bob_user,
            [0x15; 16],
            b"mismatch-machine",
            now_ms + 40,
        );

        let dur_req = |body: serde_json::Value| {
            Request::builder()
                .method("POST")
                .uri("/grants")
                .header("authorization", format!("Bearer {DURABLE}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let own_hex = hex::encode(state.agent.agent_id().as_bytes());
        let mut live_rx = state.agent.subscribe_direct();

        // 1. Grantee::User(bob_user) releases ONLY `valid_bob`; expired & uncached stay queued.
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_user": hex::encode(bob_user.as_bytes()),
                "agents": [own_hex],
                "caps": ["dm"],
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["released_count"], 1, "{json}");
        assert_eq!(live_rx.try_recv().unwrap().payload, b"valid-bob");
        assert!(live_rx.try_recv().is_none());

        // 2. Grantee::Agent(claim_agent) must NOT release `origin_authenticated: false`.
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_agent": hex::encode(claim_agent.agent_id().as_bytes()),
                "agents": [own_hex],
                "caps": ["dm"],
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(json.get("released_count").is_none(), "{json}");
        assert!(live_rx.try_recv().is_none());

        // 3. Grantee::Agent(mismatched_agent) must NOT release when authenticated machine binding differs.
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_agent": hex::encode(mismatched_agent.agent_id().as_bytes()),
                "agents": [own_hex],
                "caps": ["dm"],
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(json.get("released_count").is_none(), "{json}");
        assert!(live_rx.try_recv().is_none());

        let remaining = state
            .dm_requests
            .list(None, None, 20, now_ms + 100)
            .unwrap();
        let remaining_senders: std::collections::BTreeSet<String> =
            remaining.into_iter().map(|r| r.sender_agent_id).collect();
        let expected_remaining: std::collections::BTreeSet<String> = [
            hex::encode(expired_bob.agent_id().as_bytes()),
            hex::encode(uncached_bob.agent_id().as_bytes()),
            hex::encode(claim_agent.agent_id().as_bytes()),
            hex::encode(mismatched_agent.agent_id().as_bytes()),
        ]
        .into_iter()
        .collect();
        assert_eq!(remaining_senders, expected_remaining);
        Ok(())
    }

    #[tokio::test]
    async fn grants_issue_rejects_revoked_explicit_agent_with_all_own_agents() -> anyhow::Result<()>
    {
        let (state, _dir) = owner_state_with_history().await?;
        let app = grants_router(Arc::clone(&state), true);
        let now_secs = unix_now_secs();

        let owner_user = state.agent.user_id().unwrap();
        let revoked_harness = x0x::identity::AgentKeypair::generate()?;
        let owner_cert = x0x::identity::AgentCertificate::issue(
            &x0x::identity::UserKeypair::from_seed(&[0x39; 32])?,
            &revoked_harness,
        )?;
        let jp = state.agent.cert_journal_path().unwrap();
        let rec = x0x::profile::IssuedCertRecord::from_cert_with_mode(
            &owner_user,
            &owner_cert,
            x0x::profile::CertMode::Acp,
            Some("claude".to_string()),
        )
        .unwrap();
        x0x::profile::IssuedCertRecord::append(jp, &rec).await?;

        let rev_rec = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Agent(revoked_harness.agent_id()),
            revoked_harness.public_key(),
            revoked_harness.secret_key(),
            now_secs,
            Some("compromised harness".to_string()),
        )?;
        state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(rev_rec, None)?;

        let grantee = x0x::identity::UserKeypair::from_seed(&[0xD1; 32])?.user_id();
        let revoked_hex = hex::encode(revoked_harness.agent_id().as_bytes());
        let grantee_hex = hex::encode(grantee.as_bytes());

        let dur_req = |body: serde_json::Value| {
            Request::builder()
                .method("POST")
                .uri("/grants")
                .header("authorization", format!("Bearer {DURABLE}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };

        // 1. `all_own_agents: true` + explicit revoked agent must fail 400 and issue no grant.
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_user": grantee_hex,
                "all_own_agents": true,
                "agents": [revoked_hex],
                "caps": ["dm"],
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert!(
            json["error"].as_str().unwrap_or("").contains("revoked"),
            "{json}"
        );

        // 2. `all_own_agents: false` + explicit revoked agent must fail 400 and issue no grant.
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_user": grantee_hex,
                "all_own_agents": false,
                "agents": [revoked_hex],
                "caps": ["dm"],
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert!(
            json["error"].as_str().unwrap_or("").contains("revoked"),
            "{json}"
        );
        assert!(
            state
                .agent
                .share_grant_store()
                .unwrap()
                .grants(x0x::share_grant::GrantRole::Issued)
                .is_empty(),
            "revoked explicit agent must never issue a grant"
        );

        // 3. `all_own_agents: true` omitting the revoked agent succeeds, excludes it, and reports reason=revoked.
        let (status, json) = send(
            &app,
            dur_req(serde_json::json!({
                "grantee_user": grantee_hex,
                "all_own_agents": true,
                "caps": ["dm"],
                "ttl_secs": 3600,
                "include_names": false,
            })),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        let skipped = json["skipped_agents"].as_array().expect("skipped_agents");
        assert!(
            skipped
                .iter()
                .any(|s| s["agent_id"] == revoked_hex && s["reason"] == "revoked"),
            "{skipped:?}"
        );
        let granted_agents = json["grant"]["agents"].as_array().expect("grant.agents");
        assert!(
            !granted_agents.iter().any(|a| a == &revoked_hex),
            "{granted_agents:?}"
        );
        Ok(())
    }

    #[test]
    fn queued_capability_delivery_hint_fires_only_for_queued_share_grant_advert_waits() {
        let delivered = vec![x0x::share_grant::GrantDelivery {
            agent: "aa".repeat(32),
            delivered: true,
            queued: false,
            error: None,
            refused: None,
            envelope: "v2",
        }];
        assert!(queued_capability_delivery_hint(&delivered).is_none());

        let pending_cap = vec![x0x::share_grant::GrantDelivery {
            agent: "aa".repeat(32),
            delivered: false,
            queued: true,
            error: Some("recipient_capability_pending: share_grant_v1".to_string()),
            refused: None,
            envelope: "v1",
        }];
        let hint = queued_capability_delivery_hint(&pending_cap)
            .expect("queued share_grant_v1 wait should produce delivery_hint");
        assert!(hint.contains("share_grant_v1"), "{hint}");
        assert!(hint.contains("queued for automatic delivery"), "{hint}");

        let upgrade_needed = vec![x0x::share_grant::GrantDelivery {
            agent: "aa".repeat(32),
            delivered: false,
            queued: true,
            error: Some("recipient_upgrade_required: share_grant_v1".to_string()),
            refused: None,
            envelope: "v1",
        }];
        assert!(queued_capability_delivery_hint(&upgrade_needed).is_none());
    }

    #[tokio::test]
    async fn xx312_g1_grant_revoked_event_still_fires_before_cap_eviction() -> anyhow::Result<()> {
        let (state, _dir) = owner_state().await?;
        let app = grants_router(Arc::clone(&state), false);
        let mut events = state.broadcast_tx.subscribe();
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let bridge =
            crate::server::push_bridges::spawn_revocation_bridge(Arc::clone(&state), shutdown_rx)
                .await;

        let foreign_owner = x0x::identity::UserKeypair::generate()?;
        let shared_agent = AgentId([0x77; 32]);
        let now = unix_now_secs();
        let mut first_grant = None;
        for i in 0..x0x::share_grant::MAX_RECEIVED_GRANTS_PER_OWNER {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let grant = ShareGrant::sign(
                &foreign_owner,
                id,
                Grantee::Agent(state.agent.agent_id()),
                vec![shared_agent],
                vec![ShareCap::Dm],
                now - 60,
                now + 3600,
            )?;
            if i == 0 {
                first_grant = Some(grant.clone());
            }
            let typed = x0x::dm_inbox::DmTypedPayload {
                sender: shared_agent,
                machine_id: x0x::identity::MachineId([0x88; 32]),
                payload: grant.to_dm_payload()?,
                verified: true,
                trust_decision: None,
                received_at_unix_ms: now * 1000,
                request_id: [i as u8; 16],
                completion: None,
            };
            let outcome = crate::server::dispatch_share_grant_typed(&state, typed).await;
            assert_eq!(
                outcome,
                Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Inserted)
            );
        }

        let first_grant = first_grant.expect("first received grant");
        let record = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::ShareGrant(x0x::revocation::ShareGrantRevocation {
                grant_id: first_grant.grant_id,
                owner: foreign_owner.user_id(),
                grant_expiry: first_grant.expiry,
            }),
            foreign_owner.public_key(),
            foreign_owner.secret_key(),
            now,
            None,
        )?;
        state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert_at(record, None, now)?;

        let event = next_event(&mut events, GRANT_REVOKED_EVENT).await?;
        assert_eq!(event["grant_id"], hex::encode(first_grant.grant_id));
        assert_eq!(
            event["owner"],
            hex::encode(foreign_owner.user_id().as_bytes())
        );
        assert_eq!(event["role"], "received");
        bridge.abort();

        let grant_33 = ShareGrant::sign(
            &foreign_owner,
            [0xAB; 32],
            Grantee::Agent(state.agent.agent_id()),
            vec![shared_agent],
            vec![ShareCap::Dm],
            now - 60,
            now + 3600,
        )?;
        let typed_33 = x0x::dm_inbox::DmTypedPayload {
            sender: shared_agent,
            machine_id: x0x::identity::MachineId([0x88; 32]),
            payload: grant_33.to_dm_payload()?,
            verified: true,
            trust_decision: None,
            received_at_unix_ms: now * 1000,
            request_id: [0xAB; 16],
            completion: None,
        };
        assert_eq!(
            crate::server::dispatch_share_grant_typed(&state, typed_33).await,
            Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Inserted)
        );

        let (status, json) = send(&app, owner_req("GET", "/grants/received", "")?).await?;
        assert_eq!(status, StatusCode::OK, "{json}");
        let rows = json["grants"].as_array().expect("grants array");
        assert_eq!(rows.len(), x0x::share_grant::MAX_RECEIVED_GRANTS_PER_OWNER);
        let revoked_hex = hex::encode(first_grant.grant_id);
        let grant_33_hex = hex::encode(grant_33.grant_id);
        assert!(!rows.iter().any(|r| r["grant_id"] == revoked_hex));
        assert!(rows.iter().any(|r| r["grant_id"] == grant_33_hex));

        let replay_typed = x0x::dm_inbox::DmTypedPayload {
            sender: shared_agent,
            machine_id: x0x::identity::MachineId([0x88; 32]),
            payload: first_grant.to_dm_payload()?,
            verified: true,
            trust_decision: None,
            received_at_unix_ms: now * 1000,
            request_id: [0xAC; 16],
            completion: None,
        };
        let replay = crate::server::dispatch_share_grant_typed(&state, replay_typed).await;
        assert!(
            matches!(&replay, Err(msg) if msg.contains("revoked")),
            "replayed evicted grant must be refused: {replay:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn xx312_g1_grant_revoked_event_fires_once_when_evicted_before_emit() -> anyhow::Result<()>
    {
        let (state, _dir) = owner_state().await?;
        let mut events = state.broadcast_tx.subscribe();
        let mut rev_rx = state.agent.subscribe_revocation_events();

        let foreign_owner = x0x::identity::UserKeypair::generate()?;
        let shared_agent = AgentId([0x77; 32]);
        let now = unix_now_secs();
        let mut first_grant = None;
        for i in 0..x0x::share_grant::MAX_RECEIVED_GRANTS_PER_OWNER {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let grant = ShareGrant::sign(
                &foreign_owner,
                id,
                Grantee::Agent(state.agent.agent_id()),
                vec![shared_agent],
                vec![ShareCap::Dm],
                now - 60,
                now + 3600,
            )?;
            if i == 0 {
                first_grant = Some(grant.clone());
            }
            let typed = x0x::dm_inbox::DmTypedPayload {
                sender: shared_agent,
                machine_id: x0x::identity::MachineId([0x88; 32]),
                payload: grant.to_dm_payload()?,
                verified: true,
                trust_decision: None,
                received_at_unix_ms: now * 1000,
                request_id: [i as u8; 16],
                completion: None,
            };
            assert_eq!(
                crate::server::dispatch_share_grant_typed(&state, typed).await,
                Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Inserted)
            );
        }

        // Drain grant.received events from seeding so only post-revocation events remain.
        while events.try_recv().is_ok() {}

        let first_grant = first_grant.expect("first received grant");
        let record = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::ShareGrant(x0x::revocation::ShareGrantRevocation {
                grant_id: first_grant.grant_id,
                owner: foreign_owner.user_id(),
                grant_expiry: first_grant.expiry,
            }),
            foreign_owner.public_key(),
            foreign_owner.secret_key(),
            now,
            None,
        )?;
        // 1. Record the revocation without running the bridge yet.
        state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert_at(record, None, now)?;

        // 2. Evict the revoked grant at the per-owner cap before emit_grant_revoked runs.
        let grant_33 = ShareGrant::sign(
            &foreign_owner,
            [0xAD; 32],
            Grantee::Agent(state.agent.agent_id()),
            vec![shared_agent],
            vec![ShareCap::Dm],
            now - 60,
            now + 3600,
        )?;
        let typed_33 = x0x::dm_inbox::DmTypedPayload {
            sender: shared_agent,
            machine_id: x0x::identity::MachineId([0x88; 32]),
            payload: grant_33.to_dm_payload()?,
            verified: true,
            trust_decision: None,
            received_at_unix_ms: now * 1000,
            request_id: [0xAD; 16],
            completion: None,
        };
        assert_eq!(
            crate::server::dispatch_share_grant_typed(&state, typed_33).await,
            Ok(x0x::dm_inbox::DmTypedPayloadCompletion::Inserted)
        );

        let store = state.agent.share_grant_store().expect("share grant store");
        let received = store.grants(GrantRole::Received);
        assert!(
            !received.iter().any(|g| g.grant_id == first_grant.grant_id),
            "revoked grant must already be evicted before emit runs"
        );
        assert!(
            received.iter().any(|g| g.grant_id == grant_33.grant_id),
            "33rd grant must be stored"
        );

        // Drain the grant.received event for grant_33 and confirm grant.revoked has not fired yet.
        while let Ok(ev) = events.try_recv() {
            assert_ne!(
                ev.event_type, GRANT_REVOKED_EVENT,
                "grant.revoked must not fire before the revocation bridge emit path runs"
            );
        }

        // 3. Now run the queued revocation bridge emit path after cap eviction.
        let queued = rev_rx.try_recv()?;
        let record = match queued {
            x0x::revocation::RevocationLocalEvent::Revoked { record } => record,
            other => anyhow::bail!("expected Revoked event, got {other:?}"),
        };
        let x0x::revocation::RevokedSubject::ShareGrant(revoked) = &record.subject else {
            anyhow::bail!("expected ShareGrant revocation subject");
        };
        emit_grant_revoked(&state, revoked, record.revoked_at);

        let ev = events.try_recv()?;
        assert_eq!(ev.event_type, GRANT_REVOKED_EVENT);
        assert_eq!(ev.data["grant_id"], hex::encode(first_grant.grant_id));
        assert_eq!(
            ev.data["owner"],
            hex::encode(foreign_owner.user_id().as_bytes())
        );
        assert_eq!(ev.data["role"], "received");
        assert_eq!(ev.data["revoked_at"], now);
        assert!(
            events.try_recv().is_err(),
            "grant.revoked must fire exactly once"
        );

        // Calling emit again after consumption must not emit a duplicate.
        emit_grant_revoked(&state, revoked, record.revoked_at);
        assert!(
            events.try_recv().is_err(),
            "consumed evicted revocation must not emit a second time"
        );
        Ok(())
    }
}
