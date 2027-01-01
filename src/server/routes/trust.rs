//! Route handlers (`category: "trust"` in `src/api/mod.rs`).
//!
//! Extracted verbatim from `src/server/mod.rs` as part of the #125 / WS1.4
//! server decomposition. The router registrations stay in the parent module.

use super::super::state::AppState;
use super::super::{bad_request, parse_agent_id_hex};
use crate as x0x;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::sync::Arc;
use x0x::identity::MachineId;
use x0x::owner_sync::SyncError;
use x0x::user_trust::{
    parse_user_trust_key, user_trust_version, UserTrustState, USER_TRUST_ACTIVE_ALLOW_SOFT_CAP,
    USER_TRUST_MAX_LABEL_BYTES,
};

/// POST /trust/evaluate request body.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct EvaluateTrustRequest {
    /// Agent ID as hex string.
    agent_id: String,
    /// Machine ID as hex string.
    machine_id: String,
}

/// POST /trust/evaluate — evaluate trust decision for an (agent, machine) pair.
pub(in crate::server) async fn evaluate_trust(
    State(state): State<Arc<AppState>>,
    Json(req): Json<EvaluateTrustRequest>,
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

    let machine_bytes = match hex::decode(&req.machine_id) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
        _ => {
            return bad_request("invalid machine_id hex");
        }
    };
    let machine_id = MachineId(machine_bytes);

    let store = state.contacts.read().await;
    let evaluator = x0x::trust::TrustEvaluator::new(&store);
    let ctx = x0x::trust::TrustContext {
        agent_id: &agent_id,
        machine_id: &machine_id,
    };
    let decision = evaluator.evaluate(&ctx);

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "decision": format!("{:?}", decision)
        })),
    )
}

#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct ListUserTrustQuery {
    #[serde(default)]
    include_removed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum UserTrustPutState {
    Allowed,
    Blocked,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PutUserTrustBody {
    state: UserTrustPutState,
    #[serde(default)]
    label: Option<String>,
}

fn trust_error(status: StatusCode, error: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "error": error.into(),
        })),
    )
        .into_response()
}

fn user_trust_state_name(state: &UserTrustState) -> &'static str {
    match state {
        UserTrustState::Allowed { .. } => "allowed",
        UserTrustState::Blocked { .. } => "blocked",
        UserTrustState::Removed { .. } => "removed",
    }
}

pub(in crate::server) fn user_trust_sync_error(err: SyncError) -> Response {
    match err {
        SyncError::StoreLimit(msg) => trust_error(StatusCode::INSUFFICIENT_STORAGE, msg),
        SyncError::MalformedFrame(msg) if msg.contains("TrustQuotaExceeded") => {
            trust_error(StatusCode::TOO_MANY_REQUESTS, "trust_quota_exceeded")
        }
        SyncError::MalformedFrame(msg) => trust_error(StatusCode::BAD_REQUEST, msg),
        other => trust_error(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    }
}

fn require_durable_owner(actor: &crate::server::rider_auth::ActorContext) -> Option<Response> {
    if !actor.is_durable_owner() {
        return Some(trust_error(
            StatusCode::FORBIDDEN,
            "owner-admin endpoints require the durable API token (not a session token)",
        ));
    }
    None
}

#[allow(clippy::result_large_err)]
fn require_owner_sync_and_key(
    state: &AppState,
) -> Result<
    (
        &x0x::owner_sync::OwnerSyncService,
        &x0x::identity::UserKeypair,
    ),
    Response,
> {
    let Some(sync) = state.owner_sync.as_ref() else {
        return Err(trust_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "owner_sync is unavailable",
        ));
    };
    let Some(owner) = state.agent.identity().user_keypair() else {
        return Err(trust_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "owner user.key is unavailable",
        ));
    };
    Ok((sync.as_ref(), owner))
}

#[allow(clippy::result_large_err)]
fn validate_label(label: Option<&str>) -> Result<(), Response> {
    if let Some(l) = label {
        if l.len() > USER_TRUST_MAX_LABEL_BYTES || l.chars().any(char::is_control) {
            return Err(trust_error(
                StatusCode::BAD_REQUEST,
                "user trust label is too long or has control characters",
            ));
        }
    }
    Ok(())
}

/// `GET /trust/users` — list synced per-human allow/block decisions.
pub(in crate::server) async fn list_user_trust(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Query(query): Query<ListUserTrustQuery>,
) -> Response {
    if let Some(resp) = require_durable_owner(&actor) {
        return resp;
    }
    let Some(sync) = state.owner_sync.as_ref() else {
        return trust_error(StatusCode::SERVICE_UNAVAILABLE, "owner_sync is unavailable");
    };

    let index = sync.store().user_trust_index().await;
    let active_allows = index.active_allows();
    let users: Vec<serde_json::Value> = index
        .values()
        .filter(|entry| query.include_removed || !matches!(entry, UserTrustState::Removed { .. }))
        .map(|entry| {
            serde_json::json!({
                "user_id": hex::encode(entry.user_id()),
                "state": user_trust_state_name(entry),
                "label": entry.label(),
                "updated_at_ms": entry.t_ms(),
                "version": user_trust_version(entry).unwrap_or(0),
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "active_allows": active_allows,
            "active_allow_soft_cap": USER_TRUST_ACTIVE_ALLOW_SOFT_CAP,
            "users": users,
        })),
    )
        .into_response()
}

/// `PUT /trust/users/:user_id` — allow or block a human across the owner's machines.
pub(in crate::server) async fn put_user_trust(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Path(user_id_hex): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    if let Some(resp) = require_durable_owner(&actor) {
        return resp;
    }
    let user_id = match parse_user_trust_key(&user_id_hex) {
        Ok(id) => id,
        Err(_) => {
            return trust_error(
                StatusCode::BAD_REQUEST,
                "user_id must be 64 lowercase hex characters",
            );
        }
    };
    let req: PutUserTrustBody = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(err) => return trust_error(StatusCode::BAD_REQUEST, format!("invalid body: {err}")),
    };
    if let Err(resp) = validate_label(req.label.as_deref()) {
        return resp;
    }
    let (sync, owner) = match require_owner_sync_and_key(&state) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };

    let desired = match req.state {
        UserTrustPutState::Allowed => UserTrustState::Allowed {
            user_id,
            label: req.label.clone(),
            allowed_at_ms: 0,
        },
        UserTrustPutState::Blocked => UserTrustState::Blocked {
            user_id,
            label: req.label.clone(),
            blocked_at_ms: 0,
        },
    };

    let minted = match sync
        .store()
        .mint_user_trust(&desired, owner, state.agent.machine_id())
        .await
    {
        Ok(record) => record,
        Err(err) => return user_trust_sync_error(err),
    };

    let (changed, effective_state) = match minted {
        Some(record) => match record.value {
            x0x::owner_sync::SyncValue::UserTrust { state: s } => (true, s),
            _ => {
                return trust_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "unexpected record kind minted for user trust",
                );
            }
        },
        None => {
            let index = sync.store().user_trust_index().await;
            let Some(existing) = index.get(&user_id).cloned() else {
                return trust_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "existing user trust record missing after no-op mint",
                );
            };
            (false, existing)
        }
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "user_id": user_id_hex,
            "state": user_trust_state_name(&effective_state),
            "label": effective_state.label(),
            "updated_at_ms": effective_state.t_ms(),
            "version": user_trust_version(&effective_state).unwrap_or(0),
            "changed": changed,
        })),
    )
        .into_response()
}

/// `DELETE /trust/users/:user_id` — mint a `Removed` tombstone for a human.
pub(in crate::server) async fn delete_user_trust(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Path(user_id_hex): Path<String>,
) -> Response {
    if let Some(resp) = require_durable_owner(&actor) {
        return resp;
    }
    let user_id = match parse_user_trust_key(&user_id_hex) {
        Ok(id) => id,
        Err(_) => {
            return trust_error(
                StatusCode::BAD_REQUEST,
                "user_id must be 64 lowercase hex characters",
            );
        }
    };
    let (sync, owner) = match require_owner_sync_and_key(&state) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };

    let desired = UserTrustState::Removed {
        user_id,
        deleted_at_ms: 0,
    };

    let minted = match sync
        .store()
        .mint_user_trust(&desired, owner, state.agent.machine_id())
        .await
    {
        Ok(record) => record,
        Err(err) => return user_trust_sync_error(err),
    };

    let (changed, effective_state) = match minted {
        Some(record) => match record.value {
            x0x::owner_sync::SyncValue::UserTrust { state: s } => (true, s),
            _ => {
                return trust_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "unexpected record kind minted for user trust",
                );
            }
        },
        None => {
            let index = sync.store().user_trust_index().await;
            let Some(existing) = index.get(&user_id).cloned() else {
                return trust_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "existing user trust record missing after no-op delete",
                );
            };
            (false, existing)
        }
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "user_id": user_id_hex,
            "state": "removed",
            "updated_at_ms": effective_state.t_ms(),
            "version": user_trust_version(&effective_state).unwrap_or(0),
            "changed": changed,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::rider_auth::ActorContext;
    use axum::body::Bytes;

    async fn read_json(resp: Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let val = serde_json::from_slice(&bytes).unwrap();
        (status, val)
    }

    fn human_hex(seed: u8) -> String {
        hex::encode([seed; 32])
    }

    fn human_hex_u16(n: u16) -> String {
        let mut id = [0u8; 32];
        id[0..2].copy_from_slice(&n.to_be_bytes());
        id[31] = 1;
        hex::encode(id)
    }

    #[tokio::test]
    async fn user_trust_crud_validation_auth_idempotency_and_tombstone() {
        let tmp = tempfile::tempdir().unwrap();
        let state =
            super::super::identity::revocation_persistence_tests::state_at(tmp.path()).await;
        let owner_hex = hex::encode(state.agent.identity().user_keypair().unwrap().user_id().0);
        let h1 = human_hex(0x11);
        let session = ActorContext::Owner { durable: false };
        let durable = ActorContext::Owner { durable: true };

        // Auth checks: non-durable denied 403.
        assert_eq!(
            list_user_trust(
                State(Arc::clone(&state)),
                Extension(session.clone()),
                Query(ListUserTrustQuery::default()),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            put_user_trust(
                State(Arc::clone(&state)),
                Extension(session.clone()),
                Path(h1.clone()),
                Bytes::from_static(br#"{"state":"allowed"}"#),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            delete_user_trust(
                State(Arc::clone(&state)),
                Extension(session),
                Path(h1.clone()),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        // Validation: uppercase hex, unknown field, invalid state, bad label, self user.
        assert_eq!(
            put_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Path(human_hex(0xab).to_ascii_uppercase()),
                Bytes::from_static(br#"{"state":"allowed"}"#),
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            put_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Path(h1.clone()),
                Bytes::from_static(br#"{"state":"allowed","extra":1}"#),
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            put_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Path(h1.clone()),
                Bytes::from_static(br#"{"state":"removed"}"#),
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            put_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Path(h1.clone()),
                Bytes::from_static(br#"{"state":"allowed","label":"bad\nlabel"}"#),
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            put_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Path(owner_hex),
                Bytes::from_static(br#"{"state":"allowed"}"#),
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );

        // Initial GET is empty.
        let (st, j) = read_json(
            list_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Query(ListUserTrustQuery::default()),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j["ok"], true);
        assert_eq!(j["active_allows"], 0);
        assert_eq!(j["active_allow_soft_cap"], USER_TRUST_ACTIVE_ALLOW_SOFT_CAP);
        assert_eq!(j["users"].as_array().unwrap().len(), 0);

        // PUT allowed -> changed: true.
        let (st, j1) = read_json(
            put_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Path(h1.clone()),
                Bytes::from_static(br#"{"state":"allowed","label":"Alice"}"#),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j1["ok"], true);
        assert_eq!(j1["user_id"], h1);
        assert_eq!(j1["state"], "allowed");
        assert_eq!(j1["label"], "Alice");
        assert_eq!(j1["changed"], true);

        // Repeat PUT same state + label -> idempotent changed: false.
        let (st, j2) = read_json(
            put_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Path(h1.clone()),
                Bytes::from_static(br#"{"state":"allowed","label":"Alice"}"#),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j2["changed"], false);
        assert_eq!(j2["version"], j1["version"]);

        // PUT blocked -> changed: true, active_allows drops to 0.
        let (st, j3) = read_json(
            put_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Path(h1.clone()),
                Bytes::from_static(br#"{"state":"blocked","label":"Alice"}"#),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j3["state"], "blocked");
        assert_eq!(j3["changed"], true);
        assert!(j3["version"].as_u64().unwrap() > j1["version"].as_u64().unwrap());

        // DELETE -> tombstone, hidden by default, shown when include_removed=true.
        let (st, j4) = read_json(
            delete_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Path(h1.clone()),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j4["state"], "removed");
        assert_eq!(j4["changed"], true);

        let (st, j5) = read_json(
            delete_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Path(h1.clone()),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j5["changed"], false);

        let (_, list_default) = read_json(
            list_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Query(ListUserTrustQuery {
                    include_removed: false,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(list_default["users"].as_array().unwrap().len(), 0);

        let (_, list_all) = read_json(
            list_user_trust(
                State(Arc::clone(&state)),
                Extension(durable),
                Query(ListUserTrustQuery {
                    include_removed: true,
                }),
            )
            .await,
        )
        .await;
        let users = list_all["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["user_id"], h1);
        assert_eq!(users[0]["state"], "removed");
    }

    #[tokio::test]
    async fn user_trust_soft_cap_returns_429() {
        let tmp = tempfile::tempdir().unwrap();
        let state =
            super::super::identity::revocation_persistence_tests::state_at(tmp.path()).await;
        let durable = ActorContext::Owner { durable: true };
        let sync = state.owner_sync.as_ref().unwrap();
        let owner = state.agent.identity().user_keypair().unwrap();
        let machine = state.agent.machine_id();

        for i in 0..USER_TRUST_ACTIVE_ALLOW_SOFT_CAP {
            let mut id = [0u8; 32];
            id[0..2].copy_from_slice(&(i as u16).to_be_bytes());
            id[31] = 1;
            sync.store()
                .mint_user_trust(
                    &UserTrustState::Allowed {
                        user_id: id,
                        label: None,
                        allowed_at_ms: 0,
                    },
                    owner,
                    machine,
                )
                .await
                .unwrap();
        }

        let extra = human_hex_u16(USER_TRUST_ACTIVE_ALLOW_SOFT_CAP as u16 + 10);
        let (st, j) = read_json(
            put_user_trust(
                State(Arc::clone(&state)),
                Extension(durable.clone()),
                Path(extra.clone()),
                Bytes::from_static(br#"{"state":"allowed"}"#),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(j["error"], "trust_quota_exceeded");

        // Block is still allowed even at the 512 allow cap.
        let (st, j_block) = read_json(
            put_user_trust(
                State(Arc::clone(&state)),
                Extension(durable),
                Path(extra),
                Bytes::from_static(br#"{"state":"blocked"}"#),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(j_block["state"], "blocked");
    }
}
