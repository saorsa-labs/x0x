//! Route handlers (`category: "groups"` in `src/api/mod.rs`).
//!
//! Extracted verbatim from `src/server/mod.rs` as part of the #125 / WS1.4
//! server decomposition. The router registrations stay in the parent module.

use super::super::state::AppState;
use super::super::{api_error, bad_request, not_found, parse_agent_id_hex};
use crate as x0x;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use std::sync::Arc;

/// POST /mls/groups request body.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct CreateMlsGroupRequest {
    /// Optional group ID as hex string. Random if omitted.
    pub(in crate::server) group_id: Option<String>,
}

/// POST /mls/groups/:id/members request body.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct AddMlsMemberRequest {
    /// Agent ID as 64-character hex string.
    pub(in crate::server) agent_id: String,
}

/// POST /mls/groups/:id/encrypt request body.
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub(in crate::server) struct MlsEncryptRequest {
    /// Base64-encoded plaintext.
    pub(in crate::server) payload: String,
}

/// POST /mls/groups/:id/decrypt request body.
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub(in crate::server) struct MlsDecryptRequest {
    /// Base64-encoded ciphertext.
    pub(in crate::server) ciphertext: String,
    /// Epoch used for encryption.
    pub(in crate::server) epoch: u64,
}

/// POST /mls/groups/:id/welcome request body.
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub(in crate::server) struct CreateWelcomeRequest {
    /// Invitee agent ID as hex string.
    pub(in crate::server) agent_id: String,
}

/// #1228: legacy MLS control is an owner-admin act. A session token is refused.
fn mls_requires_durable_owner(
    actor: &crate::server::rider_auth::ActorContext,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if actor.is_durable_owner() {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::FORBIDDEN,
            "MLS group control requires the durable API token (not a session token)",
        ))
    }
}

/// POST /mls/groups — create a new MLS group.
pub(in crate::server) async fn create_mls_group(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Json(req): Json<CreateMlsGroupRequest>,
) -> impl IntoResponse {
    if let Err(response) = mls_requires_durable_owner(&actor) {
        return response;
    }
    let group_id_bytes = match req.group_id {
        Some(hex_str) => match hex::decode(&hex_str) {
            Ok(bytes) => bytes,
            Err(e) => {
                return bad_request(format!("invalid hex: {e}"));
            }
        },
        None => {
            let mut bytes = vec![0u8; 32];
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut bytes);
            bytes
        }
    };

    let agent_id = state.agent.agent_id();
    let group_id_hex = hex::encode(&group_id_bytes);

    match x0x::mls::MlsGroup::new(group_id_bytes, agent_id).await {
        Ok(group) => {
            let epoch = group.current_epoch();
            let members: Vec<String> = group
                .members()
                .keys()
                .map(|id| hex::encode(id.as_bytes()))
                .collect();

            state
                .mls_groups
                .write()
                .await
                .insert(group_id_hex.clone(), group);
            save_mls_groups(&state).await;
            super::named_groups::lifecycle_events::emit_mls_keys_ready(
                &state,
                &group_id_hex,
                epoch,
            );

            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "ok": true,
                    "group_id": group_id_hex,
                    "epoch": epoch,
                    "members": members
                })),
            )
        }
        Err(e) => {
            tracing::error!("operation failed: {e}");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

/// GET /mls/groups — list all MLS groups.
pub(in crate::server) async fn list_mls_groups(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
) -> impl IntoResponse {
    if let Err(response) = mls_requires_durable_owner(&actor) {
        return response;
    }
    let groups = state.mls_groups.read().await;
    let entries: Vec<serde_json::Value> = groups
        .iter()
        .map(|(id, group)| {
            serde_json::json!({
                "group_id": id,
                "epoch": group.current_epoch(),
                "member_count": group.members().len()
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "groups": entries })),
    )
}

/// GET /mls/groups/:id — get details of a specific MLS group.
pub(in crate::server) async fn get_mls_group(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(response) = mls_requires_durable_owner(&actor) {
        return response;
    }
    let groups = state.mls_groups.read().await;
    let Some(group) = groups.get(&id) else {
        return not_found("group not found");
    };

    let members: Vec<String> = group
        .members()
        .keys()
        .map(|id| hex::encode(id.as_bytes()))
        .collect();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "group_id": id,
            "epoch": group.current_epoch(),
            "members": members
        })),
    )
}

/// POST /mls/groups/:id/members — add a member to a group.
pub(in crate::server) async fn add_mls_member(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Path(id): Path<String>,
    Json(req): Json<AddMlsMemberRequest>,
) -> impl IntoResponse {
    if let Err(response) = mls_requires_durable_owner(&actor) {
        return response;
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

    let mut groups = state.mls_groups.write().await;
    let Some(group) = groups.get_mut(&id) else {
        return not_found("group not found");
    };

    // add_member() auto-applies the commit internally (increments epoch).
    // Do NOT call apply_commit() again — it would fail with epoch mismatch.
    match group.add_member(agent_id).await {
        Ok(_commit) => {
            let epoch = group.current_epoch();
            let resp = (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "epoch": epoch,
                    "member_count": group.members().len()
                })),
            );
            drop(groups);
            save_mls_groups(&state).await;
            super::named_groups::lifecycle_events::emit_mls_epoch_changed(&state, &id, epoch);
            resp
        }
        Err(e) => {
            tracing::error!("add_mls_member failed: {e}");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "operation failed")
        }
    }
}

/// DELETE /mls/groups/:id/members/:agent_id — remove a member from a group.
pub(in crate::server) async fn remove_mls_member(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Path((id, agent_id_hex)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Err(response) = mls_requires_durable_owner(&actor) {
        return response;
    }
    let agent_id = match parse_agent_id_hex(&agent_id_hex) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    let mut groups = state.mls_groups.write().await;
    let Some(group) = groups.get_mut(&id) else {
        return not_found("group not found");
    };

    // remove_member() auto-applies the commit internally.
    match group.remove_member(agent_id).await {
        Ok(_commit) => {
            let epoch = group.current_epoch();
            let resp = (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "epoch": epoch,
                    "member_count": group.members().len()
                })),
            );
            drop(groups);
            save_mls_groups(&state).await;
            super::named_groups::lifecycle_events::emit_mls_epoch_changed(&state, &id, epoch);
            resp
        }
        Err(e) => {
            tracing::error!("remove_mls_member failed: {e}");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

/// Response for the retired legacy/demo MLS crypto routes.
fn legacy_mls_stub_retired() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::GONE,
        Json(serde_json::json!({
            "ok": false,
            "error": "legacy_mls_stub_retired",
            "detail": "this legacy/demo MLS stub endpoint was retired in v0.67 because it did not provide real confidentiality; use a named group with confidentiality mls_encrypted and POST /groups/:id/secure/encrypt, /groups/:id/secure/decrypt or /groups/:id/secure/send (CLI: x0x group secure-encrypt, x0x group secure-decrypt, x0x group send)"
        })),
    )
}

/// POST /mls/groups/:id/encrypt — retired in v0.67; always 410 Gone for the durable owner.
pub(in crate::server) async fn mls_encrypt(
    State(_state): State<Arc<AppState>>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Path(_id): Path<String>,
    Json(_req): Json<MlsEncryptRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    if let Err(response) = mls_requires_durable_owner(&actor) {
        return response;
    }
    legacy_mls_stub_retired()
}

/// POST /mls/groups/:id/decrypt — retired in v0.67; always 410 Gone for the durable owner.
pub(in crate::server) async fn mls_decrypt(
    State(_state): State<Arc<AppState>>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Path(_id): Path<String>,
    Json(_req): Json<MlsDecryptRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    if let Err(response) = mls_requires_durable_owner(&actor) {
        return response;
    }
    legacy_mls_stub_retired()
}

// ---------------------------------------------------------------------------
// Agent discovery & connectivity handlers
// ---------------------------------------------------------------------------

/// POST /mls/groups/:id/welcome — retired in v0.67; always 410 Gone for the durable owner.
pub(in crate::server) async fn create_mls_welcome(
    State(_state): State<Arc<AppState>>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Path(_id): Path<String>,
    Json(_req): Json<CreateWelcomeRequest>,
) -> impl IntoResponse {
    if let Err(response) = mls_requires_durable_owner(&actor) {
        return response;
    }
    legacy_mls_stub_retired()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TreeKEM join-result and Welcome blob pull handling
// ---------------------------------------------------------------------------

/// MLS groups are session-scoped — no persistence (saorsa-mls groups not serializable).
pub(in crate::server) async fn save_mls_groups(_state: &AppState) {
    // MLS groups backed by saorsa-mls are not serializable.
    // They are recreated each session.
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    use crate::server::rider_auth::ActorContext;

    async fn call_retired_routes(
        state: &Arc<AppState>,
        actor: &ActorContext,
        id: &str,
    ) -> Vec<(&'static str, StatusCode, serde_json::Value)> {
        let (encrypt_status, encrypt_body) = mls_encrypt(
            State(Arc::clone(state)),
            Extension(actor.clone()),
            Path(id.to_string()),
            Json(MlsEncryptRequest {
                payload: "c2VjcmV0".to_string(),
            }),
        )
        .await;
        let (decrypt_status, decrypt_body) = mls_decrypt(
            State(Arc::clone(state)),
            Extension(actor.clone()),
            Path(id.to_string()),
            Json(MlsDecryptRequest {
                ciphertext: "c2VjcmV0".to_string(),
                epoch: 0,
            }),
        )
        .await;
        let welcome = create_mls_welcome(
            State(Arc::clone(state)),
            Extension(actor.clone()),
            Path(id.to_string()),
            Json(CreateWelcomeRequest {
                agent_id: "cd".repeat(32),
            }),
        )
        .await
        .into_response();
        let welcome_status = welcome.status();
        let welcome_body = axum::body::to_bytes(welcome.into_body(), usize::MAX)
            .await
            .unwrap();
        vec![
            ("encrypt", encrypt_status, encrypt_body.0),
            ("decrypt", decrypt_status, decrypt_body.0),
            (
                "welcome",
                welcome_status,
                serde_json::from_slice(&welcome_body).unwrap(),
            ),
        ]
    }

    async fn assert_retired(state: &Arc<AppState>, id: &str) {
        let owner = ActorContext::Owner { durable: true };
        for (route, status, body) in call_retired_routes(state, &owner, id).await {
            assert_eq!(status, StatusCode::GONE, "{route} {id}: {body}");
            assert_eq!(body["ok"], false, "{route} {id}");
            assert_eq!(body["error"], "legacy_mls_stub_retired", "{route} {id}");
            let detail = body["detail"].as_str().unwrap();
            for named in [
                "v0.67",
                "mls_encrypted",
                "/groups/:id/secure/encrypt",
                "/groups/:id/secure/decrypt",
                "/groups/:id/secure/send",
            ] {
                assert!(detail.contains(named), "{route} detail omits {named}");
            }
            for leaked in ["ciphertext", "payload", "welcome", "epoch"] {
                assert!(body.get(leaked).is_none(), "{route} returned {leaked}");
            }
        }
    }

    async fn install_legacy_group(state: &Arc<AppState>, id: &str) {
        let group = x0x::mls::MlsGroup::new(hex::decode(id).unwrap(), state.agent.agent_id())
            .await
            .unwrap();
        state.mls_groups.write().await.insert(id.to_string(), group);
    }

    #[tokio::test]
    async fn legacy_mls_routes_are_410_for_the_durable_owner() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .unwrap();
        let existing = "ef".repeat(32);
        install_legacy_group(&state, &existing).await;
        assert_retired(&state, &existing).await;
        assert_retired(&state, "nonexistent").await;
    }

    #[tokio::test]
    async fn legacy_mls_routes_on_a_treekem_group_are_410() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .unwrap();
        let mls_group_id = "ab".repeat(32);
        let mut info = x0x::groups::GroupInfo::with_policy(
            "g".to_string(),
            String::new(),
            state.agent.agent_id(),
            mls_group_id.clone(),
            x0x::groups::GroupPolicy::default(),
        );
        info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
        let stable = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(mls_group_id.clone(), info);
        install_legacy_group(&state, &mls_group_id).await;
        for id in [mls_group_id, stable] {
            assert_retired(&state, &id).await;
        }
    }

    #[tokio::test]
    async fn legacy_mls_routes_refuse_a_session_actor_before_the_410() {
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .unwrap();
        let existing = "ef".repeat(32);
        install_legacy_group(&state, &existing).await;
        let session = ActorContext::Owner { durable: false };
        for id in [existing.as_str(), "nonexistent"] {
            for (route, status, body) in call_retired_routes(&state, &session, id).await {
                assert_eq!(status, StatusCode::FORBIDDEN, "{route} {id}: {body}");
                assert_ne!(body["error"], "legacy_mls_stub_retired", "{route} {id}");
            }
        }
    }
}
