//! Durable-owner-only HTTP handlers for `/disclosure/*` (#2477 Slice 1).

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use super::super::state::AppState;
use crate as x0x;
use x0x::disclosure::{
    DecidePromptError, DisclosureDecision, DisclosureScope, DisclosureStore, DisclosureTarget,
    ListPromptsError, MAX_PENDING_PROMPTS,
};

/// Query parameters for `GET /disclosure/prompts`.
#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct ListPromptsQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    peer_agent_id: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

/// Request body for `POST /disclosure/prompts/:id/decide`.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct DecidePromptRequest {
    decision: String,
    #[serde(default)]
    scope: Option<String>,
}

/// Query parameters for `GET /disclosure/policies`.
#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct ListPoliciesQuery {
    #[serde(default)]
    target_kind: Option<String>,
    #[serde(default)]
    decision: Option<String>,
}

/// Request body for `PUT /disclosure/policies/:target`.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct UpsertPolicyRequest {
    #[serde(default)]
    target_kind: Option<String>,
    decision: String,
}

/// Query parameters for `DELETE /disclosure/policies/:target`.
#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct DeletePolicyQuery {
    #[serde(default)]
    target_kind: Option<String>,
}

fn json_err(status: StatusCode, code: &str, detail: impl Into<String>) -> axum::response::Response {
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "error": code,
            "detail": detail.into(),
        })),
    )
        .into_response()
}

/// `GET /disclosure/prompts`
pub(in crate::server) async fn disclosure_prompts_list(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListPromptsQuery>,
) -> impl IntoResponse {
    let include_all = match query.status.as_deref() {
        None | Some("pending") => false,
        Some("all") => true,
        Some(other) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "invalid_status",
                format!("invalid status '{other}'; expected 'pending' or 'all'"),
            );
        }
    };
    let limit = query.limit.unwrap_or(MAX_PENDING_PROMPTS);
    let now_ms = DisclosureStore::now_ms();
    match state.disclosure_store.list_prompts(
        include_all,
        query.peer_agent_id.as_deref(),
        limit,
        now_ms,
    ) {
        Ok(prompts) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "prompts": prompts,
            })),
        )
            .into_response(),
        Err(ListPromptsError::InvalidInput(detail)) => {
            json_err(StatusCode::BAD_REQUEST, "invalid_request", detail)
        }
        Err(ListPromptsError::Io(detail)) => {
            json_err(StatusCode::INTERNAL_SERVER_ERROR, "storage_error", detail)
        }
    }
}

/// `POST /disclosure/prompts/:id/decide`
pub(in crate::server) async fn disclosure_prompt_decide(
    State(state): State<Arc<AppState>>,
    Path(prompt_id): Path<String>,
    Json(body): Json<DecidePromptRequest>,
) -> impl IntoResponse {
    let decision = match DisclosureDecision::parse(&body.decision) {
        Ok(d) => d,
        Err(detail) => return json_err(StatusCode::BAD_REQUEST, "invalid_decision", detail),
    };
    let scope = match body.scope.as_deref() {
        Some(raw) => match DisclosureScope::parse(raw) {
            Ok(s) => Some(s),
            Err(detail) => return json_err(StatusCode::BAD_REQUEST, "invalid_scope", detail),
        },
        None => None,
    };
    let now_ms = DisclosureStore::now_ms();
    match state
        .disclosure_store
        .decide_prompt(&prompt_id, decision, scope, now_ms)
    {
        Ok((prompt, policy)) => {
            if decision == DisclosureDecision::Allow {
                if let Ok(peer_bytes) = hex::decode(&prompt.peer_agent_id) {
                    if let Ok(peer_arr) = <[u8; 32]>::try_from(peer_bytes.as_slice()) {
                        let peer_user = prompt
                            .peer_user_id
                            .as_deref()
                            .and_then(|raw| hex::decode(raw).ok())
                            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                            .map(x0x::identity::UserId);
                        let send_state = Arc::clone(&state);
                        tokio::spawn(async move {
                            let attempt =
                                crate::server::disclosure::try_send_authorized_disclosure(
                                    &send_state,
                                    x0x::identity::AgentId(peer_arr),
                                    peer_user,
                                )
                                .await;
                            tracing::debug!(
                                peer = %hex::encode(peer_arr),
                                ?attempt,
                                "post-decision certificate disclosure finished"
                            );
                        });
                    }
                }
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "prompt": prompt,
                    "policy": policy,
                })),
            )
                .into_response()
        }
        Err(DecidePromptError::AlreadyDecided) => json_err(
            StatusCode::CONFLICT,
            "prompt_already_decided",
            format!("disclosure prompt '{prompt_id}' has already been decided"),
        ),
        Err(DecidePromptError::NotFound) => json_err(
            StatusCode::NOT_FOUND,
            "prompt_not_found",
            format!("disclosure prompt '{prompt_id}' not found"),
        ),
        Err(DecidePromptError::Expired) => json_err(
            StatusCode::NOT_FOUND,
            "prompt_expired",
            format!("disclosure prompt '{prompt_id}' has expired"),
        ),
        Err(DecidePromptError::MissingVerifiedPeerCert) => json_err(
            StatusCode::BAD_REQUEST,
            "peer_user_requires_verified_cert",
            "scope 'peer_user' requires a verified peer user certificate",
        ),
        Err(DecidePromptError::InvalidInput(detail)) => {
            json_err(StatusCode::BAD_REQUEST, "invalid_request", detail)
        }
        Err(DecidePromptError::Io(detail)) => {
            json_err(StatusCode::INTERNAL_SERVER_ERROR, "storage_error", detail)
        }
    }
}

/// `GET /disclosure/policies`
pub(in crate::server) async fn disclosure_policies_list(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListPoliciesQuery>,
) -> impl IntoResponse {
    let target_kind = match query.target_kind.as_deref() {
        Some(raw) => match DisclosureScope::parse(raw) {
            Ok(k) => Some(k),
            Err(detail) => return json_err(StatusCode::BAD_REQUEST, "invalid_target_kind", detail),
        },
        None => None,
    };
    let decision = match query.decision.as_deref() {
        Some(raw) => match DisclosureDecision::parse(raw) {
            Ok(d) => Some(d),
            Err(detail) => return json_err(StatusCode::BAD_REQUEST, "invalid_decision", detail),
        },
        None => None,
    };
    match state.disclosure_store.list_policies(target_kind, decision) {
        Ok(policies) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "policies": policies,
            })),
        )
            .into_response(),
        Err(detail) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "storage_error", detail),
    }
}

/// `PUT /disclosure/policies/:target`
pub(in crate::server) async fn disclosure_policy_upsert(
    State(state): State<Arc<AppState>>,
    Path(target_raw): Path<String>,
    Json(body): Json<UpsertPolicyRequest>,
) -> impl IntoResponse {
    let explicit_kind = match body.target_kind.as_deref() {
        Some(raw) => match DisclosureScope::parse(raw) {
            Ok(k) => Some(k),
            Err(detail) => return json_err(StatusCode::BAD_REQUEST, "invalid_target_kind", detail),
        },
        None => None,
    };
    let target = match DisclosureTarget::parse(&target_raw, explicit_kind) {
        Ok(t) => t,
        Err(detail) => return json_err(StatusCode::BAD_REQUEST, "invalid_target", detail),
    };
    let decision = match DisclosureDecision::parse(&body.decision) {
        Ok(d) => d,
        Err(detail) => return json_err(StatusCode::BAD_REQUEST, "invalid_decision", detail),
    };
    let now_ms = DisclosureStore::now_ms();
    match state
        .disclosure_store
        .upsert_policy(target, decision, now_ms)
    {
        Ok(policy) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "policy": policy,
            })),
        )
            .into_response(),
        Err(detail) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "storage_error", detail),
    }
}

/// `DELETE /disclosure/policies/:target`
pub(in crate::server) async fn disclosure_policy_delete(
    State(state): State<Arc<AppState>>,
    Path(target_raw): Path<String>,
    Query(query): Query<DeletePolicyQuery>,
) -> impl IntoResponse {
    let explicit_kind = match query.target_kind.as_deref() {
        Some(raw) => match DisclosureScope::parse(raw) {
            Ok(k) => Some(k),
            Err(detail) => return json_err(StatusCode::BAD_REQUEST, "invalid_target_kind", detail),
        },
        None => None,
    };
    let target = match DisclosureTarget::parse(&target_raw, explicit_kind) {
        Ok(t) => t,
        Err(detail) => return json_err(StatusCode::BAD_REQUEST, "invalid_target", detail),
    };
    match state.disclosure_store.delete_policy(&target) {
        Ok(deleted) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "deleted": deleted,
                "target_kind": target.kind(),
                "target_id": target.id(),
            })),
        )
            .into_response(),
        Err(detail) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "storage_error", detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::routes::named_groups::tests::secure_endpoint_test_state_at;
    use axum::body::to_bytes;

    fn hex_id(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    async fn json_body(resp: axum::response::Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.expect("body");
        let val = serde_json::from_slice(&bytes).expect("json");
        (status, val)
    }

    #[tokio::test]
    async fn disclosure_handlers_cover_cas_409_404_400_and_policy_crud() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir.path())
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().expect("agent"))
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(dir.path().join("contacts.json"))
                .build()
                .await
                .expect("agent"),
        );
        let state = secure_endpoint_test_state_at(dir.path(), agent)
            .await
            .expect("state");
        let peer = hex_id(0x77);
        let user = hex_id(0x88);
        let now = DisclosureStore::now_ms();

        let prompt = state
            .disclosure_store
            .enqueue_prompt(&peer, None, now)
            .expect("enqueue");

        // 200: list prompts (covers GET /disclosure/prompts)
        let (status, body) = json_body(
            disclosure_prompts_list(
                State(Arc::clone(&state)),
                Query(ListPromptsQuery {
                    status: Some("pending".to_string()),
                    peer_agent_id: Some(peer.clone()),
                    limit: Some(10),
                }),
            )
            .await
            .into_response(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["prompts"].as_array().expect("prompts").len(), 1);

        // 400: peer_user without verified cert
        let (status, body) = json_body(
            disclosure_prompt_decide(
                State(Arc::clone(&state)),
                Path(prompt.prompt_id.clone()),
                Json(DecidePromptRequest {
                    decision: "allow".to_string(),
                    scope: Some("peer_user".to_string()),
                }),
            )
            .await
            .into_response(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "peer_user_requires_verified_cert");

        // 200: allow peer_agent
        let (status, body) = json_body(
            disclosure_prompt_decide(
                State(Arc::clone(&state)),
                Path(prompt.prompt_id.clone()),
                Json(DecidePromptRequest {
                    decision: "allow".to_string(),
                    scope: Some("peer_agent".to_string()),
                }),
            )
            .await
            .into_response(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["policy"]["decision"], "allow");

        // 409: already decided
        let (status, body) = json_body(
            disclosure_prompt_decide(
                State(Arc::clone(&state)),
                Path(prompt.prompt_id.clone()),
                Json(DecidePromptRequest {
                    decision: "deny".to_string(),
                    scope: None,
                }),
            )
            .await
            .into_response(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "prompt_already_decided");

        // 404: unknown prompt
        let (status, _) = json_body(
            disclosure_prompt_decide(
                State(Arc::clone(&state)),
                Path("does-not-exist".to_string()),
                Json(DecidePromptRequest {
                    decision: "allow".to_string(),
                    scope: None,
                }),
            )
            .await
            .into_response(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Policy upsert / list / delete with user:<hex>
        let (status, _) = json_body(
            disclosure_policy_upsert(
                State(Arc::clone(&state)),
                Path(format!("user:{user}")),
                Json(UpsertPolicyRequest {
                    target_kind: None,
                    decision: "deny".to_string(),
                }),
            )
            .await
            .into_response(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) = json_body(
            disclosure_policies_list(
                State(Arc::clone(&state)),
                Query(ListPoliciesQuery {
                    target_kind: Some("peer_user".to_string()),
                    decision: Some("deny".to_string()),
                }),
            )
            .await
            .into_response(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["policies"].as_array().unwrap().len(), 1);

        let (status, body) = json_body(
            disclosure_policy_delete(
                State(Arc::clone(&state)),
                Path(user.clone()),
                Query(DeletePolicyQuery {
                    target_kind: Some("peer_user".to_string()),
                }),
            )
            .await
            .into_response(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["deleted"], true);
    }
}
