//! User-key and agent-key succession HTTP route handlers (#2478 / #2750).

use std::sync::Arc;

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use x0x_identity::agent_key_link::AgentKeySuccession;
use x0x_identity::identity::{AgentCertificate, AgentId, UserId};
use x0x_identity::user_key_link::{
    NextKeyCommitment, UserKeyLink, UserKeyRecovery, UserKeyRevocation,
};

use super::super::rider_auth::ActorContext;
use super::super::state::{unix_now_ms, AppState};
use super::super::{api_error, bad_request};
use crate::succession::{SuccessionError, SuccessionWireRecord};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct CommitmentRequest {
    next_public_key_b64: String,
    seq: u64,
    #[serde(default)]
    issued_at: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct RotateRequest {
    link: UserKeyLink,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct RecoverRequest {
    recovery: UserKeyRecovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::server) enum RevokeAuthorityArg {
    #[serde(rename = "self")]
    SelfKey,
    CommittedNext,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct RevokeUserKeyRequest {
    authority: RevokeAuthorityArg,
    #[serde(default)]
    revocation: Option<UserKeyRevocation>,
    #[serde(default)]
    seq: Option<u64>,
    #[serde(default)]
    issued_at: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct SucceedAgentRequest {
    succession: AgentKeySuccession,
    agent_cert: AgentCertificate,
}

#[derive(Debug, Serialize)]
struct OkResponse<T: Serialize> {
    ok: bool,
    data: T,
}

fn require_durable_owner(actor: &ActorContext) -> Option<(StatusCode, Json<serde_json::Value>)> {
    if actor.is_durable_owner() {
        None
    } else {
        Some(api_error(
            StatusCode::FORBIDDEN,
            "succession write endpoints require the durable API token",
        ))
    }
}

fn parse_hex_32(
    hex_id: &str,
    what: &str,
) -> Result<[u8; 32], (StatusCode, Json<serde_json::Value>)> {
    let bytes = hex::decode(hex_id).map_err(|e| bad_request(format!("invalid {what} hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(bad_request(format!(
            "invalid {what}: expected 32 bytes (64 hex chars), got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn map_succession_error(err: SuccessionError) -> (StatusCode, Json<serde_json::Value>) {
    match err {
        SuccessionError::OwnerRetiredOrRevoked(msg) => api_error(
            StatusCode::CONFLICT,
            format!("owner key is retired or revoked: {msg}"),
        ),
        SuccessionError::InvalidAgentLineage => api_error(
            StatusCode::CONFLICT,
            "agent succession would create a cycle, duplicate, or exceed lineage depth",
        ),
        SuccessionError::InvalidAgentCert(msg) => {
            bad_request(format!("invalid owner agent certificate: {msg}"))
        }
        SuccessionError::LedgerFull => {
            api_error(StatusCode::CONFLICT, "agent succession ledger is full")
        }
        SuccessionError::Io(e) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to persist user-succession.bin: {e}"),
        ),
        SuccessionError::Corrupt(msg) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("corrupt succession store: {msg}"),
        ),
        SuccessionError::UserKey(e) => bad_request(format!("invalid user-key statement: {e}")),
        SuccessionError::AgentKey(e) => bad_request(format!("invalid agent succession: {e}")),
    }
}

async fn publish_v4_best_effort(agent: &crate::Agent, record: &SuccessionWireRecord) -> bool {
    let bytes = match record.encode() {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::warn!(%err, "failed to encode x0x.revocation.v4 record for gossip publish");
            return false;
        }
    };
    match agent.publish(crate::REVOCATION_V4_TOPIC, bytes).await {
        Ok(()) => true,
        Err(err) => {
            tracing::warn!(
                %err,
                topic = crate::REVOCATION_V4_TOPIC,
                "best-effort gossip publish failed after durable local persist"
            );
            false
        }
    }
}

/// `POST /identity/user-key/commitment` (durable owner).
pub(in crate::server) async fn user_key_commitment(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
    Json(req): Json<CommitmentRequest>,
) -> impl IntoResponse {
    if let Some(err) = require_durable_owner(&actor) {
        return err;
    }
    let Some(user_kp) = state.agent.identity().user_keypair() else {
        return api_error(
            StatusCode::CONFLICT,
            "no user keypair is loaded on this daemon",
        );
    };
    let next_pk = match BASE64.decode(req.next_public_key_b64.trim()) {
        Ok(bytes) => bytes,
        Err(e) => return bad_request(format!("invalid next_public_key_b64: {e}")),
    };
    let issued_at = req.issued_at.unwrap_or_else(|| unix_now_ms() / 1000);
    let commitment = match NextKeyCommitment::issue(user_kp, &next_pk, req.seq, issued_at) {
        Ok(c) => c,
        Err(e) => return bad_request(format!("failed to issue commitment: {e}")),
    };
    let (accepted, should_publish) = {
        let mut store = state
            .succession
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before_events = store.persisted_event_count();
        match store.record_commitment(&state.succession_path, commitment.clone()) {
            Ok(accepted) => (
                accepted,
                accepted || store.persisted_event_count() > before_events,
            ),
            Err(e) => return map_succession_error(e),
        }
    };
    let published = if should_publish {
        publish_v4_best_effort(
            &state.agent,
            &SuccessionWireRecord::NextKeyCommitment(commitment.clone()),
        )
        .await
    } else {
        false
    };
    (
        StatusCode::OK,
        Json(
            serde_json::to_value(OkResponse {
                ok: true,
                data: serde_json::json!({
                    "accepted": accepted,
                    "published": published,
                    "user_id": hex::encode(user_kp.user_id().0),
                    "commitment_hash": hex::encode(commitment.commitment_hash()),
                    "commitment": commitment,
                }),
            })
            .unwrap_or_default(),
        ),
    )
}

/// `POST /identity/user-key/rotate` (durable owner).
pub(in crate::server) async fn user_key_rotate(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
    Json(req): Json<RotateRequest>,
) -> impl IntoResponse {
    if let Some(err) = require_durable_owner(&actor) {
        return err;
    }
    let accepted_at_ms = unix_now_ms();
    let (accepted, should_publish) = {
        let mut store = state
            .succession
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before_events = store.persisted_event_count();
        match store.record_link(&state.succession_path, req.link.clone(), accepted_at_ms) {
            Ok(accepted) => (
                accepted,
                accepted || store.persisted_event_count() > before_events,
            ),
            Err(e) => return map_succession_error(e),
        }
    };
    let published = if should_publish {
        publish_v4_best_effort(&state.agent, &SuccessionWireRecord::UserKeyLink(req.link)).await
    } else {
        false
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "data": {
                "accepted": accepted,
                "accepted_at_ms": accepted_at_ms,
                "published": published,
            }
        })),
    )
}

/// `POST /identity/user-key/recover` (durable owner).
pub(in crate::server) async fn user_key_recover(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
    Json(req): Json<RecoverRequest>,
) -> impl IntoResponse {
    if let Some(err) = require_durable_owner(&actor) {
        return err;
    }
    let accepted_at_ms = unix_now_ms();
    let (accepted, should_publish) = {
        let mut store = state
            .succession
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before_events = store.persisted_event_count();
        match store.record_recovery(&state.succession_path, req.recovery.clone(), accepted_at_ms) {
            Ok(accepted) => (
                accepted,
                accepted || store.persisted_event_count() > before_events,
            ),
            Err(e) => return map_succession_error(e),
        }
    };
    let published = if should_publish {
        publish_v4_best_effort(
            &state.agent,
            &SuccessionWireRecord::UserKeyRecovery(req.recovery),
        )
        .await
    } else {
        false
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "data": {
                "accepted": accepted,
                "accepted_at_ms": accepted_at_ms,
                "published": published,
            }
        })),
    )
}

/// `POST /identity/user-key/revoke` (durable owner).
pub(in crate::server) async fn user_key_revoke(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
    Json(req): Json<RevokeUserKeyRequest>,
) -> impl IntoResponse {
    if let Some(err) = require_durable_owner(&actor) {
        return err;
    }
    let revocation = match (req.authority, req.revocation) {
        (RevokeAuthorityArg::SelfKey, Some(rev)) => {
            if rev.authority != 0 {
                return bad_request(
                    "revocation.authority does not match requested authority \"self\"",
                );
            }
            rev
        }
        (RevokeAuthorityArg::CommittedNext, Some(rev)) => {
            if rev.authority != 1 {
                return bad_request(
                    "revocation.authority does not match requested authority \"committed_next\"",
                );
            }
            rev
        }
        (RevokeAuthorityArg::SelfKey, None) => {
            let Some(user_kp) = state.agent.identity().user_keypair() else {
                return api_error(
                    StatusCode::CONFLICT,
                    "no user keypair is loaded on this daemon",
                );
            };
            let seq = req.seq.unwrap_or(1);
            let issued_at = req.issued_at.unwrap_or_else(|| unix_now_ms() / 1000);
            match UserKeyRevocation::issue_self(user_kp, seq, issued_at) {
                Ok(rev) => rev,
                Err(e) => return bad_request(format!("failed to issue revocation: {e}")),
            }
        }
        (RevokeAuthorityArg::CommittedNext, None) => {
            return bad_request("authority \"committed_next\" requires a signed revocation record");
        }
    };
    let revocation_bytes = match bincode::serialize(&revocation) {
        Ok(bytes) => bytes,
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to encode revocation: {e}"),
            );
        }
    };
    let accepted_at_ms = unix_now_ms();
    {
        let mut store = state
            .succession
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(e) =
            store.record_revocation(&state.succession_path, revocation.clone(), accepted_at_ms)
        {
            return map_succession_error(e);
        }
    }
    let published = publish_v4_best_effort(
        &state.agent,
        &SuccessionWireRecord::UserKeyRevocation(revocation),
    )
    .await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "data": {
                "revoked": true,
                "published": published,
                "revocation_b64": BASE64.encode(&revocation_bytes),
            }
        })),
    )
}

/// `GET /users/:user_id/lineage` (standard bearer).
pub(in crate::server) async fn user_lineage(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
) -> impl IntoResponse {
    let raw = match parse_hex_32(&user_id, "user_id") {
        Ok(raw) => raw,
        Err(err) => return err,
    };
    let lineage = state
        .succession
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .user_lineage(&UserId(raw));
    (
        StatusCode::OK,
        Json(
            serde_json::to_value(OkResponse {
                ok: true,
                data: lineage,
            })
            .unwrap_or_default(),
        ),
    )
}

/// `POST /owner/agents/:id/succeed` (durable owner).
pub(in crate::server) async fn owner_agent_succeed(
    State(state): State<Arc<AppState>>,
    Extension(actor): Extension<ActorContext>,
    Path(id): Path<String>,
    Json(req): Json<SucceedAgentRequest>,
) -> impl IntoResponse {
    if let Some(err) = require_durable_owner(&actor) {
        return err;
    }
    let old_agent_id = match parse_hex_32(&id, "agent_id") {
        Ok(raw) => raw,
        Err(err) => return err,
    };
    if req.succession.old_agent_id != old_agent_id {
        return bad_request("path agent id does not match succession.old_agent_id");
    }
    let now_ms = unix_now_ms();
    let accepted = {
        let mut store = state
            .succession
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match store.record_agent_succession(
            &state.succession_path,
            req.succession.clone(),
            &req.agent_cert,
            now_ms,
        ) {
            Ok(accepted) => accepted,
            Err(e) => return map_succession_error(e),
        }
    };
    let published = if accepted {
        publish_v4_best_effort(
            &state.agent,
            &SuccessionWireRecord::AgentSuccession {
                succession: req.succession,
                owner_cert: req.agent_cert,
            },
        )
        .await
    } else {
        false
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "data": {
                "accepted": accepted,
                "published": published,
            }
        })),
    )
}

/// `GET /agents/:agent_id/lineage` (standard bearer).
pub(in crate::server) async fn agent_lineage(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
) -> impl IntoResponse {
    let raw = match parse_hex_32(&agent_id, "agent_id") {
        Ok(raw) => raw,
        Err(err) => return err,
    };
    let lineage = state
        .succession
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .agent_lineage(&AgentId(raw));
    (
        StatusCode::OK,
        Json(
            serde_json::to_value(OkResponse {
                ok: true,
                data: lineage,
            })
            .unwrap_or_default(),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use x0x_identity::identity::{AgentKeypair, UserKeypair};

    async fn test_state() -> (Arc<AppState>, tempfile::TempDir) {
        crate::server::routes::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("secure_endpoint_test_state")
    }

    async fn response_json(resp: impl IntoResponse) -> (StatusCode, serde_json::Value) {
        let resp = resp.into_response();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    fn owner_actor() -> ActorContext {
        ActorContext::Owner { durable: true }
    }

    #[tokio::test]
    async fn user_key_commitment_route_and_lineage() {
        let (state, _dir) = test_state().await;
        let o1 = UserKeypair::generate().unwrap();
        let o2 = UserKeypair::generate().unwrap();

        if let Some(loaded) = state.agent.identity().user_keypair() {
            let (status, body) = response_json(
                user_key_commitment(
                    State(Arc::clone(&state)),
                    Extension(owner_actor()),
                    Json(CommitmentRequest {
                        next_public_key_b64: BASE64.encode(o2.public_key().as_bytes()),
                        seq: 1,
                        issued_at: Some(100),
                    }),
                )
                .await,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["data"]["accepted"], true);
            assert!(body["data"]["published"].is_boolean());
            let (status, lin) = response_json(
                user_lineage(
                    State(Arc::clone(&state)),
                    Path(hex::encode(loaded.user_id().0)),
                )
                .await,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{lin}");
            assert_eq!(lin["data"]["has_commitment"], true);
            assert_eq!(lin["data"]["retired"], false);
        } else {
            let (status, _body) = response_json(
                user_key_commitment(
                    State(Arc::clone(&state)),
                    Extension(owner_actor()),
                    Json(CommitmentRequest {
                        next_public_key_b64: BASE64.encode(o2.public_key().as_bytes()),
                        seq: 1,
                        issued_at: Some(100),
                    }),
                )
                .await,
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT);
            let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
            {
                let mut store = state
                    .succession
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                store.record_commitment(&state.succession_path, c).unwrap();
            }
            let (status, lin) =
                response_json(user_lineage(State(state), Path(hex::encode(o1.user_id().0))).await)
                    .await;
            assert_eq!(status, StatusCode::OK, "{lin}");
            assert_eq!(lin["data"]["has_commitment"], true);
            assert_eq!(lin["data"]["retired"], false);
        }
    }

    #[tokio::test]
    async fn user_key_rotate_route_and_grace_rule() {
        let (state, _dir) = test_state().await;
        let o1 = UserKeypair::generate().unwrap();
        let o2 = UserKeypair::generate().unwrap();
        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        {
            let mut store = state
                .succession
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store.record_commitment(&state.succession_path, c).unwrap();
        }
        let link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();

        let (status, body) = response_json(
            user_key_rotate(
                State(Arc::clone(&state)),
                Extension(owner_actor()),
                Json(RotateRequest { link }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["accepted"], true);
        assert!(body["data"]["published"].is_boolean());

        let accepted_at = body["data"]["accepted_at_ms"].as_u64().unwrap();
        let store = state
            .succession
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(store.is_new_owner_sig_allowed(&o1.user_id(), accepted_at - 1));
        assert!(!store.is_new_owner_sig_allowed(&o1.user_id(), accepted_at));
    }

    #[tokio::test]
    async fn user_key_recover_route_round_trip() {
        let (state, _dir) = test_state().await;
        let o1 = UserKeypair::generate().unwrap();
        let o2 = UserKeypair::generate().unwrap();
        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        {
            let mut store = state
                .succession
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store
                .record_commitment(&state.succession_path, c.clone())
                .unwrap();
        }
        let recovery = UserKeyRecovery::issue(o1.public_key().as_bytes(), &o2, &c, 2, 200).unwrap();
        let (status, body) = response_json(
            user_key_recover(
                State(state),
                Extension(owner_actor()),
                Json(RecoverRequest { recovery }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["accepted"], true);
        assert!(body["data"]["published"].is_boolean());
    }

    #[tokio::test]
    async fn user_key_revoke_route_round_trip() {
        assert!(serde_json::from_str::<RevokeUserKeyRequest>("{}").is_err());

        let (state, _dir) = test_state().await;
        let o1 = UserKeypair::generate().unwrap();
        let rev = UserKeyRevocation::issue_self(&o1, 1, 100).unwrap();
        let (status, body) = response_json(
            user_key_revoke(
                State(Arc::clone(&state)),
                Extension(owner_actor()),
                Json(RevokeUserKeyRequest {
                    authority: RevokeAuthorityArg::SelfKey,
                    revocation: Some(rev),
                    seq: None,
                    issued_at: None,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["revoked"], true);
        assert!(body["data"]["published"].is_boolean());
        assert!(body["data"]["revocation_b64"].as_str().is_some());
        assert!(state
            .succession
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_owner_retired_or_revoked(&o1.user_id()));
    }

    #[tokio::test]
    async fn owner_agent_succeed_and_lineage_routes() {
        let (state, _dir) = test_state().await;
        let owner = UserKeypair::generate().unwrap();
        let a1 = AgentKeypair::generate().unwrap();
        let a2 = AgentKeypair::generate().unwrap();
        let agent_cert = AgentCertificate::issue(&owner, &a1).unwrap();
        let succession =
            AgentKeySuccession::issue(&owner, a1.agent_id(), &a2, 1, 100, "rotate".into()).unwrap();

        let (status, body) = response_json(
            owner_agent_succeed(
                State(Arc::clone(&state)),
                Extension(owner_actor()),
                Path(hex::encode(a1.agent_id().as_bytes())),
                Json(SucceedAgentRequest {
                    succession,
                    agent_cert,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["accepted"], true);
        assert!(body["data"]["published"].is_boolean());

        let (status, lin) = response_json(
            agent_lineage(State(state), Path(hex::encode(a1.agent_id().as_bytes()))).await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{lin}");
        assert_eq!(
            lin["data"]["successor"],
            serde_json::json!(hex::encode(a2.agent_id().as_bytes()))
        );
    }
}
