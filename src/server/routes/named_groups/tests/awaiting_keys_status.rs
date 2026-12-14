//! mootstone PR2: a roster-Active TreeKEM seat without a local ratchet is
//! `awaiting_keys`, never `active`. The status views carry one additive
//! top-level `keys_state`; `members[]`, `members[].state` and every pre-PR2
//! key keep their shape. A keyless seat does not win over a typed timeout,
//! and the diagnostics keep each terminal outcome after a new attempt.

use super::*;
use axum::body::Body;
use axum::http::Request;
use axum::routing::get;
use std::collections::BTreeSet;
use tower::ServiceExt as _;

/// The `GET /groups/:id` body keys of 0.64 (#2411 state fields + `keys_state`).
const DETAIL_KEYS_0621: [&str; 32] = [
    "ok",
    "group_id",
    "stable_group_id",
    "membership_state",
    "state_revision",
    "state_hash",
    "prev_state_hash",
    "revocation_evictions",
    "revocation_eviction_store",
    "admin_availability",
    "certificate_evidence_waits",
    "recovery",
    "certificate_rebind",
    "name",
    "description",
    "tags",
    "creator",
    "created_at",
    "updated_at",
    "chat_topic",
    "withdrawn",
    "own_join_request",
    "metadata_topic",
    "policy",
    "policy_revision",
    "roster_revision",
    "member_count",
    "members",
    "invite_lineage",
    "fork_quarantine",
    "home",
    "warnings",
];

/// The 200 `GET /groups/:id/join-status` body keys of 0.64 (#2411 `membership_state` + #2462 `local_wait`).
const JOIN_STATUS_KEYS_0621: [&str; 5] = [
    "join_state",
    "membership_state",
    "pending_cause",
    "local_wait",
    "last_join_outcome",
];

fn status_app(state: &Arc<AppState>) -> axum::Router {
    axum::Router::new()
        .route("/groups/:id", get(get_named_group))
        .route("/groups/:id/members", get(get_named_group_members))
        .route("/groups/:id/join-status", get(get_group_join_status))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(state),
            auth::auth_middleware,
        ))
        .with_state(Arc::clone(state))
}

async fn read(
    app: &axum::Router,
    path: &str,
    token: &str,
) -> Result<(StatusCode, serde_json::Value)> {
    let request = Request::get(path).header("authorization", format!("Bearer {token}"));
    let response = app.clone().oneshot(request.body(Body::empty())?).await?;
    response_json(response).await
}

fn keys_of(body: &serde_json::Value) -> BTreeSet<String> {
    body.as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default()
}

fn expected_keys(old: &[&str]) -> BTreeSet<String> {
    old.iter()
        .chain(std::iter::once(&"keys_state"))
        .map(|key| (*key).to_string())
        .collect()
}

/// A group whose roster seats the local agent Active on `plane`, with no
/// TreeKEM group installed.
async fn seated_group(state: &AppState, group_id: &str, plane: x0x::mls::SecureGroupPlane) {
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let mut info = x0x::groups::GroupInfo::new(
        "keys".to_string(),
        String::new(),
        x0x::identity::AgentId([0x51; 32]),
        group_id.to_string(),
    );
    info.secure_plane = plane;
    info.add_member(local_hex, x0x::groups::GroupRole::Member, None, None);
    state
        .named_groups
        .write()
        .await
        .insert(group_id.to_string(), info);
}

async fn install_ratchet(state: &AppState, group_id: &str) -> Result<()> {
    let bytes = group_id.as_bytes().to_vec();
    let seed = agent_treekem_seed(&state.agent, &bytes);
    let group = x0x::mls::TreeKemMlsGroup::create(bytes, state.agent.agent_id(), &seed)?;
    state.treekem_groups.write().await.insert(
        group_id.to_string(),
        Arc::new(tokio::sync::Mutex::new(group)),
    );
    Ok(())
}

#[tokio::test]
async fn keyless_treekem_seat_is_awaiting_keys_on_every_status_surface() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let group_id = "pr2-keyless";
    seated_group(&state, group_id, x0x::mls::SecureGroupPlane::TreeKem).await;
    let app = status_app(&state);
    let session = state.sessions.issue();
    let detail = format!("/groups/{group_id}");
    let members = format!("{detail}/members");
    let join_status = format!("{detail}/join-status");

    let expected_state_hash = state
        .named_groups
        .read()
        .await
        .get(group_id)
        .expect("seated group")
        .state_hash
        .clone();
    let (status, body) = read(&app, &detail, &session).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!({
            "ok": true,
            "group_id": group_id,
            "stable_group_id": group_id,
            "membership_state": "awaiting_keys",
            "keys_state": "awaiting_keys",
            "state_revision": 0,
            "state_hash": expected_state_hash,
            "prev_state_hash": serde_json::Value::Null,
        }),
        "a session bearer gets the status view only"
    );
    let (status, body) = read(&app, &members, &session).await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "group_membership_required");

    let (status, body) = read(&app, &detail, &state.api_token).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membership_state"], "awaiting_keys");
    assert_eq!(body["keys_state"], "awaiting_keys");
    assert_eq!(keys_of(&body), expected_keys(&DETAIL_KEYS_0621));
    let rows = body["members"].as_array().cloned().unwrap_or_default();
    assert!(!rows.is_empty(), "{body}");
    for row in &rows {
        assert!(
            row.get("keys_state").is_none(),
            "members[] never carries keys_state: {row}"
        );
        assert_eq!(
            row["state"], "active",
            "members[].state is unchanged: {row}"
        );
    }

    let (status, body) = read(&app, &join_status, &session).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["join_state"], "awaiting_keys");
    assert_eq!(body["membership_state"], "awaiting_keys");
    assert_eq!(body["keys_state"], "awaiting_keys");
    assert!(body["local_wait"].is_null());
    assert_eq!(keys_of(&body), expected_keys(&JOIN_STATUS_KEYS_0621));

    install_ratchet(&state, group_id).await?;
    let (status, body) = read(&app, &detail, &session).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membership_state"], "active");
    assert_eq!(body["keys_state"], "ready");
    assert_eq!(keys_of(&body), expected_keys(&DETAIL_KEYS_0621));
    let (status, body) = read(&app, &members, &session).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = read(&app, &join_status, &session).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["join_state"], "idle");
    assert_eq!(body["membership_state"], "active");
    assert_eq!(body["keys_state"], "ready");
    Ok(())
}

/// A ratchet held only under the route's map key (not the MLS or stable
/// id): the seat label and `keys_state` come from one keys read under that
/// key, so the body never pairs `awaiting_keys` with `ready`.
#[tokio::test]
async fn route_keyed_ratchet_is_one_view_on_every_status_surface() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let route_key = "pr2-route-key";
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let mut info = x0x::groups::GroupInfo::new(
        "keys".to_string(),
        String::new(),
        x0x::identity::AgentId([0x53; 32]),
        "pr2-mls-id".to_string(),
    );
    info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    info.add_member(local_hex, x0x::groups::GroupRole::Member, None, None);
    assert_ne!(info.stable_group_id(), route_key);
    state
        .named_groups
        .write()
        .await
        .insert(route_key.to_string(), info);
    install_ratchet(&state, route_key).await?;
    let app = status_app(&state);
    let session = state.sessions.issue();
    let detail = format!("/groups/{route_key}");

    for token in [session.as_str(), state.api_token.as_str()] {
        let (status, body) = read(&app, &detail, token).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["membership_state"], "active", "{body}");
        assert_eq!(body["keys_state"], "ready", "{body}");
    }
    let (status, body) = read(&app, &format!("{detail}/join-status"), &session).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["join_state"], "idle", "{body}");
    assert_eq!(body["keys_state"], "ready", "{body}");
    Ok(())
}

#[tokio::test]
async fn gss_seat_is_active_with_keys_not_applicable() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let group_id = "pr2-gss";
    seated_group(&state, group_id, x0x::mls::SecureGroupPlane::Gss).await;
    let app = status_app(&state);
    let detail = format!("/groups/{group_id}");
    let (status, body) = read(&app, &detail, &state.api_token).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["membership_state"], "active");
    assert_eq!(body["keys_state"], "not_applicable");
    let (status, body) = read(&app, &format!("{detail}/join-status"), &state.api_token).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["join_state"], "idle");
    assert_eq!(body["keys_state"], "not_applicable");
    Ok(())
}

#[tokio::test]
async fn pending_stub_status_body_adds_only_keys_state() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let group_id = "pr2-pending";
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let mut info = x0x::groups::GroupInfo::new(
        "pending".to_string(),
        String::new(),
        x0x::identity::AgentId([0x52; 32]),
        group_id.to_string(),
    );
    info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    let expected_state_hash = info.state_hash.clone();
    state
        .named_groups
        .write()
        .await
        .insert(group_id.to_string(), info);
    record_expected_join_result_inviter(
        state.as_ref(),
        join_result_key(group_id, &local_hex),
        "52".repeat(32),
    );
    let app = status_app(&state);
    let session = state.sessions.issue();
    let (status, body) = read(&app, &format!("/groups/{group_id}"), &session).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!({
            "ok": true,
            "group_id": group_id,
            "stable_group_id": group_id,
            "membership_state": "pending_authority_commit",
            "keys_state": "awaiting_keys",
            "state_revision": 0,
            "state_hash": expected_state_hash,
            "prev_state_hash": serde_json::Value::Null,
        })
    );
    let (_, body) = read(&app, &format!("/groups/{group_id}/join-status"), &session).await?;
    assert_eq!(body["join_state"], "pending_authority_commit");
    assert_eq!(body["membership_state"], "pending_authority_commit");
    Ok(())
}

fn register_attempt(state: &AppState, group_id: &str, attempt_id: &str) {
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    state
        .pending_join_attempts
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            join_result_key(group_id, &local_hex),
            PendingJoinAttempt {
                attempt_id: attempt_id.to_string(),
                local_group_key: group_id.to_string(),
                invite_fingerprint: String::new(),
                invite_group_id: group_id.to_string(),
                inviter_public_key_b64: String::new(),
                stored_resend: None,
                polls: Vec::new(),
                tasks: Vec::new(),
                listener_token: None,
                held_pending_notice: None,
                artifact_failure: None,
                local_wait: LocalWaitState::new(),
            },
        );
}

async fn time_out(state: &AppState, group_id: &str, attempt_id: &str) -> JoinFinalizeDisposition {
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    finalize_join_attempt(
        state,
        group_id,
        group_id,
        &local_hex,
        attempt_id,
        JoinAttemptOutcome::TimedOut,
        JoinFinalizeGuard::Unlocked,
    )
    .await
}

fn outcome(state: &AppState, group_id: &str) -> Option<LastJoinOutcome> {
    state
        .last_join_outcomes
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(group_id)
        .cloned()
}

fn mark_pending_stub(state: &AppState, group_id: &str) {
    state
        .pending_join_stubs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(group_id.to_string());
}

#[tokio::test]
async fn a_keyless_stub_seat_ends_with_a_typed_timeout() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let group_id = "pr2-keyless-stub";
    seated_group(&state, group_id, x0x::mls::SecureGroupPlane::TreeKem).await;
    mark_pending_stub(&state, group_id);
    register_attempt(&state, group_id, "stub");
    assert_eq!(
        time_out(&state, group_id, "stub").await,
        JoinFinalizeDisposition::Finalized
    );
    let recorded = outcome(&state, group_id).expect("typed outcome for a keyless seat");
    assert_eq!(recorded.outcome, "timed_out");
    assert_eq!(recorded.reason, Some(JOIN_WELCOME_UNDELIVERABLE_REASON));
    assert!(
        !state.named_groups.read().await.contains_key(group_id),
        "the non-durable keyless stub is removed"
    );
    let (code, body) = join_status_body(&state, group_id).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert_eq!(body["last_join_outcome"]["outcome"], "timed_out");
    assert_eq!(body["last_join_outcome"]["reason"], "welcome_undeliverable");
    Ok(())
}

#[tokio::test]
async fn a_durable_keyless_seat_keeps_its_record_with_a_typed_timeout() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let group_id = "pr2-keyless-durable";
    seated_group(&state, group_id, x0x::mls::SecureGroupPlane::TreeKem).await;
    register_attempt(&state, group_id, "rearm");
    assert_eq!(
        time_out(&state, group_id, "rearm").await,
        JoinFinalizeDisposition::Finalized
    );
    assert!(state.named_groups.read().await.contains_key(group_id));
    let (code, body) = join_status_body(&state, group_id).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["join_state"], "awaiting_keys");
    assert_eq!(body["keys_state"], "awaiting_keys");
    assert_eq!(body["last_join_outcome"]["outcome"], "timed_out");
    assert_eq!(
        body["last_join_outcome"]["reason"], JOIN_REARM_TIMEOUT_REASON,
        "a fetch-only attempt over a durable seat names the re-arm cause"
    );
    Ok(())
}

#[tokio::test]
async fn a_keyed_seat_still_wins_over_the_timeout() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let keyed = "pr2-seat-wins-keyed";
    seated_group(&state, keyed, x0x::mls::SecureGroupPlane::TreeKem).await;
    install_ratchet(&state, keyed).await?;
    mark_pending_stub(&state, keyed);
    register_attempt(&state, keyed, "keyed");
    assert_eq!(
        time_out(&state, keyed, "keyed").await,
        JoinFinalizeDisposition::NotApplicable
    );
    assert!(outcome(&state, keyed).is_none(), "a keyed seat still wins");
    assert!(state.named_groups.read().await.contains_key(keyed));
    Ok(())
}

#[tokio::test]
async fn the_outcome_history_survives_a_new_attempt() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let group_id = "pr2-history";
    seated_group(&state, group_id, x0x::mls::SecureGroupPlane::TreeKem).await;
    register_attempt(&state, group_id, "first");
    time_out(&state, group_id, "first").await;
    assert!(outcome(&state, group_id).is_some());
    state
        .last_join_outcomes
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(group_id);
    register_attempt(&state, group_id, "second");
    time_out(&state, group_id, "second").await;

    let history = state.groups_diagnostics.join_outcome_history(group_id);
    assert_eq!(history.len(), 2, "{history:?}");
    assert!(history.iter().all(|record| record.outcome == "timed_out"));

    for index in 0..x0x::groups::diagnostics::JOIN_OUTCOME_HISTORY_CAP {
        record_last_join_outcome(
            &state,
            group_id,
            LastJoinOutcome {
                outcome: "refused",
                reason: None,
                rejected_reason: None,
                finished_at_ms: index as u64,
            },
        );
    }
    let history = state.groups_diagnostics.join_outcome_history(group_id);
    assert_eq!(
        history.len(),
        x0x::groups::diagnostics::JOIN_OUTCOME_HISTORY_CAP
    );
    assert!(history.iter().all(|record| record.outcome == "refused"));

    let snapshot = {
        let groups = state.named_groups.read().await;
        state.groups_diagnostics.snapshot(
            &groups,
            &HashSet::new(),
            &HashSet::new(),
            &HashMap::new(),
            30,
        )
    };
    let row = snapshot
        .groups
        .iter()
        .find(|row| row.join_outcome_history.len() == history.len())
        .expect("the diagnostics row carries the history");
    let json = serde_json::to_value(row)?;
    assert_eq!(
        json["join_outcome_history"]
            .as_array()
            .map(Vec::len)
            .unwrap_or_default(),
        history.len()
    );
    Ok(())
}
