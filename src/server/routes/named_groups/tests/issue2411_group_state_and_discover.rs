//! Issue #2411 tests:
//! - `GET /groups/:id/join-status` always carries `membership_state` on 200
//!   (matching `GET /groups/:id`) while keeping 404 bodies and PublicRead
//!   semantics unchanged.
//! - `GET /groups/:id` adds `stable_group_id`, `state_revision`, `state_hash`,
//!   and `prev_state_hash` to both the pending and full branches while
//!   preserving the #821 Hidden boundary.
//! - `GET /groups/discover` supports repeatable `tag` (AND, normalized, max 16),
//!   `q` (AND with `tag`), `limit` (1..=500), `after` cursor, deterministic
//!   `group_id ASC` ordering, `next_after`, unknown-param tolerance, and typed
//!   400 `duplicate_param` / `invalid_tag` / `too_many_tags` / `invalid_limit`.

use super::*;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::Request;
use axum::response::IntoResponse;
use axum::routing::get;
use std::collections::BTreeSet;
use tower::ServiceExt as _;

async fn discover_with_query(
    state: &Arc<AppState>,
    params: Vec<(&str, &str)>,
) -> Result<(StatusCode, serde_json::Value)> {
    let owned = params
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let resp = discover_groups(State(Arc::clone(state)), Query(owned))
        .await
        .into_response();
    response_json(resp).await
}

fn make_public_card_group(
    state: &AppState,
    name: &str,
    group_id: &str,
    tags: Vec<&str>,
    discoverability: x0x::groups::GroupDiscoverability,
) -> x0x::groups::GroupInfo {
    let policy = x0x::groups::GroupPolicy {
        discoverability,
        ..Default::default()
    };
    let mut info = x0x::groups::GroupInfo::with_policy(
        name.to_string(),
        format!("{name} description"),
        state.agent.agent_id(),
        group_id.to_string(),
        policy,
    );
    info.tags = tags.into_iter().map(str::to_string).collect();
    info
}

#[tokio::test]
async fn join_status_always_includes_membership_state_and_preserves_404() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let foreign = x0x::identity::AgentId([0x41; 32]);
    let foreign_hex = hex::encode(foreign.as_bytes());

    let app = axum::Router::new()
        .route("/groups/:id", get(get_named_group))
        .route("/groups/:id/join-status", get(get_group_join_status))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::auth_middleware,
        ))
        .with_state(Arc::clone(&state));
    let session = state.sessions.issue();

    // 1. Settled active member (GSS): join_state=idle, membership_state=active.
    let active_id = "aa".repeat(16);
    let active_info = x0x::groups::GroupInfo::new(
        "active-group".to_string(),
        String::new(),
        state.agent.agent_id(),
        active_id.clone(),
    );
    state
        .named_groups
        .write()
        .await
        .insert(active_id.clone(), active_info);

    // 2. Pending authority commit.
    let pending_commit_id = "bb".repeat(16);
    let mut pending_commit_info = x0x::groups::GroupInfo::new(
        "pending-commit-group".to_string(),
        String::new(),
        foreign,
        pending_commit_id.clone(),
    );
    pending_commit_info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    state
        .named_groups
        .write()
        .await
        .insert(pending_commit_id.clone(), pending_commit_info);
    record_expected_join_result_inviter(
        state.as_ref(),
        join_result_key(&pending_commit_id, &local_hex),
        foreign_hex.clone(),
    );

    // 3. Awaiting keys (TreeKEM active seat without ratchet).
    let awaiting_id = "cc".repeat(16);
    let mut awaiting_info = x0x::groups::GroupInfo::new(
        "awaiting-keys-group".to_string(),
        String::new(),
        foreign,
        awaiting_id.clone(),
    );
    awaiting_info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    awaiting_info.add_member(
        local_hex.clone(),
        x0x::groups::GroupRole::Member,
        None,
        None,
    );
    state
        .named_groups
        .write()
        .await
        .insert(awaiting_id.clone(), awaiting_info);

    // 4. Roster Pending (not key-marker-only, no expected inviter): join_state=idle, membership_state=pending.
    let pending_id = "dd".repeat(16);
    let mut pending_info = x0x::groups::GroupInfo::new(
        "pending-seat-group".to_string(),
        String::new(),
        foreign,
        pending_id.clone(),
    );
    let mut pending_member =
        x0x::groups::GroupMember::new_member(local_hex.clone(), None, Some(foreign_hex.clone()), 1);
    pending_member.state = x0x::groups::GroupMemberState::Pending;
    pending_info
        .members_v2
        .insert(local_hex.clone(), pending_member);
    state
        .named_groups
        .write()
        .await
        .insert(pending_id.clone(), pending_info);

    // 5. Not a member (local stub / imported card with no local seat).
    let not_member_id = "ee".repeat(16);
    let not_member_info = x0x::groups::GroupInfo::new(
        "not-member-group".to_string(),
        String::new(),
        foreign,
        not_member_id.clone(),
    );
    state
        .named_groups
        .write()
        .await
        .insert(not_member_id.clone(), not_member_info);

    let cases = [
        (&active_id, "idle", "active", true),
        (
            &pending_commit_id,
            "pending_authority_commit",
            "pending_authority_commit",
            true,
        ),
        (&awaiting_id, "awaiting_keys", "awaiting_keys", true),
        (&pending_id, "idle", "pending", false),
        (&not_member_id, "idle", "not_member", false),
    ];

    for (gid, expected_join, expected_membership, readable_on_get_group) in cases {
        let req = Request::get(format!("/groups/{gid}/join-status"))
            .header("authorization", format!("Bearer {session}"))
            .body(Body::empty())?;
        let (status, js_body) = response_json(app.clone().oneshot(req).await?).await?;
        assert_eq!(status, StatusCode::OK, "join-status for {gid}: {js_body}");
        assert_eq!(js_body["join_state"], expected_join, "{js_body}");
        assert_eq!(
            js_body["membership_state"], expected_membership,
            "{js_body}"
        );
        assert!(js_body.get("pending_cause").is_some(), "{js_body}");
        assert!(js_body.get("last_join_outcome").is_some(), "{js_body}");

        if readable_on_get_group {
            let req = Request::get(format!("/groups/{gid}"))
                .header("authorization", format!("Bearer {session}"))
                .body(Body::empty())?;
            let (g_status, g_body) = response_json(app.clone().oneshot(req).await?).await?;
            assert_eq!(g_status, StatusCode::OK, "{g_body}");
            assert_eq!(
                g_body["membership_state"], js_body["membership_state"],
                "join-status membership_state must match GET /groups/:id"
            );
        }
    }

    // 6. Plain 404 (unknown group, no outcome) is unchanged and has no membership_state.
    let missing_id = "ff".repeat(16);
    let (status, body) = join_status_body(&state, &missing_id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        body,
        serde_json::json!({
            "error": "group_not_found",
            "last_join_outcome": serde_json::Value::Null,
        })
    );

    // 7. 404 with last_join_outcome is unchanged and has no membership_state.
    let outcome_id = "12".repeat(16);
    record_last_join_outcome(
        &state,
        &outcome_id,
        LastJoinOutcome {
            outcome: "refused",
            reason: Some("invite_expired"),
            rejected_reason: None,
            finished_at_ms: 123_456,
        },
    );
    let (status, body) = join_status_body(&state, &outcome_id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        body,
        serde_json::json!({
            "error": "group_not_found",
            "last_join_outcome": {
                "outcome": "refused",
                "reason": "invite_expired",
                "finished_at_ms": 123_456,
            },
        })
    );
    Ok(())
}

#[tokio::test]
async fn get_group_state_fields_on_pending_and_full_preserve_hidden_boundary() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let foreign = x0x::identity::AgentId([0x61; 32]);
    let foreign_hex = hex::encode(foreign.as_bytes());
    let kp = x0x::identity::AgentKeypair::generate()?;

    // Build a Hidden group whose stable_group_id differs from mls_group_id and
    // whose state_revision / state_hash / prev_state_hash are populated via commits.
    let mls_id = "24".repeat(16);
    let mut info = x0x::groups::GroupInfo::with_policy(
        "HiddenSecretName".to_string(),
        "HiddenSecretDesc".to_string(),
        state.agent.agent_id(),
        mls_id.clone(),
        x0x::groups::GroupPolicy {
            discoverability: x0x::groups::GroupDiscoverability::Hidden,
            ..Default::default()
        },
    );
    let genesis = x0x::groups::state_commit::GroupGenesis::new(
        hex::encode(state.agent.agent_id().as_bytes()),
        1_000,
    );
    info.genesis = Some(genesis);
    info.tags = vec!["secret-tag".to_string()];
    info.policy_revision = 3;
    info.roster_revision = 2;
    info.seal_commit(&kp, 1_100)?;
    info.seal_commit(&kp, 1_200)?;
    let stable_id = info.stable_group_id().to_string();
    assert_ne!(stable_id, mls_id);
    assert_eq!(info.state_revision, 2);
    assert!(!info.state_hash.is_empty());
    assert!(info.prev_state_hash.is_some());

    // Pending authority commit view (remove active seat, pin expected inviter).
    let mut pending_info = info.clone();
    pending_info.members_v2.clear();
    pending_info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    state
        .named_groups
        .write()
        .await
        .insert(mls_id.clone(), pending_info.clone());
    record_expected_join_result_inviter(
        state.as_ref(),
        join_result_key(&stable_id, &local_hex),
        foreign_hex,
    );

    let app = axum::Router::new()
        .route("/groups/:id", get(get_named_group))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::auth_middleware,
        ))
        .with_state(Arc::clone(&state));
    let session = state.sessions.issue();

    let req = Request::get(format!("/groups/{mls_id}"))
        .header("authorization", format!("Bearer {session}"))
        .body(Body::empty())?;
    let (status, body) = response_json(app.clone().oneshot(req).await?).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!({
            "ok": true,
            "group_id": mls_id,
            "stable_group_id": stable_id,
            "membership_state": "pending_authority_commit",
            "keys_state": "awaiting_keys",
            "state_revision": pending_info.state_revision,
            "state_hash": pending_info.state_hash,
            "prev_state_hash": pending_info.prev_state_hash,
        })
    );
    for forbidden_key in [
        "name",
        "description",
        "tags",
        "roster_revision",
        "policy_revision",
        "members",
    ] {
        assert!(
            body.get(forbidden_key).is_none(),
            "pending branch must not expose {forbidden_key}: {body}"
        );
    }

    // Awaiting keys view (TreeKEM active seat without ratchet).
    let mut awaiting_info = info.clone();
    awaiting_info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    state
        .named_groups
        .write()
        .await
        .insert(mls_id.clone(), awaiting_info.clone());
    let req = Request::get(format!("/groups/{mls_id}"))
        .header("authorization", format!("Bearer {session}"))
        .body(Body::empty())?;
    let (status, body) = response_json(app.clone().oneshot(req).await?).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!({
            "ok": true,
            "group_id": mls_id,
            "stable_group_id": stable_id,
            "membership_state": "awaiting_keys",
            "keys_state": "awaiting_keys",
            "state_revision": awaiting_info.state_revision,
            "state_hash": awaiting_info.state_hash,
            "prev_state_hash": awaiting_info.prev_state_hash,
        })
    );

    // Full branch (GSS active seat).
    state
        .named_groups
        .write()
        .await
        .insert(mls_id.clone(), info.clone());
    let req = Request::get(format!("/groups/{mls_id}"))
        .header("authorization", format!("Bearer {session}"))
        .body(Body::empty())?;
    let (status, body) = response_json(app.clone().oneshot(req).await?).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["group_id"], mls_id);
    assert_eq!(body["stable_group_id"], stable_id);
    assert_eq!(body["membership_state"], "active");
    assert_eq!(body["state_revision"], info.state_revision);
    assert_eq!(body["state_hash"], info.state_hash);
    assert_eq!(
        body["prev_state_hash"],
        serde_json::json!(info.prev_state_hash)
    );
    assert_eq!(body["name"], "HiddenSecretName");
    assert_eq!(body["tags"], serde_json::json!(["secret-tag"]));
    Ok(())
}

#[tokio::test]
async fn discover_groups_tag_q_limit_after_ordering_and_validation() -> Result<()> {
    use x0x::groups::GroupDiscoverability::{Hidden, ListedToContacts, PublicDirectory};

    let (state, _dir) = secure_endpoint_test_state().await?;

    let g1 = make_public_card_group(
        &state,
        "Alpha Group",
        &"11".repeat(16),
        vec!["  Rust ", "AI", "p2p"],
        PublicDirectory,
    );
    let g2 = make_public_card_group(
        &state,
        "Beta Group",
        &"22".repeat(16),
        vec!["rust", "ai"],
        ListedToContacts,
    );
    let g3 = make_public_card_group(
        &state,
        "Gamma Group",
        &"33".repeat(16),
        vec!["rust-lang", "ai"],
        PublicDirectory,
    );
    let g4 = make_public_card_group(
        &state,
        "Delta Group",
        &"44".repeat(16),
        vec!["rust", "web"],
        PublicDirectory,
    );
    let hidden = make_public_card_group(
        &state,
        "Secret Rust",
        &"55".repeat(16),
        vec!["rust", "ai"],
        Hidden,
    );

    {
        let mut groups = state.named_groups.write().await;
        // Insert out of order to prove deterministic group_id ASC sorting.
        groups.insert(g4.mls_group_id.clone(), g4.clone());
        groups.insert(g2.mls_group_id.clone(), g2.clone());
        groups.insert(hidden.mls_group_id.clone(), hidden);
        groups.insert(g3.mls_group_id.clone(), g3.clone());
        groups.insert(g1.mls_group_id.clone(), g1.clone());
    }

    // 1. Unfiltered: deterministic group_id ASC, next_after is null, Hidden excluded.
    let (status, body) = discover_with_query(&state, vec![]).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["next_after"], serde_json::Value::Null);
    let ids: Vec<&str> = body["groups"]
        .as_array()
        .expect("groups array")
        .iter()
        .filter_map(|g| g["group_id"].as_str())
        .collect();
    assert_eq!(
        ids,
        vec![
            g1.stable_group_id(),
            g2.stable_group_id(),
            g3.stable_group_id(),
            g4.stable_group_id(),
        ]
    );

    // 2. Repeated tag AND, normalized + deduplicated, exact match (g3 has "rust-lang", not "rust").
    let (status, body) = discover_with_query(
        &state,
        vec![("tag", "  RUST "), ("tag", "ai"), ("tag", "rust")],
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<&str> = body["groups"]
        .as_array()
        .expect("groups array")
        .iter()
        .filter_map(|g| g["group_id"].as_str())
        .collect();
    assert_eq!(ids, vec![g1.stable_group_id(), g2.stable_group_id()]);

    // 3. q + tag combined by AND.
    let (status, body) =
        discover_with_query(&state, vec![("q", "beta"), ("tag", "rust"), ("tag", "ai")]).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<&str> = body["groups"]
        .as_array()
        .expect("groups array")
        .iter()
        .filter_map(|g| g["group_id"].as_str())
        .collect();
    assert_eq!(ids, vec![g2.stable_group_id()]);

    // 4. Cursor pagination: truncation vs exact boundary.
    let (status, body) = discover_with_query(&state, vec![("limit", "2")]).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<&str> = body["groups"]
        .as_array()
        .expect("groups array")
        .iter()
        .filter_map(|g| g["group_id"].as_str())
        .collect();
    assert_eq!(ids, vec![g1.stable_group_id(), g2.stable_group_id()]);
    assert_eq!(body["next_after"], g2.stable_group_id());

    // Exact boundary after cursor: remaining == 2 == limit -> next_after must be null.
    let (status, body) = discover_with_query(
        &state,
        vec![("limit", "2"), ("after", g2.stable_group_id())],
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids: Vec<&str> = body["groups"]
        .as_array()
        .expect("groups array")
        .iter()
        .filter_map(|g| g["group_id"].as_str())
        .collect();
    assert_eq!(ids, vec![g3.stable_group_id(), g4.stable_group_id()]);
    assert_eq!(body["next_after"], serde_json::Value::Null);

    // Unknown params (including duplicates) are ignored.
    let (status, body) = discover_with_query(
        &state,
        vec![("unknown", "1"), ("unknown", "2"), ("limit", "500")],
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["groups"].as_array().map(Vec::len), Some(4));
    assert_eq!(body["next_after"], serde_json::Value::Null);

    // 5. Boundary valid tags: 16 raw tags and 32-byte padded tag.
    let padded_32 = format!("  {}  ", "x".repeat(32));
    let mut sixteen_tags: Vec<(&str, &str)> = (0..15).map(|_| ("tag", "rust")).collect();
    sixteen_tags.push(("tag", &padded_32));
    let (status, body) = discover_with_query(&state, sixteen_tags).await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 6. Error cases: duplicate_param, invalid_tag, too_many_tags, invalid_limit.
    for dup in [
        vec![("q", "a"), ("q", "b")],
        vec![("q", "a"), ("q", "")],
        vec![("limit", "1"), ("limit", "2")],
        vec![("after", "11"), ("after", "22")],
    ] {
        let (status, body) = discover_with_query(&state, dup).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["ok"], false);
        assert_eq!(body["reason"], "duplicate_param", "{body}");
    }

    let over_32 = "a".repeat(33);
    for bad_tag in ["", "   ", over_32.as_str()] {
        let (status, body) = discover_with_query(&state, vec![("tag", bad_tag)]).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["ok"], false);
        assert_eq!(body["reason"], "invalid_tag", "{body}");
    }

    let seventeen_tags: Vec<(&str, &str)> = (0..17).map(|_| ("tag", "rust")).collect();
    let (status, body) = discover_with_query(&state, seventeen_tags).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["ok"], false);
    assert_eq!(body["reason"], "too_many_tags", "{body}");

    for bad_limit in ["", "0", "501", "-1", "abc"] {
        let (status, body) = discover_with_query(&state, vec![("limit", bad_limit)]).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["ok"], false);
        assert_eq!(body["reason"], "invalid_limit", "{body}");
    }

    // Sanity-check key sets on 200 responses.
    let (status, body) = discover_with_query(&state, vec![("limit", "1")]).await?;
    assert_eq!(status, StatusCode::OK);
    let keys: BTreeSet<&str> = body
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, BTreeSet::from(["ok", "groups", "next_after"]));
    Ok(())
}
