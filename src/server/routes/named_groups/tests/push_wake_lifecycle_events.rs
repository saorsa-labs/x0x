//! Push/wake tests for group lifecycle SSE events, `/rider/events` isolation,
//! session-bearer scoping, and prompt `< 500 ms` subscription in
//! `spawn_secure_group_chat_listener`.

use super::*;
use axum::body::Body;
use axum::http::Request;
use axum::routing::{delete, get, post};
use futures::StreamExt as _;
use std::time::{Duration, Instant};
use tower::ServiceExt as _;

struct SseClientStream {
    body: axum::body::BodyDataStream,
    buf: String,
}

impl SseClientStream {
    async fn connect(app: &axum::Router, path: &str, token: &str) -> Result<Self> {
        let req = Request::get(path)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())?;
        let resp = app.clone().oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::OK, "SSE connect {path} failed");
        Ok(Self {
            body: resp.into_body().into_data_stream(),
            buf: String::new(),
        })
    }

    async fn next_json_within(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<(String, serde_json::Value)>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(pos) = self.buf.find("\n\n") {
                let frame = self.buf[..pos].to_string();
                self.buf.drain(..pos + 2);
                let mut ev_name = String::new();
                let mut data_lines = Vec::new();
                for raw in frame.lines() {
                    let line = raw.trim_end_matches('\r');
                    if let Some(ev) = line.strip_prefix("event:") {
                        ev_name = ev.trim().to_string();
                    } else if let Some(d) = line.strip_prefix("data:") {
                        data_lines.push(d.strip_prefix(' ').unwrap_or(d));
                    }
                }
                if data_lines.is_empty() {
                    continue;
                }
                let val: serde_json::Value = serde_json::from_str(&data_lines.join("\n"))?;
                let payload = val
                    .get("data")
                    .filter(|v| v.is_object())
                    .cloned()
                    .unwrap_or(val);
                return Ok(Some((ev_name, payload)));
            }
            match tokio::time::timeout_at(deadline, self.body.next()).await {
                Ok(Some(Ok(bytes))) => {
                    self.buf
                        .push_str(&String::from_utf8_lossy(&bytes).replace('\r', ""));
                }
                Ok(Some(Err(e))) => anyhow::bail!("sse stream read error: {e}"),
                Ok(None) | Err(_) => return Ok(None),
            }
        }
    }

    async fn expect_event(
        &mut self,
        expected_type: &str,
        timeout: Duration,
    ) -> Result<serde_json::Value> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                anyhow::bail!("timed out waiting for SSE event {expected_type}");
            }
            let Some((ev, payload)) = self.next_json_within(rem).await? else {
                anyhow::bail!("no SSE event received while waiting for {expected_type}");
            };
            if ev == expected_type {
                return Ok(payload);
            }
        }
    }

    async fn assert_quiet(&mut self, window: Duration) -> Result<()> {
        if let Some((ev, payload)) = self.next_json_within(window).await? {
            anyhow::bail!("expected no SSE event, but received {ev}: {payload}");
        }
        Ok(())
    }
}

fn events_app(state: &Arc<AppState>) -> axum::Router {
    axum::Router::new()
        .route("/events", get(crate::server::sse::events_sse))
        .route(
            "/rider/events",
            get(crate::server::routes::rider_events_sse),
        )
        .route("/groups/:id/join-status", get(get_group_join_status))
        .route("/mls/groups", post(crate::server::routes::create_mls_group))
        .route(
            "/mls/groups/:id/members",
            post(crate::server::routes::add_mls_member),
        )
        .route(
            "/mls/groups/:id/members/:agent_id",
            delete(crate::server::routes::remove_mls_member),
        )
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(state),
            auth::auth_middleware,
        ))
        .with_state(Arc::clone(state))
}

#[tokio::test]
async fn sse_delivers_member_changed_and_group_updated_once_per_durable_transition() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let app = events_app(&state);
    let mut sse = SseClientStream::connect(&app, "/events", &state.api_token).await?;

    let group_id = "aa".repeat(32);
    let local_id = state.agent.agent_id();
    let local_hex = hex::encode(local_id.as_bytes());
    let alice_hex = "11".repeat(32);
    let bob_hex = "22".repeat(32);

    let mut info = x0x::groups::GroupInfo::new(
        "Lifecycle Alpha".to_string(),
        "initial".to_string(),
        local_id,
        group_id.clone(),
    );
    info.policy = x0x::groups::GroupPolicyPreset::PublicOpen.to_policy();
    info.recompute_state_hash();

    let seed_alpha = info.clone();
    let outcome = persist_named_groups_mutation(&state, |groups| {
        groups.insert(group_id.clone(), seed_alpha);
        true
    })
    .await?;
    assert_eq!(outcome, AtomicWriteOutcome::Durable);
    sse.assert_quiet(Duration::from_millis(80)).await?;

    // 1. Plain member add -> fires `group.member_changed` ("added") once.
    info.add_member(
        alice_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(local_hex.clone()),
        None,
    );
    info.roster_revision += 1;
    info.state_revision += 1;
    info.recompute_state_hash();
    assert_eq!(
        persist_named_group_info(&state, &group_id, info.clone()).await?,
        AtomicWriteOutcome::Durable
    );
    let ev = sse
        .expect_event("group.member_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["group_id"], group_id);
    assert_eq!(ev["action"], "added");
    assert_eq!(ev["agent_id"], alice_hex);
    assert_eq!(ev["role"], "member");
    assert!(
        ev.get("origin").is_none(),
        "plain add must omit origin: {ev}"
    );

    // Duplicate/replayed commit save -> zero extra events.
    assert_eq!(
        persist_named_group_info(&state, &group_id, info.clone()).await?,
        AtomicWriteOutcome::Durable
    );
    sse.assert_quiet(Duration::from_millis(80)).await?;

    // 2. Invite redemption add -> carries `origin: "invite"`, hashed `invite_id`, and `inviter`.
    let raw_secret = "super-secret-invite-token-never-on-sse";
    info.issued_invites.insert(
        raw_secret.to_string(),
        x0x::groups::IssuedInviteRecord {
            created_at_secs: 1_000,
            expires_at_secs: 9_999_999_999,
            max_role: x0x::groups::GroupRole::Member,
            consumed_by: Some(bob_hex.clone()),
            consumed_at_ms: Some(2_000),
            intended_joiner: None,
            origin: Default::default(),
            signed_link: None,
            base_roster_root: None,
        },
    );
    info.add_member(
        bob_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(local_hex.clone()),
        None,
    );
    info.roster_revision += 1;
    info.state_revision += 1;
    info.recompute_state_hash();
    assert_eq!(
        persist_named_group_info(&state, &group_id, info.clone()).await?,
        AtomicWriteOutcome::Durable
    );
    let ev = sse
        .expect_event("group.member_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["action"], "added");
    assert_eq!(ev["agent_id"], bob_hex);
    assert_eq!(ev["origin"], "invite");
    assert_eq!(
        ev["invite_id"],
        lifecycle_events::invite_id_from_secret(raw_secret)
    );
    assert_eq!(ev["inviter"], local_hex);
    assert!(
        !ev.to_string().contains(raw_secret),
        "raw invite secret must never leak onto SSE: {ev}"
    );

    // 3. Role changed -> fires once with `old_role` and `role`.
    info.set_member_role(&alice_hex, x0x::groups::GroupRole::Admin);
    info.roster_revision += 1;
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &group_id, info.clone()).await?;
    let ev = sse
        .expect_event("group.member_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["action"], "role_changed");
    assert_eq!(ev["agent_id"], alice_hex);
    assert_eq!(ev["old_role"], "member");
    assert_eq!(ev["role"], "admin");

    // 4. Ban, TreeKEM unban (Banned -> Removed), re-add via reseat, and remove.
    info.ban_member(&bob_hex, Some(local_hex.clone()));
    info.roster_revision += 1;
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &group_id, info.clone()).await?;
    let ev = sse
        .expect_event("group.member_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["action"], "banned");
    assert_eq!(ev["agent_id"], bob_hex);

    if let Some(m) = info.members_v2.get_mut(&bob_hex) {
        m.state = x0x::groups::GroupMemberState::Removed;
        m.removed_by = None;
    }
    info.roster_revision += 1;
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &group_id, info.clone()).await?;
    let ev = sse
        .expect_event("group.member_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["action"], "unbanned");
    assert_eq!(ev["agent_id"], bob_hex);

    info.add_member(
        bob_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(local_hex.clone()),
        None,
    );
    info.roster_revision += 1;
    info.state_revision += 1;
    info.recompute_state_hash();
    lifecycle_events::with_apply_lifecycle_context(
        lifecycle_events::ApplyLifecycleContext {
            invite_redemption: None,
            reseat_subject: Some(bob_hex.clone()),
            defer_join_status: false,
        },
        persist_named_group_info(&state, &group_id, info.clone()),
    )
    .await?;
    let ev = sse
        .expect_event("group.member_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["action"], "reseated");
    assert_eq!(ev["agent_id"], bob_hex);

    info.remove_member(&bob_hex, Some(local_hex.clone()));
    info.roster_revision += 1;
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &group_id, info.clone()).await?;
    let ev = sse
        .expect_event("group.member_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["action"], "removed");
    assert_eq!(ev["agent_id"], bob_hex);

    // 5. Group updates: metadata, policy, quarantined, quarantine_cleared, withdrawn.
    info.name = "Lifecycle Beta".to_string();
    info.description = "updated".to_string();
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &group_id, info.clone()).await?;
    let ev = sse
        .expect_event("group.updated", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["kind"], "metadata");
    assert_eq!(ev["name"], "Lifecycle Beta");
    assert_eq!(ev["description"], "updated");

    info.policy = x0x::groups::GroupPolicyPreset::PublicAnnounce.to_policy();
    info.policy_revision += 1;
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &group_id, info.clone()).await?;
    let ev = sse
        .expect_event("group.updated", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["kind"], "policy");
    assert_eq!(ev["policy_revision"], info.policy_revision);

    let dummy_commit = x0x::groups::state_commit::GroupStateCommit {
        group_id: group_id.clone(),
        revision: info.state_revision,
        prev_state_hash: info.prev_state_hash.clone(),
        roster_root: String::new(),
        policy_hash: String::new(),
        public_meta_hash: String::new(),
        security_binding: None,
        state_hash: info.state_hash.clone(),
        withdrawn: false,
        committed_by: local_hex.clone(),
        committed_at: 9_000,
        signer_public_key: String::new(),
        signature: String::new(),
    };
    info.fork_quarantine = Some(x0x::groups::ForkQuarantine {
        revision: info.state_revision,
        state_hash: "ff".repeat(32),
        committed_by: alice_hex.clone(),
        observed_at_ms: 9_000,
        snapshot: x0x::groups::ForkSnapshot {
            terminal_commit: dummy_commit.clone(),
            conflicting_commit: dummy_commit,
            classification: None,
        },
        no_anchor: true,
    });
    persist_named_group_info(&state, &group_id, info.clone()).await?;
    let ev = sse
        .expect_event("group.updated", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["kind"], "quarantined");
    assert_eq!(ev["fork_quarantined"], true);

    info.fork_quarantine = None;
    persist_named_group_info(&state, &group_id, info.clone()).await?;
    let ev = sse
        .expect_event("group.updated", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["kind"], "quarantine_cleared");
    assert_eq!(ev["fork_quarantined"], false);

    info.withdrawn = true;
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &group_id, info.clone()).await?;
    let ev = sse
        .expect_event("group.updated", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["kind"], "withdrawn");
    assert_eq!(ev["withdrawn"], true);

    // Duplicate persist of withdrawn state -> zero extra events.
    persist_named_group_info(&state, &group_id, info).await?;
    sse.assert_quiet(Duration::from_millis(80)).await?;
    Ok(())
}

#[tokio::test]
async fn sse_delivers_keys_ready_and_epoch_changed_across_gss_treekem_and_raw_mls() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let app = events_app(&state);
    let mut sse = SseClientStream::connect(&app, "/events", &state.api_token).await?;

    let local_id = state.agent.agent_id();
    let local_hex = hex::encode(local_id.as_bytes());

    // 1. GSS encrypted group: keyless -> shared_secret delivered -> epoch rotated.
    let gss_id = "33".repeat(32);
    let mut gss = x0x::groups::GroupInfo::new(
        "GSS Space".to_string(),
        String::new(),
        x0x::identity::AgentId([0x77; 32]),
        gss_id.clone(),
    );
    gss.secure_plane = x0x::mls::SecureGroupPlane::Gss;
    gss.shared_secret = None;
    gss.secret_epoch = 1;
    gss.add_member(
        local_hex.clone(),
        x0x::groups::GroupRole::Member,
        None,
        None,
    );
    let seed_gss = gss.clone();
    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            groups.insert(gss_id.clone(), seed_gss);
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );
    sse.expect_event("group.member_changed", Duration::from_secs(1))
        .await?;
    let gss_status_await = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(gss_status_await["group_id"], gss_id);
    assert_eq!(gss_status_await["join_state"], "awaiting_keys");
    assert_eq!(gss_status_await["keys_state"], "awaiting_keys");
    sse.assert_quiet(Duration::from_millis(60)).await?;

    gss.shared_secret = Some(vec![0x99; 32]);
    assert_eq!(
        persist_named_group_info(&state, &gss_id, gss.clone()).await?,
        AtomicWriteOutcome::Durable
    );
    let ev = sse
        .expect_event("group.keys_ready", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["group_id"], gss_id);
    assert_eq!(ev["secure_plane"], "gss");
    assert_eq!(ev["secret_epoch"], 1);
    assert_eq!(ev["keys_state"], "ready");
    let gss_status_ready = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(gss_status_ready["group_id"], gss_id);
    assert_eq!(gss_status_ready["join_state"], "idle");
    assert_eq!(gss_status_ready["membership_state"], "active");
    assert_eq!(gss_status_ready["keys_state"], "ready");

    gss.secret_epoch = 2;
    gss.shared_secret = Some(vec![0xaa; 32]);
    assert_eq!(
        persist_named_group_info(&state, &gss_id, gss.clone()).await?,
        AtomicWriteOutcome::Durable
    );
    let ev = sse
        .expect_event("group.epoch_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["group_id"], gss_id);
    assert_eq!(ev["secure_plane"], "gss");
    assert_eq!(ev["secret_epoch"], 2);
    assert_eq!(ev["keys_state"], "ready");

    assert_eq!(
        persist_named_group_info(&state, &gss_id, gss).await?,
        AtomicWriteOutcome::Durable
    );
    sse.assert_quiet(Duration::from_millis(60)).await?;

    // 2. TreeKEM encrypted group: creation / Welcome keys_ready -> epoch rotation.
    let tk_id = "44".repeat(32);
    let tk_bytes = hex::decode(&tk_id)?;
    let seed = agent_treekem_seed(&state.agent, &tk_bytes);
    let tk_group = x0x::mls::TreeKemMlsGroup::create(tk_bytes, local_id, &seed)?;
    let mut tk_info = x0x::groups::GroupInfo::new(
        "TreeKEM Space".to_string(),
        String::new(),
        local_id,
        tk_id.clone(),
    );
    tk_info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    tk_info.shared_secret = None;
    tk_info.secret_epoch = tk_group.epoch();
    let tk_arc = Arc::new(tokio::sync::Mutex::new(tk_group));
    state
        .treekem_groups
        .write()
        .await
        .insert(tk_id.clone(), Arc::clone(&tk_arc));
    {
        let guard = tk_arc.lock().await;
        persist_treekem_and_named_groups_atomic_with_info(&state, &tk_id, tk_info.clone(), &guard)
            .await?;
    }
    let ev = sse
        .expect_event("group.keys_ready", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["group_id"], tk_id);
    assert_eq!(ev["secure_plane"], "treekem");
    assert_eq!(ev["keys_state"], "ready");

    let tk_peer_id = x0x::identity::AgentId([0x45; 32]);
    let tk_peer_prep = x0x::mls::TreeKemMlsGroup::prepare_member(tk_peer_id, &[0x46; 32])?;
    {
        let mut guard = tk_arc.lock().await;
        let _ = guard.add_member(tk_peer_id, tk_peer_prep.key_package_bytes())?;
        tk_info.secret_epoch = guard.epoch();
        tk_info.state_revision += 1;
        tk_info.recompute_state_hash();
        persist_treekem_and_named_groups_atomic_with_info(&state, &tk_id, tk_info.clone(), &guard)
            .await?;
    }
    let ev = sse
        .expect_event("group.epoch_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["group_id"], tk_id);
    assert_eq!(ev["secure_plane"], "treekem");
    assert_eq!(ev["secret_epoch"], tk_info.secret_epoch);
    assert_eq!(ev["keys_state"], "ready");

    // 3. Raw `/mls/groups/*` mutations emit `keys_ready` then `epoch_changed`.
    let create_req = Request::post("/mls/groups")
        .header("authorization", format!("Bearer {}", state.api_token))
        .header("content-type", "application/json")
        .body(Body::from("{}"))?;
    let create_resp = app.clone().oneshot(create_req).await?;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let (_, created_json) = response_json(create_resp).await?;
    let raw_mls_id = created_json["group_id"]
        .as_str()
        .expect("raw mls group_id")
        .to_string();

    let ev = sse
        .expect_event("group.keys_ready", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["group_id"], raw_mls_id);
    assert_eq!(ev["secure_plane"], "mls");
    assert_eq!(ev["keys_state"], "ready");
    let initial_epoch = ev["secret_epoch"].as_u64().expect("epoch");

    let peer_hex = "55".repeat(32);
    let add_req = Request::post(format!("/mls/groups/{raw_mls_id}/members"))
        .header("authorization", format!("Bearer {}", state.api_token))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "agent_id": peer_hex }).to_string(),
        ))?;
    let add_resp = app.clone().oneshot(add_req).await?;
    assert_eq!(add_resp.status(), StatusCode::OK);
    let ev = sse
        .expect_event("group.epoch_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["group_id"], raw_mls_id);
    assert_eq!(ev["secure_plane"], "mls");
    let after_add_epoch = ev["secret_epoch"].as_u64().expect("epoch after add");
    assert!(after_add_epoch > initial_epoch);

    let rem_req = Request::delete(format!("/mls/groups/{raw_mls_id}/members/{peer_hex}"))
        .header("authorization", format!("Bearer {}", state.api_token))
        .body(Body::empty())?;
    let rem_resp = app.clone().oneshot(rem_req).await?;
    assert_eq!(rem_resp.status(), StatusCode::OK);
    let ev = sse
        .expect_event("group.epoch_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["group_id"], raw_mls_id);
    assert_eq!(ev["secure_plane"], "mls");
    assert!(ev["secret_epoch"].as_u64().expect("epoch after remove") > after_add_epoch);
    Ok(())
}

#[tokio::test]
async fn sse_delivers_join_status_and_join_request_outcome_once_per_transition() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let app = events_app(&state);
    let mut sse = SseClientStream::connect(&app, "/events", &state.api_token).await?;

    let local_id = state.agent.agent_id();
    let local_hex = hex::encode(local_id.as_bytes());
    let authority_id = x0x::identity::AgentId([0x61; 32]);
    let authority_hex = hex::encode(authority_id.as_bytes());

    // 1. Join status progression: pending_authority_commit -> pending_cause -> awaiting_keys -> active+ready.
    let join_gid = "66".repeat(32);
    let mut stub = x0x::groups::GroupInfo::new(
        "Joining Space".to_string(),
        String::new(),
        authority_id,
        join_gid.clone(),
    );
    stub.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    state
        .named_groups
        .write()
        .await
        .insert(join_gid.clone(), stub.clone());
    state
        .pending_join_stubs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(join_gid.clone());
    record_expected_join_result_inviter(
        state.as_ref(),
        join_result_key(&join_gid, &local_hex),
        authority_hex.clone(),
    );
    state
        .pending_join_attempts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            join_result_key(&join_gid, &local_hex),
            PendingJoinAttempt {
                attempt_id: "att-1".to_string(),
                local_group_key: join_gid.clone(),
                invite_fingerprint: "11".repeat(32),
                invite_group_id: join_gid.clone(),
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
    lifecycle_events::begin_join_tracking(&state, &join_gid, &join_gid);
    lifecycle_events::refresh_join_status_for_group(&state, &join_gid).await;

    let ev = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["group_id"], join_gid);
    assert_eq!(ev["join_state"], "pending_authority_commit");
    assert_eq!(ev["keys_state"], "awaiting_keys");
    assert!(ev["pending_cause"].is_null());

    // Unchanged refresh -> zero duplicate events.
    lifecycle_events::refresh_join_status_for_group(&state, &join_gid).await;
    sse.assert_quiet(Duration::from_millis(60)).await?;

    // Pending cause updated -> emits once.
    {
        let mut attempts = state
            .pending_join_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(att) = attempts.get_mut(&join_result_key(&join_gid, &local_hex)) {
            att.held_pending_notice = Some(HeldJoinPendingNotice {
                cause: "owner_certificate_pending".to_string(),
                detail: JoinPendingNoticeDetail {
                    count: Some(1),
                    revision: Some(2),
                    digests: Vec::new(),
                },
                issued_at_ms: 5_000,
                signer_agent_id: authority_hex.clone(),
                canonical_hash: "ab".repeat(32),
            });
        }
    }
    lifecycle_events::refresh_join_status_for_group(&state, &join_gid).await;
    let ev = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["join_state"], "pending_authority_commit");
    assert_eq!(ev["pending_cause"]["cause"], "owner_certificate_pending");

    // Seated without ratchet -> awaiting_keys.
    stub.add_member(
        local_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(authority_hex.clone()),
        None,
    );
    stub.roster_revision += 1;
    stub.state_revision += 1;
    stub.recompute_state_hash();
    clear_expected_join_result_inviter(state.as_ref(), &join_result_key(&join_gid, &local_hex));
    state
        .pending_join_stubs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&join_gid);
    persist_named_group_info(&state, &join_gid, stub.clone()).await?;
    let ev = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["join_state"], "awaiting_keys");
    assert_eq!(ev["membership_state"], "awaiting_keys");
    assert_eq!(ev["keys_state"], "awaiting_keys");

    // Ratchet installed -> active + ready.
    let tk_bytes = hex::decode(&join_gid)?;
    let seed = agent_treekem_seed(&state.agent, &tk_bytes);
    let tk = x0x::mls::TreeKemMlsGroup::create(tk_bytes, local_id, &seed)?;
    state
        .treekem_groups
        .write()
        .await
        .insert(join_gid.clone(), Arc::new(tokio::sync::Mutex::new(tk)));
    state
        .pending_join_attempts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&join_result_key(&join_gid, &local_hex));
    lifecycle_events::refresh_join_status_for_group(&state, &join_gid).await;
    let ev = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["join_state"], "idle");
    assert_eq!(ev["membership_state"], "active");
    assert_eq!(ev["keys_state"], "ready");

    lifecycle_events::refresh_join_status_for_group(&state, &join_gid).await;
    sse.assert_quiet(Duration::from_millis(60)).await?;

    // Refused join outcome -> emits terminal `last_join_outcome` once.
    let refused_gid = "67".repeat(32);
    lifecycle_events::begin_join_tracking(&state, &refused_gid, &refused_gid);
    state
        .last_join_outcomes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            refused_gid.clone(),
            LastJoinOutcome {
                outcome: "refused",
                reason: Some("banned"),
                rejected_reason: None,
                finished_at_ms: 8_888,
            },
        );
    lifecycle_events::refresh_join_status_for_group(&state, &refused_gid).await;
    let ev = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["group_id"], refused_gid);
    assert_eq!(ev["last_join_outcome"]["outcome"], "refused");
    assert_eq!(ev["last_join_outcome"]["reason"], "banned");

    // 2. Join request outcomes: refused, rejected, approved (each once).
    let req_gid = "77".repeat(32);
    let mut req_group = x0x::groups::GroupInfo::new(
        "Request Space".to_string(),
        String::new(),
        authority_id,
        req_gid.clone(),
    );
    req_group.policy = x0x::groups::GroupPolicyPreset::PublicRequestSecure.to_policy();
    req_group.shared_secret = None;
    let req_refused = x0x::groups::JoinRequest::new(
        req_gid.clone(),
        local_hex.clone(),
        Some("let me in".to_string()),
        1_000,
    );
    let refused_rid = req_refused.request_id.clone();
    req_group
        .join_requests
        .insert(refused_rid.clone(), req_refused);
    let seed_req_group = req_group.clone();
    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            groups.insert(req_gid.clone(), seed_req_group);
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );

    let digest = [0x42; 32];
    insert_requester_offer_obligation(
        &state,
        RequesterOfferObligation {
            group_id: req_gid.clone(),
            request_id: refused_rid.clone(),
            requester_agent_id: local_hex.clone(),
            authority_agent_id: authority_hex.clone(),
            envelope_bytes: vec![1, 2, 3],
            digest,
            byte_size: 3,
            first_seen_ms: 1_000,
            next_retry_at_ms: 3_600_000,
            retry_count: 0,
            refusal: None,
            reseal_count: 0,
        },
    )
    .await
    .map_err(|e| anyhow::anyhow!(e))?;

    let outcome_wire = x0x::groups::join_outcome::JoinRequestOutcome {
        group_id: req_gid.clone(),
        request_id: refused_rid.clone(),
        envelope_digest: hex::encode(digest),
        reason: x0x::groups::join_outcome::JoinRequestRefusalReason::Banned,
        head: None,
    }
    .encode()
    .map_err(|e| anyhow::anyhow!(e))?;
    let typed_dm = crate::dm_inbox::DmTypedPayload {
        sender: authority_id,
        machine_id: x0x::identity::MachineId([0u8; 32]),
        payload: outcome_wire,
        verified: true,
        trust_decision: None,
        received_at_unix_ms: 2_000,
        request_id: [0u8; 16],
        completion: None,
    };

    let disp = join_request_outcome::handle_join_request_outcome_typed_payload(&state, &typed_dm)
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    assert_eq!(disp, crate::dm_inbox::DmTypedPayloadCompletion::Inserted);
    let ev = sse
        .expect_event("group.join_request_outcome", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["group_id"], req_gid);
    assert_eq!(ev["request_id"], refused_rid);
    assert_eq!(ev["outcome"], "refused");
    assert_eq!(ev["reason"], "banned");
    assert_eq!(ev["retryable"], false);

    // Duplicate refusal delivery -> Duplicate disposition and zero events.
    let disp_again =
        join_request_outcome::handle_join_request_outcome_typed_payload(&state, &typed_dm)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    assert_eq!(
        disp_again,
        crate::dm_inbox::DmTypedPayloadCompletion::Duplicate
    );
    sse.assert_quiet(Duration::from_millis(60)).await?;

    // Rejected transition -> emits once.
    if let Some(r) = req_group.join_requests.get_mut(&refused_rid) {
        r.status = x0x::groups::JoinRequestStatus::Rejected;
    }
    req_group.state_revision += 1;
    req_group.recompute_state_hash();
    assert_eq!(
        persist_named_group_info(&state, &req_gid, req_group.clone()).await?,
        AtomicWriteOutcome::Durable
    );
    let ev = sse
        .expect_event("group.join_request_outcome", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["request_id"], refused_rid);
    assert_eq!(ev["outcome"], "rejected");

    // Approved transition -> emits once.
    let req_approved =
        x0x::groups::JoinRequest::new(req_gid.clone(), local_hex.clone(), None, 3_000);
    let approved_rid = req_approved.request_id.clone();
    req_group
        .join_requests
        .insert(approved_rid.clone(), req_approved);
    assert_eq!(
        persist_named_group_info(&state, &req_gid, req_group.clone()).await?,
        AtomicWriteOutcome::Durable
    );

    let next_roster_rev = req_group.roster_revision + 1;
    set_join_request_approved(
        &mut req_group,
        &approved_rid,
        &authority_hex,
        &local_hex,
        next_roster_rev,
        4_000,
    );
    req_group.state_revision += 1;
    req_group.recompute_state_hash();
    assert_eq!(
        persist_named_group_info(&state, &req_gid, req_group.clone()).await?,
        AtomicWriteOutcome::Durable
    );
    let ev = sse
        .expect_event("group.join_request_outcome", Duration::from_secs(1))
        .await?;
    assert_eq!(ev["request_id"], approved_rid);
    assert_eq!(ev["outcome"], "approved");

    let member_ev = sse
        .expect_event("group.member_changed", Duration::from_secs(1))
        .await?;
    assert_eq!(member_ev["action"], "added");
    let awaiting_ev = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(awaiting_ev["group_id"], req_gid);
    assert_eq!(awaiting_ev["join_state"], "awaiting_keys");
    assert_eq!(awaiting_ev["keys_state"], "awaiting_keys");

    // Duplicate persist while still awaiting GSS secret -> silence.
    persist_named_group_info(&state, &req_gid, req_group.clone()).await?;
    sse.assert_quiet(Duration::from_millis(60)).await?;

    // Delivering the GSS shared secret transitions `keys_state` to `ready` and emits once.
    req_group.shared_secret = Some(vec![0x77; 32]);
    assert_eq!(
        persist_named_group_info(&state, &req_gid, req_group.clone()).await?,
        AtomicWriteOutcome::Durable
    );
    let keys_ev = sse
        .expect_event("group.keys_ready", Duration::from_secs(1))
        .await?;
    assert_eq!(keys_ev["group_id"], req_gid);
    assert_eq!(keys_ev["secure_plane"], "gss");
    assert_eq!(keys_ev["keys_state"], "ready");
    let ready_ev = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(ready_ev["group_id"], req_gid);
    assert_eq!(ready_ev["join_state"], "idle");
    assert_eq!(ready_ev["membership_state"], "active");
    assert_eq!(ready_ev["keys_state"], "ready");

    persist_named_group_info(&state, &req_gid, req_group).await?;
    sse.assert_quiet(Duration::from_millis(60)).await?;
    Ok(())
}

#[tokio::test]
async fn untracked_awaiting_keys_and_effective_keys_join_status_resolve_cleanly() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let local_id = state.agent.agent_id();
    let local_hex = hex::encode(local_id.as_bytes());
    let authority_id = x0x::identity::AgentId([0x84; 32]);

    // Seed two pre-existing `awaiting_keys` groups directly into `named_groups`
    // (simulating daemon restart before `SecureShareDelivered` / TreeKEM Welcome):
    // 1) GSS MlsEncrypted without `shared_secret` (tracked via `GET /join-status`).
    let gss_gid = "85".repeat(32);
    let mut gss_info = x0x::groups::GroupInfo::new(
        "Restarted GSS".to_string(),
        String::new(),
        authority_id,
        gss_gid.clone(),
    );
    gss_info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
    gss_info.shared_secret = None;
    gss_info.add_member(
        local_hex.clone(),
        x0x::groups::GroupRole::Member,
        None,
        None,
    );

    // 2) TreeKEM MlsEncrypted without local ratchet (tracked via `seed_join_status_tracker`).
    let tk_gid = "86".repeat(32);
    let mut tk_info = x0x::groups::GroupInfo::new(
        "Restarted TreeKEM".to_string(),
        String::new(),
        authority_id,
        tk_gid.clone(),
    );
    tk_info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    tk_info.shared_secret = None;
    tk_info.add_member(
        local_hex.clone(),
        x0x::groups::GroupRole::Member,
        None,
        None,
    );

    {
        let mut groups = state.named_groups.write().await;
        groups.insert(gss_gid.clone(), gss_info.clone());
        groups.insert(tk_gid.clone(), tk_info.clone());
    }

    let app = events_app(&state);
    let mut sse = SseClientStream::connect(&app, "/events", &state.api_token).await?;

    // Plain `GET /groups/:id/join-status` preserves backward-compatible `not_applicable`
    // for GSS while `?effective_keys=true` exposes `awaiting_keys` (and arms tracking).
    let plain_req = Request::get(format!("/groups/{gss_gid}/join-status"))
        .header("authorization", format!("Bearer {}", state.api_token))
        .body(Body::empty())?;
    let (plain_code, plain_body) = response_json(app.clone().oneshot(plain_req).await?).await?;
    assert_eq!(plain_code, StatusCode::OK);
    assert_eq!(plain_body["join_state"], "idle");
    assert_eq!(plain_body["keys_state"], "not_applicable");

    let eff_req = Request::get(format!("/groups/{gss_gid}/join-status?effective_keys=true"))
        .header("authorization", format!("Bearer {}", state.api_token))
        .body(Body::empty())?;
    let (eff_code, eff_body) = response_json(app.clone().oneshot(eff_req).await?).await?;
    assert_eq!(eff_code, StatusCode::OK);
    assert_eq!(eff_body["join_state"], "awaiting_keys");
    assert_eq!(eff_body["membership_state"], "awaiting_keys");
    assert_eq!(eff_body["keys_state"], "awaiting_keys");
    sse.assert_quiet(Duration::from_millis(50)).await?;

    // Seed startup tracker for `tk_gid` as `serve_with_options_inner` does.
    lifecycle_events::seed_join_status_tracker(&state).await;

    // Install GSS secret -> emits `group.keys_ready` and `group.join_status` (`ready`),
    // and `?effective_keys=true` now reports `ready`.
    gss_info.shared_secret = Some(vec![0x42; 32]);
    persist_named_group_info(&state, &gss_gid, gss_info).await?;
    let gss_kr = sse
        .expect_event("group.keys_ready", Duration::from_secs(1))
        .await?;
    assert_eq!(gss_kr["group_id"], gss_gid);
    assert_eq!(gss_kr["secure_plane"], "gss");
    let gss_js = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(gss_js["group_id"], gss_gid);
    assert_eq!(gss_js["join_state"], "idle");
    assert_eq!(gss_js["membership_state"], "active");
    assert_eq!(gss_js["keys_state"], "ready");

    let eff_ready_req = Request::get(format!("/groups/{gss_gid}/join-status?effective_keys=true"))
        .header("authorization", format!("Bearer {}", state.api_token))
        .body(Body::empty())?;
    let (eff_ready_code, eff_ready_body) =
        response_json(app.clone().oneshot(eff_ready_req).await?).await?;
    assert_eq!(eff_ready_code, StatusCode::OK);
    assert_eq!(eff_ready_body["join_state"], "idle");
    assert_eq!(eff_ready_body["membership_state"], "active");
    assert_eq!(eff_ready_body["keys_state"], "ready");

    // Install TreeKEM ratchet on startup-seeded `tk_gid` -> emits `group.join_status` (`ready`).
    let tk_bytes = hex::decode(&tk_gid)?;
    let seed = agent_treekem_seed(&state.agent, &tk_bytes);
    let tk = x0x::mls::TreeKemMlsGroup::create(tk_bytes, local_id, &seed)?;
    install_joined_treekem_group_after_crypto_recheck(
        &state,
        &tk_gid,
        tk_info,
        tk,
        "test_restart_welcome",
    )
    .await?;
    let tk_kr = sse
        .expect_event("group.keys_ready", Duration::from_secs(1))
        .await?;
    assert_eq!(tk_kr["group_id"], tk_gid);
    assert_eq!(tk_kr["secure_plane"], "treekem");
    let tk_js = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(tk_js["group_id"], tk_gid);
    assert_eq!(tk_js["join_state"], "idle");
    assert_eq!(tk_js["membership_state"], "active");
    assert_eq!(tk_js["keys_state"], "ready");

    sse.assert_quiet(Duration::from_millis(60)).await?;
    Ok(())
}

#[tokio::test]
async fn session_bearer_group_scope_and_rider_events_exclude_group_lifecycle() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let local_id = state.agent.agent_id();
    let local_hex = hex::encode(local_id.as_bytes());
    let rider_sub_hex = "91".repeat(32);
    let other_peer_hex = "92".repeat(32);

    let granted_gid = "81".repeat(32);
    let mut granted = x0x::groups::GroupInfo::new(
        "Granted Space".to_string(),
        "private desc".to_string(),
        local_id,
        granted_gid.clone(),
    );
    granted.secure_plane = x0x::mls::SecureGroupPlane::Gss;
    granted.shared_secret = Some(vec![0x11; 32]);
    granted.secret_epoch = 1;
    let seed_granted = granted.clone();
    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            groups.insert(granted_gid.clone(), seed_granted);
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );

    let ungranted_gid = "82".repeat(32);
    let mut ungranted = x0x::groups::GroupInfo::new(
        "Foreign Private Space".to_string(),
        "top secret".to_string(),
        x0x::identity::AgentId([0x99; 32]),
        ungranted_gid.clone(),
    );
    ungranted.secure_plane = x0x::mls::SecureGroupPlane::Gss;
    let seed_ungranted = ungranted.clone();
    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            groups.insert(ungranted_gid.clone(), seed_ungranted);
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );

    let session_token = state.sessions.issue();
    let rider_token = state
        .rider_tokens
        .lock()
        .await
        .issue(
            rider_sub_hex.clone(),
            vec![granted_gid.clone()],
            None,
            600,
            "93".repeat(32),
            None,
            None,
            crate::server::rider_auth::unix_now_secs(),
            vec!["inbox:read".to_string()],
        )
        .await?
        .0;

    let app = events_app(&state);
    let mut owner_sse = SseClientStream::connect(&app, "/events", &state.api_token).await?;
    let mut session_sse = SseClientStream::connect(&app, "/events", &session_token).await?;
    let mut rider_sse = SseClientStream::connect(&app, "/rider/events", &rider_token).await?;

    // 1. Update on ungranted private group where local daemon has NO active seat:
    //    durable owner sees it; non-durable session bearer and rider do NOT.
    ungranted.description = "top secret v2".to_string();
    ungranted.state_revision += 1;
    ungranted.recompute_state_hash();
    persist_named_group_info(&state, &ungranted_gid, ungranted).await?;

    let owner_ev = owner_sse
        .expect_event("group.updated", Duration::from_secs(1))
        .await?;
    assert_eq!(owner_ev["group_id"], ungranted_gid);
    session_sse.assert_quiet(Duration::from_millis(80)).await?;
    rider_sse.assert_quiet(Duration::from_millis(80)).await?;

    // 2. Metadata update, member adds and epoch change on the rider's granted group:
    //    owner and session see them; the rider sees nothing, because riders have
    //    no `GET /groups/*` read route (ADR-0039).
    granted.description = "updated confidential description".to_string();
    for member in [&other_peer_hex, &rider_sub_hex] {
        granted.add_member(
            member.clone(),
            x0x::groups::GroupRole::Member,
            Some(local_hex.clone()),
            None,
        );
    }
    granted.secret_epoch = 2;
    granted.roster_revision += 1;
    granted.state_revision += 1;
    granted.recompute_state_hash();
    persist_named_group_info(&state, &granted_gid, granted).await?;

    for sse in [&mut owner_sse, &mut session_sse] {
        for expected in [
            "group.member_changed",
            "group.updated",
            "group.epoch_changed",
        ] {
            let ev = sse.expect_event(expected, Duration::from_secs(1)).await?;
            assert_eq!(ev["group_id"], granted_gid);
        }
    }
    rider_sse.assert_quiet(Duration::from_millis(80)).await?;

    // 3. A broadcast burst past the channel capacity gives the rider no `resync`.
    for epoch in 0..300u64 {
        let _ = state.broadcast_tx.send(crate::server::sse::SseEvent {
            event_type: "group.keys_ready".to_string(),
            data: serde_json::json!({
                "group_id": granted_gid,
                "secure_plane": "gss",
                "secret_epoch": epoch,
                "keys_state": "ready",
            }),
        });
    }
    owner_sse
        .expect_event("resync", Duration::from_secs(1))
        .await?;
    rider_sse.assert_quiet(Duration::from_millis(200)).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secure_group_chat_listener_subscribes_promptly_under_500ms_and_shuts_down() -> Result<()> {
    use crate::gossip::pubsub::test_support::{outer_v2_frame, signed_inner_v2};
    use chacha20poly1305::aead::{Aead, KeyInit};

    let dir = tempfile::tempdir()?;
    let agent = Arc::new(
        Agent::builder()
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key(x0x::identity::AgentKeypair::generate()?)
            .with_agent_cert_path(dir.path().join("agent.cert"))
            .with_contact_store_path(dir.path().join("contacts.json"))
            .with_peer_cache_disabled()
            .with_history(x0x::history::HistoryConfig {
                enabled: true,
                db_path: Some(dir.path().join("history.db")),
                ..x0x::history::HistoryConfig::default()
            })
            .with_network_config(x0x::network::NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse()?),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..Default::default()
            })
            .build()
            .await?,
    );
    let state = secure_endpoint_test_state_at(dir.path(), Arc::clone(&agent)).await?;

    // Start listener BEFORE any encrypted group exists so the initial scan sees 0 groups
    // and parks on `secure_group_listener_notify.notified()`.
    let handles = spawn_secure_group_chat_listener(Arc::clone(&state)).await;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let peer_kp = x0x::identity::AgentKeypair::generate()?;
    let peer_hex = hex::encode(peer_kp.agent_id().as_bytes());
    let local_id = state.agent.agent_id();
    let local_hex = hex::encode(local_id.as_bytes());
    let group_id = "ab".repeat(32);
    let secret = [0x5a_u8; 32];

    let mut info = x0x::groups::GroupInfo::new(
        "Prompt Encrypted Space".to_string(),
        String::new(),
        local_id,
        group_id.clone(),
    );
    info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
    info.shared_secret = Some(secret.to_vec());
    info.secret_epoch = 1;
    info.add_member(
        peer_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(local_hex.clone()),
        None,
    );
    info.recompute_state_hash();

    let history = state.agent.history().expect("history enabled");
    let mut commit_rx = history.store().subscribe_wake_commits();
    let mut events = state.broadcast_tx.subscribe();
    let started = Instant::now();

    // Persist newly active MlsEncrypted group -> triggers `notify_secure_group_listener`.
    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            groups.insert(group_id.clone(), info);
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );

    // Build an authenticated encrypted SecureGroupWireFrame from `peer_kp`.
    let envelope = SecureGroupMessageEnvelope {
        version: 1,
        content_type: SECURE_GROUP_MSG_CONTENT_TYPE.to_string(),
        body: "promptly decrypted without 3s poll".to_string(),
        mentions: Vec::new(),
        sender_daemon_id: peer_hex.clone(),
        sent_at_ms: 12_345,
        rider_provenance: None,
    };
    let plaintext = serde_json::to_vec(&envelope)?;
    let nonce_bytes = [0x24_u8; 12];
    let key = x0x::groups::GroupInfo::derive_message_key(&secret, 1, &group_id);
    let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| anyhow::anyhow!("cipher init"))?;
    let aad = format!("x0x.group.secure|{group_id}|1");
    let ciphertext = cipher
        .encrypt(
            chacha20poly1305::Nonce::from_slice(&nonce_bytes),
            chacha20poly1305::aead::Payload {
                msg: &plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("encrypt"))?;
    let ciphertext_b64 = BASE64.encode(&ciphertext);
    let nonce_b64 = BASE64.encode(nonce_bytes);
    let wire_sign_bytes =
        canonical_secure_wire_bytes(&group_id, 1, &ciphertext_b64, Some(&nonce_b64), &peer_hex);
    let sig = ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(
        peer_kp.secret_key(),
        &wire_sign_bytes,
    )
    .map_err(|_| anyhow::anyhow!("sign wire frame"))?;
    let frame_bytes = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "group_id": group_id,
        "secret_epoch": 1,
        "secure_plane": "gss",
        "ciphertext_b64": ciphertext_b64,
        "nonce_b64": nonce_b64,
        "sender_daemon_id": peer_hex,
        "sender_pubkey_b64": BASE64.encode(peer_kp.public_key().as_bytes()),
        "daemon_signature_hex": hex::encode(sig.as_bytes()),
    }))?;

    let topic = group_secure_chat_topic(&group_id);
    let topic_id = saorsa_gossip_types::TopicId::from_entity(topic.as_bytes());
    let author = crate::gossip::SigningContext::from_keypair(&peer_kp);
    let from = saorsa_gossip_types::PeerId::new([0x31; 32]);

    let mut attempt: u8 = 0;
    loop {
        attempt = attempt.saturating_add(1);
        let signed = signed_inner_v2(
            &author,
            &topic,
            &bytes::Bytes::copy_from_slice(&frame_bytes),
        );
        agent
            .handle_gossip_incoming_for_test(from, outer_v2_frame(topic_id, signed, [attempt; 32]))
            .await;
        match tokio::time::timeout(Duration::from_millis(25), commit_rx.changed()).await {
            Ok(Ok(())) => break,
            _ if started.elapsed() < Duration::from_millis(500) => continue,
            _ => anyhow::bail!(
                "secure listener did not subscribe and ingest within 500 ms (elapsed {:?})",
                started.elapsed()
            ),
        }
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "expected prompt subscription well under 3 s, took {elapsed:?}"
    );

    let rows = history.query(&x0x::history::HistoryQuery {
        scope: Some(x0x::history::Scope::Group(group_id)),
        limit: 10,
        ..Default::default()
    })?;
    assert_eq!(rows.len(), 1);
    let stored_env: SecureGroupMessageEnvelope = serde_json::from_slice(&rows[0].record.payload)?;
    assert_eq!(stored_env.body, "promptly decrypted without 3s poll");

    let event = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = events.recv().await?;
            if event.event_type == "group.secure_message" {
                return Ok::<_, anyhow::Error>(event.data);
            }
        }
    })
    .await??;
    let expected_received_at =
        u64::try_from(rows[0].record.seen_at_ms).expect("stored seen_at_ms must be non-negative");
    let expected_received_at_utc = x0x_api::timestamp::format_utc_rfc3339_ms(expected_received_at);
    assert_eq!(
        event,
        serde_json::json!({
            "group_id": rows[0].record.scope.id(),
            "msg_id": hex::encode(rows[0].record.msg_id),
            "sender": peer_hex,
            "sent_at_ms": 12_345,
            "sent_at_utc": "1970-01-01T00:00:12.345Z",
            "received_at": expected_received_at,
            "received_at_utc": expected_received_at_utc,
            "secret_epoch": 1,
            "direction": "inbound",
            "stored": true,
        })
    );
    assert_eq!(
        x0x_api::timestamp::parse_utc_rfc3339_ms(event["sent_at_utc"].as_str().unwrap()),
        Some(12_345)
    );
    assert_eq!(
        x0x_api::timestamp::parse_utc_rfc3339_ms(event["received_at_utc"].as_str().unwrap()),
        Some(expected_received_at)
    );
    // The frame is delivered again under a new outer message id.
    ingest_secure_group_wire_frame(&state, event["group_id"].as_str().unwrap(), &frame_bytes)
        .await
        .map_err(anyhow::Error::msg)?;
    while let Ok(event) = events.try_recv() {
        assert_ne!(event.event_type, "group.secure_message", "replayed frame");
    }

    let _ = state.shutdown_notify.send(true);
    for handle in handles {
        tokio::time::timeout(Duration::from_millis(500), handle)
            .await
            .context("secure listener handle did not shut down within 500 ms")??;
    }
    Ok(())
}

#[tokio::test]
async fn treekem_install_announces_keys_once_and_reinstall_announces_epoch_once() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let app = events_app(&state);
    let mut sse = SseClientStream::connect(&app, "/events", &state.api_token).await?;

    let mls_id = "a1".repeat(32);
    let stable_id = "a2".repeat(32);
    let local_id = state.agent.agent_id();
    let mls_bytes = hex::decode(&mls_id)?;
    let seed = agent_treekem_seed(&state.agent, &mls_bytes);
    let mut info = treekem_metadata_group_info(local_id, &mls_id, &stable_id);

    let first = x0x::mls::TreeKemMlsGroup::create(mls_bytes.clone(), local_id, &seed)?;
    let first_epoch = first.epoch();
    info.secret_epoch = first_epoch;
    info.recompute_state_hash();
    install_joined_treekem_group_after_crypto_recheck(
        &state,
        &mls_id,
        info.clone(),
        first,
        "test_first_install",
    )
    .await?;
    let ready = sse
        .expect_event("group.keys_ready", Duration::from_secs(1))
        .await?;
    assert_eq!(ready["group_id"], stable_id);
    assert_eq!(ready["mls_group_id"], mls_id);
    sse.expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    sse.assert_quiet(Duration::from_millis(60)).await?;

    let mut second = x0x::mls::TreeKemMlsGroup::create(mls_bytes, local_id, &seed)?;
    let peer = x0x::identity::AgentId([0x45; 32]);
    let peer_prep = x0x::mls::TreeKemMlsGroup::prepare_member(peer, &[0x46; 32])?;
    let _ = second.add_member(peer, peer_prep.key_package_bytes())?;
    assert_ne!(second.epoch(), first_epoch);
    info.secret_epoch = second.epoch();
    info.state_revision += 1;
    info.recompute_state_hash();
    install_joined_treekem_group_after_crypto_recheck(
        &state,
        &mls_id,
        info.clone(),
        second,
        "test_reinstall",
    )
    .await?;
    let Some((event, payload)) = sse.next_json_within(Duration::from_secs(1)).await? else {
        anyhow::bail!("reinstall at a new epoch emitted nothing");
    };
    assert_eq!(event, "group.epoch_changed", "{payload}");
    assert_eq!(payload["group_id"], stable_id);
    assert_eq!(payload["secret_epoch"], info.secret_epoch);
    sse.assert_quiet(Duration::from_millis(60)).await?;
    Ok(())
}

#[tokio::test]
async fn non_encrypted_approval_emits_active_join_status_after_idle_not_member() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let app = events_app(&state);
    let mut sse = SseClientStream::connect(&app, "/events", &state.api_token).await?;

    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let authority = x0x::identity::AgentId([0x61; 32]);
    let authority_hex = hex::encode(authority.as_bytes());
    let gid = "a3".repeat(32);
    let mut policy = x0x::groups::GroupPolicyPreset::PublicOpen.to_policy();
    policy.admission = x0x::groups::GroupAdmission::RequestAccess;
    let mut info = x0x::groups::GroupInfo::with_policy(
        "Public Request Space".to_string(),
        String::new(),
        authority,
        gid.clone(),
        policy,
    );
    let request = x0x::groups::JoinRequest::new(gid.clone(), local_hex.clone(), None, 1_000);
    let request_id = request.request_id.clone();
    info.join_requests.insert(request_id.clone(), request);
    info.recompute_state_hash();
    lifecycle_events::begin_join_tracking(&state, &gid, &gid);
    let seed = info.clone();
    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            groups.insert(gid.clone(), seed);
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );
    let pending = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(pending["join_state"], "idle");
    assert_eq!(pending["membership_state"], "not_member");
    assert_eq!(pending["keys_state"], "not_applicable");

    let next_roster_revision = info.roster_revision + 1;
    set_join_request_approved(
        &mut info,
        &request_id,
        &authority_hex,
        &local_hex,
        next_roster_revision,
        2_000,
    );
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &gid, info.clone()).await?;
    let active = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(active["join_state"], "idle");
    assert_eq!(active["membership_state"], "active");
    assert_eq!(active["keys_state"], "not_applicable");

    persist_named_group_info(&state, &gid, info).await?;
    sse.assert_quiet(Duration::from_millis(60)).await?;
    Ok(())
}

#[tokio::test]
async fn untracked_non_encrypted_seat_emits_active_join_status() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let app = events_app(&state);

    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let authority = x0x::identity::AgentId([0x62; 32]);
    let authority_hex = hex::encode(authority.as_bytes());
    let gid = "a7".repeat(32);
    let mut policy = x0x::groups::GroupPolicyPreset::PublicOpen.to_policy();
    policy.admission = x0x::groups::GroupAdmission::RequestAccess;
    let mut info = x0x::groups::GroupInfo::with_policy(
        "Untracked Public Space".to_string(),
        String::new(),
        authority,
        gid.clone(),
        policy,
    );
    let request = x0x::groups::JoinRequest::new(gid.clone(), local_hex.clone(), None, 1_000);
    let request_id = request.request_id.clone();
    info.join_requests.insert(request_id.clone(), request);
    info.recompute_state_hash();
    state
        .named_groups
        .write()
        .await
        .insert(gid.clone(), info.clone());
    // The startup seed does not track an idle `not_member` group, so this is
    // the state of a daemon that restarted with its request pending.
    lifecycle_events::seed_join_status_tracker(&state).await;
    let tracked = || {
        state
            .join_status_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&gid)
    };
    assert!(!tracked(), "precondition: the group must be untracked");
    let mut sse = SseClientStream::connect(&app, "/events", &state.api_token).await?;

    let next_roster_revision = info.roster_revision + 1;
    set_join_request_approved(
        &mut info,
        &request_id,
        &authority_hex,
        &local_hex,
        next_roster_revision,
        2_000,
    );
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &gid, info.clone()).await?;
    let active = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(active["group_id"], gid);
    assert_eq!(active["join_state"], "idle");
    assert_eq!(active["membership_state"], "active");
    assert_eq!(active["keys_state"], "not_applicable");
    sse.assert_quiet(Duration::from_millis(60)).await?;

    // Removal, then an admin direct-add to the record this daemon still holds:
    // the second seat is a new transition and must not be deduplicated away.
    info.remove_member(&local_hex, Some(authority_hex.clone()));
    info.roster_revision += 1;
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &gid, info.clone()).await?;
    while sse
        .next_json_within(Duration::from_millis(60))
        .await?
        .is_some()
    {}

    info.add_member(
        local_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(authority_hex),
        None,
    );
    info.roster_revision += 1;
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &gid, info.clone()).await?;
    let readded = sse
        .expect_event("group.join_status", Duration::from_secs(1))
        .await?;
    assert_eq!(readded["membership_state"], "active");
    assert_eq!(readded["keys_state"], "not_applicable");

    persist_named_group_info(&state, &gid, info).await?;
    sse.assert_quiet(Duration::from_millis(60)).await?;
    Ok(())
}

#[tokio::test]
async fn seat_from_another_path_does_not_approve_a_pending_join_request() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let app = events_app(&state);
    let mut sse = SseClientStream::connect(&app, "/events", &state.api_token).await?;

    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let authority = x0x::identity::AgentId([0x61; 32]);
    let authority_hex = hex::encode(authority.as_bytes());
    let mls_id = "a4".repeat(32);
    let stable_id = "a5".repeat(32);
    let mut info = treekem_metadata_group_info(authority, &mls_id, &stable_id);
    let request = x0x::groups::JoinRequest::new(mls_id.clone(), local_hex.clone(), None, 1_000);
    let request_id = request.request_id.clone();
    info.join_requests.insert(request_id.clone(), request);
    let seed = info.clone();
    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            groups.insert(mls_id.clone(), seed);
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );

    lifecycle_events::emit_join_request_refused(&state, &stable_id, &request_id, "stale", true)
        .await;
    let refused = sse
        .expect_event("group.join_request_outcome", Duration::from_secs(1))
        .await?;
    assert_eq!(refused["outcome"], "refused");
    assert_eq!(refused["group_id"], stable_id);
    assert_eq!(refused["mls_group_id"], mls_id);

    info.add_member(
        local_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(authority_hex.clone()),
        None,
    );
    info.roster_revision += 1;
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &mls_id, info.clone()).await?;
    let mut seat_added = false;
    while let Some((event, payload)) = sse.next_json_within(Duration::from_millis(100)).await? {
        assert_ne!(event, "group.join_request_outcome", "{payload}");
        seat_added |= event == "group.member_changed" && payload["action"] == "added";
    }
    assert!(seat_added, "the seat transition must still be announced");

    let next_roster_revision = info.roster_revision + 1;
    set_join_request_approved(
        &mut info,
        &request_id,
        &authority_hex,
        &local_hex,
        next_roster_revision,
        2_000,
    );
    info.state_revision += 1;
    info.recompute_state_hash();
    persist_named_group_info(&state, &mls_id, info).await?;
    let approved = sse
        .expect_event("group.join_request_outcome", Duration::from_secs(1))
        .await?;
    assert_eq!(approved["outcome"], "approved");
    assert_eq!(approved["group_id"], stable_id);
    assert_eq!(approved["mls_group_id"], mls_id);
    Ok(())
}

#[tokio::test]
async fn group_details_expose_the_newest_own_rejected_join_request() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let gid = "a7".repeat(32);
    let mut info = x0x::groups::GroupInfo::with_policy(
        "Request Space".to_string(),
        String::new(),
        x0x::identity::AgentId([0x61; 32]),
        gid.clone(),
        x0x::groups::GroupPolicyPreset::PublicRequestSecure.to_policy(),
    );
    let mut rejected = x0x::groups::JoinRequest::new(gid.clone(), local_hex.clone(), None, 1_000);
    rejected.status = x0x::groups::JoinRequestStatus::Rejected;
    let rejected_id = rejected.request_id.clone();
    info.join_requests.insert(rejected_id.clone(), rejected);
    state
        .named_groups
        .write()
        .await
        .insert(gid.clone(), info.clone());

    let (code, body) = response_json(
        get_named_group(
            State(Arc::clone(&state)),
            Path(gid.clone()),
            Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        )
        .await
        .into_response(),
    )
    .await?;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["own_join_request"]["request_id"], rejected_id);
    assert_eq!(body["own_join_request"]["status"], "rejected");

    let pending = x0x::groups::JoinRequest::new(gid.clone(), local_hex.clone(), None, 2_000);
    let pending_id = pending.request_id.clone();
    info.join_requests.insert(pending_id.clone(), pending);
    let shown = join_request_outcome::own_join_request_json(&state, &info).await;
    assert_eq!(shown["request_id"], pending_id);
    assert_eq!(shown["status"], "pending");

    if let Some(request) = info.join_requests.get_mut(&pending_id) {
        request.status = x0x::groups::JoinRequestStatus::Cancelled;
    }
    assert!(join_request_outcome::own_join_request_json(&state, &info)
        .await
        .is_null());

    info.join_requests.remove(&pending_id);
    info.add_member(local_hex, x0x::groups::GroupRole::Member, None, None);
    assert!(join_request_outcome::own_join_request_json(&state, &info)
        .await
        .is_null());
    Ok(())
}
