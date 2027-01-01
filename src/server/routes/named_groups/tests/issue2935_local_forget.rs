#![cfg(test)]

use super::super::group_recovery;
use super::*;
use axum::body::Body;
use axum::http::Request;
use axum::routing::get;
use futures::StreamExt as _;
use tower::ServiceExt as _;

fn durable_actor() -> axum::extract::Extension<crate::server::rider_auth::ActorContext> {
    axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true })
}

fn session_actor() -> axum::extract::Extension<crate::server::rider_auth::ActorContext> {
    axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: false })
}

fn local_hex(state: &AppState) -> String {
    hex::encode(state.agent.agent_id().as_bytes())
}

fn make_foreign_group(
    foreign_kp: &x0x::identity::AgentKeypair,
    map_key: &str,
    stable_id: &str,
    name: &str,
    preset: x0x::groups::GroupPolicyPreset,
    plane: x0x::mls::SecureGroupPlane,
) -> x0x::groups::GroupInfo {
    let mut info = x0x::groups::GroupInfo::with_policy(
        name.to_string(),
        String::new(),
        foreign_kp.agent_id(),
        map_key.to_string(),
        preset.to_policy(),
    );
    info.genesis = Some(x0x::groups::state_commit::GroupGenesis::with_existing_id(
        stable_id.to_string(),
        hex::encode(foreign_kp.agent_id().as_bytes()),
        info.created_at,
        String::new(),
    ));
    info.secure_plane = plane;
    info.seal_commit(foreign_kp, 1_700_000_001_000)
        .expect("seal foreign group");
    info
}

async fn install_and_save(state: &AppState, key: &str, info: x0x::groups::GroupInfo) -> Result<()> {
    state
        .named_groups
        .write()
        .await
        .insert(key.to_string(), info);
    let outcome = save_named_groups_checked(state).await?;
    assert_eq!(outcome, AtomicWriteOutcome::Durable);
    Ok(())
}

async fn call_delete(
    state: &Arc<AppState>,
    actor: axum::extract::Extension<crate::server::rider_auth::ActorContext>,
    id: &str,
) -> Result<(StatusCode, serde_json::Value)> {
    let resp = leave_group(State(Arc::clone(state)), actor, Path(id.to_string()))
        .await
        .into_response();
    response_json(resp).await
}

async fn mint_invite(
    authority: &Arc<AppState>,
    group_id: &str,
    intended_joiner: Option<String>,
) -> Result<String> {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", "application/json".parse().unwrap());
    let resp = create_group_invite(
        State(Arc::clone(authority)),
        durable_actor(),
        Path(group_id.to_string()),
        headers,
        Bytes::from(serde_json::to_vec(&serde_json::json!({
            "expiry_secs": 3600,
            "intended_joiner": intended_joiner,
        }))?),
    )
    .await
    .into_response();
    let (status, body) = response_json(resp).await?;
    assert_eq!(status, StatusCode::OK, "create_group_invite: {body}");
    Ok(body["invite_link"]
        .as_str()
        .expect("invite_link")
        .to_string())
}

async fn redeem_invite(joiner: &Arc<AppState>, invite_link: String) -> Result<serde_json::Value> {
    let resp = join_group_via_invite(
        State(Arc::clone(joiner)),
        Json(JoinGroupRequest {
            invite: invite_link,
            display_name: None,
            mode: None,
            expected_owner_user_id: None,
        }),
    )
    .await
    .into_response();
    let (status, body) = response_json(resp).await?;
    assert_eq!(status, StatusCode::OK, "join_group_via_invite: {body}");
    Ok(body)
}

fn stored_join_attempt_event(joiner: &AppState, stable: &str) -> NamedGroupMetadataEvent {
    let attempts = joiner.pending_join_attempts.lock().unwrap();
    attempts
        .get(&join_result_key(stable, &local_hex(joiner)))
        .expect("pending join attempt")
        .stored_resend
        .as_ref()
        .expect("stored admission volley")
        .event
        .clone()
}

async fn staged_join_result_event(
    authority: &AppState,
    stable: &str,
    joiner: &AppState,
) -> NamedGroupMetadataEvent {
    let mut event = authority
        .pending_join_results
        .read()
        .await
        .get(&join_result_key(stable, &local_hex(joiner)))
        .expect("authority staged join result")
        .event
        .clone();
    if let NamedGroupMetadataEvent::MemberAdded {
        treekem_welcome_b64,
        welcome_ref,
        ..
    } = &mut event
    {
        if let Some(reference) = welcome_ref.take() {
            let welcomes = authority.pending_welcomes.read().await;
            let welcome = welcomes
                .get(&reference.welcome_id)
                .expect("staged Welcome bytes");
            assert_eq!(welcome.joiner_agent, local_hex(joiner));
            *treekem_welcome_b64 = Some(BASE64.encode(&welcome.bytes));
        }
    }
    event
}

async fn deliver_join_result(
    joiner: &Arc<AppState>,
    authority: &AppState,
    event: NamedGroupMetadataEvent,
) {
    handle_join_result_message(
        joiner,
        &authority.agent.agent_id(),
        true,
        JoinResultMessage::Result {
            event: Box::new(event),
            chain: Vec::new(),
            head_attestation: None,
            roster_certificates_b64: Vec::new(),
            intervening_events: Vec::new(),
            admin_attestation: None,
        },
    )
    .await;
}

async fn complete_invite_rejoin(
    authority: &Arc<AppState>,
    joiner: &Arc<AppState>,
    group_id: &str,
    stable_id: &str,
) -> Result<()> {
    let link = mint_invite(authority, group_id, Some(local_hex(joiner))).await?;
    let body = redeem_invite(joiner, link).await?;
    match body["join_state"].as_str() {
        Some("pending_authority_commit") => {
            let join_ev = stored_join_attempt_event(joiner, stable_id);
            let applied = apply_named_group_metadata_event(
                authority,
                join_ev,
                joiner.agent.agent_id(),
                true,
                None,
            )
            .await;
            assert!(applied.accepted, "authority must admit valid invite joiner");
            let add_ev = staged_join_result_event(authority, stable_id, joiner).await;
            deliver_join_result(joiner, authority, add_ev).await;
        }
        Some("active") => {
            // Non-TreeKEM `unban_group_member` restores the member to `Active` on
            // the authority, so a fresh invite's signed base already seats the
            // joiner and `join_group_via_invite` persists the active seat directly.
            assert!(
                authority
                    .named_groups
                    .read()
                    .await
                    .get(group_id)
                    .is_some_and(|g| g.has_active_member(&local_hex(joiner))),
                "active join_state requires authority roster to seat joiner: {body}"
            );
            assert!(
                joiner
                    .named_groups
                    .read()
                    .await
                    .get(group_id)
                    .is_some_and(|g| g.has_active_member(&local_hex(joiner))),
                "join_group_via_invite returned active without seating joiner locally: {body}"
            );
            let on_disk =
                load_named_groups_merged(&joiner.named_groups_path, &joiner.home_suite_groups_path)
                    .await?;
            assert!(
                on_disk
                    .get(group_id)
                    .is_some_and(|g| g.has_active_member(&local_hex(joiner))),
                "direct active invite rejoin must be durable on disk"
            );
        }
        other => panic!("unexpected join_state {other:?} from join_group_via_invite: {body}"),
    }
    Ok(())
}

async fn shutdown_test_state(state: &Arc<AppState>) {
    state.shutdown_started.cancel();
    let detached = {
        let mut guard = state
            .detached_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.take().unwrap_or_default()
    };
    for task in detached {
        task.abort();
        let _ = task.await;
    }
    let attempt_tasks: Vec<tokio::task::JoinHandle<()>> = {
        let mut attempts = state
            .pending_join_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        attempts
            .drain()
            .flat_map(|(_, mut att)| {
                att.polls
                    .drain(..)
                    .chain(att.tasks.drain(..))
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    for task in attempt_tasks {
        task.abort();
        let _ = task.await;
    }
    let meta_tasks: Vec<_> = state
        .group_metadata_tasks
        .write()
        .await
        .drain()
        .map(|(_, reg)| reg.handle)
        .collect();
    for task in meta_tasks {
        task.abort();
        let _ = task.await;
    }
    let pub_tasks: Vec<_> = state
        .public_message_tasks
        .write()
        .await
        .drain()
        .map(|(_, handle)| handle)
        .collect();
    for task in pub_tasks {
        task.abort();
        let _ = task.await;
    }
}

fn clear_network_recorders(state: &AppState) {
    state
        .named_group_test_recorders
        .publish_attempts
        .lock()
        .unwrap()
        .clear();
    state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .unwrap()
        .clear();
    state
        .named_group_test_recorders
        .direct_deliveries
        .lock()
        .unwrap()
        .clear();
}

fn assert_no_network_effect(state: &AppState) {
    assert!(
        state
            .named_group_test_recorders
            .publish_attempts
            .lock()
            .unwrap()
            .is_empty(),
        "forget must publish nothing"
    );
    assert!(
        state
            .named_group_test_recorders
            .publish_bytes
            .lock()
            .unwrap()
            .is_empty(),
        "forget must emit no publish bytes"
    );
    assert!(
        state
            .named_group_test_recorders
            .direct_deliveries
            .lock()
            .unwrap()
            .is_empty(),
        "forget must send no direct deliveries"
    );
}

#[tokio::test]
async fn studio1_foreign_owner_space_forgets_and_leaves_list_and_discover() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let gid = "a8".repeat(32);
    let info = make_foreign_group(
        &foreign,
        &gid,
        &gid,
        "Studio1 Orphan",
        x0x::groups::GroupPolicyPreset::PublicOpen,
        x0x::mls::SecureGroupPlane::Gss,
    );
    let mut card = info.to_group_card().expect("public group card");
    card.sign(&foreign)?;
    install_and_save(&state, &gid, info.clone()).await?;
    {
        let mut cards = state.group_card_cache.write().await;
        cards.insert(gid.clone(), card.clone());
    }
    {
        let mut dir_cache = state.directory_cache.write().await;
        for (kind, shard, _) in
            x0x::groups::shards_for_public(&info.tags, &info.name, info.stable_group_id())
        {
            dir_cache.insert(kind, shard, card.clone());
        }
        dir_cache.pin_group_id(&gid);
    }

    clear_network_recorders(&state);
    let (status, body) = call_delete(&state, durable_actor(), &gid).await?;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["left"], "Studio1 Orphan");
    assert_eq!(body["local_only"], true);
    assert_eq!(body["forgotten"], true);
    assert!(body.get("pending_request_open").is_none());
    assert!(body.get("cleanup_incomplete").is_none());
    assert_no_network_effect(&state);

    let (list_status, list_body) = response_json(
        list_named_groups(State(Arc::clone(&state)))
            .await
            .into_response(),
    )
    .await?;
    assert_eq!(list_status, StatusCode::OK);
    assert!(list_body["groups"].as_array().unwrap().is_empty());

    let (disc_status, disc_body) = response_json(
        discover_groups(State(Arc::clone(&state)), axum::extract::Query(Vec::new()))
            .await
            .into_response(),
    )
    .await?;
    assert_eq!(disc_status, StatusCode::OK);
    assert!(
        disc_body["groups"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["group_id"] != gid),
        "forgotten Space must leave GET /groups/discover when no other publisher exists"
    );

    let (repeat_status, _) = call_delete(&state, durable_actor(), &gid).await?;
    assert_eq!(repeat_status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn state_matrix_on_gss_and_treekem_and_fail_closed_unknown_states() -> Result<()> {
    use x0x::groups::{GroupMember, GroupMemberState, GroupRole};

    let (state, _dir) = secure_endpoint_test_state().await?;
    let local = local_hex(&state);
    let foreign = x0x::identity::AgentKeypair::generate()?;

    let mut idx = 0u8;
    for plane in [
        x0x::mls::SecureGroupPlane::Gss,
        x0x::mls::SecureGroupPlane::TreeKem,
    ] {
        for member_state in [
            None,
            Some(GroupMemberState::Removed),
            Some(GroupMemberState::Banned),
            Some(GroupMemberState::Pending),
        ] {
            idx += 1;
            let gid = format!("{:02x}", idx).repeat(32);
            let mut info = make_foreign_group(
                &foreign,
                &gid,
                &gid,
                &format!("space-{idx}"),
                x0x::groups::GroupPolicyPreset::PrivateSecure,
                plane,
            );
            if let Some(st) = member_state {
                let mut m = GroupMember::new_member(local.clone(), None, None, 100);
                m.state = st;
                info.members_v2.insert(local.clone(), m);
                info.recompute_state_hash();
            }
            install_and_save(&state, &gid, info).await?;
            clear_network_recorders(&state);
            let (status, body) = call_delete(&state, durable_actor(), &gid).await?;
            assert_eq!(
                status,
                StatusCode::OK,
                "plane={plane:?} state={member_state:?} body={body}"
            );
            assert_eq!(body["forgotten"], true);
            assert_eq!(body["local_only"], true);
            assert_no_network_effect(&state);
            assert!(!state.named_groups.read().await.contains_key(&gid));
        }
    }

    // Fail-closed unknown cases
    type GroupMutator = Box<dyn Fn(&mut x0x::groups::GroupInfo)>;
    let fail_cases: Vec<(&str, GroupMutator)> = vec![
        (
            "state_unknown",
            Box::new({
                let local = local.clone();
                move |info| {
                    let mut m = GroupMember::new_member(local.clone(), None, None, 100);
                    m.state = GroupMemberState::Unknown;
                    info.members_v2.insert(local.clone(), m);
                }
            }),
        ),
        (
            "active_unknown_role",
            Box::new({
                let local = local.clone();
                move |info| {
                    let mut m = GroupMember::new_member(local.clone(), None, None, 100);
                    m.state = GroupMemberState::Active;
                    m.role = GroupRole::Unknown;
                    info.members_v2.insert(local.clone(), m);
                }
            }),
        ),
        (
            "removed_unknown_role",
            Box::new({
                let local = local.clone();
                move |info| {
                    let mut m = GroupMember::new_member(local.clone(), None, None, 100);
                    m.state = GroupMemberState::Removed;
                    m.role = GroupRole::Unknown;
                    info.members_v2.insert(local.clone(), m);
                }
            }),
        ),
        (
            "lost_s3_placeholder",
            Box::new(|info| {
                info.members_v2 = x0x::groups::recovery::placeholder_roster(info);
                info.commit_log.clear();
                info.join_requests.clear();
                info.shared_secret = None;
            }),
        ),
        (
            "downgrade_quarantined_non_withdrawn",
            Box::new(|info| {
                info.downgrade_quarantined = true;
            }),
        ),
    ];

    for (label, mutate) in fail_cases {
        idx += 1;
        let gid = format!("{:02x}", idx).repeat(32);
        let mut info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            label,
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        mutate(&mut info);
        state.named_groups.write().await.insert(gid.clone(), info);

        let (status, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{label}: {body}");
        assert_eq!(body["reason"], "seat_state_unknown", "{label}: {body}");
        assert!(
            !body["error"].as_str().unwrap().contains("durable"),
            "{label}: non-token refusal must not mention durable"
        );
        assert!(
            state.named_groups.read().await.contains_key(&gid),
            "{label}: record must remain"
        );
    }
    Ok(())
}

#[tokio::test]
async fn session_token_refused_before_recovery_state_even_with_open_reseat() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let gid = "31".repeat(32);
    let info = make_foreign_group(
        &foreign,
        &gid,
        &gid,
        "Reseat Session Test",
        x0x::groups::GroupPolicyPreset::PublicOpen,
        x0x::mls::SecureGroupPlane::Gss,
    );
    install_and_save(&state, &gid, info.clone()).await?;
    assert!(
        group_recovery::open_reseat_journal_in_phase_for_test(
            &state,
            &gid,
            &info,
            x0x::groups::recovery::ReseatPhase::Staging,
        )
        .await?
    );

    let (status, body) = call_delete(&state, session_actor(), &gid).await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["reason"], "durable_token_required");
    assert!(body["error"].as_str().unwrap().contains("durable"));
    assert!(state.named_groups.read().await.contains_key(&gid));
    Ok(())
}

#[tokio::test]
async fn active_seat_paths_remain_unchanged() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let me = state.agent.identity().agent_keypair();
    let other = x0x::identity::AgentKeypair::generate()?;
    let other_hex = hex::encode(other.agent_id().as_bytes());

    // 1. Sole member -> 200 deleted
    let sole_id = "41".repeat(32);
    let mut sole = x0x::groups::GroupInfo::with_policy(
        "Sole".to_string(),
        String::new(),
        me.agent_id(),
        sole_id.clone(),
        x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
    );
    sole.seal_commit(me, 1_700_000_001_000)?;
    install_and_save(&state, &sole_id, sole).await?;
    let (st, body) = call_delete(&state, durable_actor(), &sole_id).await?;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["deleted"], "Sole");
    assert!(state.named_groups.read().await[&sole_id].withdrawn);

    // 2. Last admin with another member -> 409
    let last_admin_id = "42".repeat(32);
    let mut la = x0x::groups::GroupInfo::with_policy(
        "LastAdmin".to_string(),
        String::new(),
        me.agent_id(),
        last_admin_id.clone(),
        x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
    );
    la.add_member(
        other_hex.clone(),
        x0x::groups::GroupRole::Member,
        None,
        None,
    );
    la.seal_commit(me, 1_700_000_002_000)?;
    install_and_save(&state, &last_admin_id, la).await?;
    let (st, body) = call_delete(&state, durable_actor(), &last_admin_id).await?;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");

    // 3. Ordinary member (other is admin) -> 200 left (not forgotten)
    let ord_id = "43".repeat(32);
    let mut ord = x0x::groups::GroupInfo::with_policy(
        "Ordinary".to_string(),
        String::new(),
        other.agent_id(),
        ord_id.clone(),
        x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
    );
    ord.add_member(
        local_hex(&state),
        x0x::groups::GroupRole::Member,
        Some(other_hex.clone()),
        None,
    );
    ord.seal_commit(&other, 1_700_000_003_000)?;
    install_and_save(&state, &ord_id, ord).await?;
    let (st, body) = call_delete(&state, session_actor(), &ord_id).await?;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["left"], "Ordinary");
    assert!(body.get("forgotten").is_none());

    // 4. POST /groups/:id/state/withdraw stays admin-gated
    let w_id = "44".repeat(32);
    let w_info = make_foreign_group(
        &other,
        &w_id,
        &w_id,
        "ForeignWithdraw",
        x0x::groups::GroupPolicyPreset::PublicOpen,
        x0x::mls::SecureGroupPlane::Gss,
    );
    install_and_save(&state, &w_id, w_info).await?;
    let (st, body) = response_json(
        withdraw_group_state(State(Arc::clone(&state)), durable_actor(), Path(w_id))
            .await
            .into_response(),
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    shutdown_test_state(&state).await;
    Ok(())
}

#[tokio::test]
async fn multi_alias_atomic_forget_clears_clocks_caches_kv_handles_and_rejects_bad_siblings(
) -> Result<()> {
    use x0x::groups::{GroupMember, GroupMemberState, GroupRole};

    let (state, _dir) = networked_test_state("issue2935-multi-alias").await?;
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let local = local_hex(&state);

    let stable = "50".repeat(32);
    let route_alias = "51".repeat(32);
    let other_alias = "52".repeat(32);
    let mls_alias = "53".repeat(32);

    let mut rec1 = make_foreign_group(
        &foreign,
        &mls_alias,
        &stable,
        "Aliased Space",
        x0x::groups::GroupPolicyPreset::PrivateSecure,
        x0x::mls::SecureGroupPlane::Gss,
    );
    let mut rec2 = make_foreign_group(
        &foreign,
        &other_alias,
        &stable,
        "Aliased Space",
        x0x::groups::GroupPolicyPreset::PrivateSecure,
        x0x::mls::SecureGroupPlane::Gss,
    );

    // First verify bad sibling refusals: Active, Withdrawn, Unknown state/role
    {
        let mut active_sib = rec2.clone();
        active_sib.members_v2.insert(
            local.clone(),
            GroupMember::new_member(local.clone(), None, None, 100),
        );
        state
            .named_groups
            .write()
            .await
            .insert(route_alias.clone(), rec1.clone());
        state
            .named_groups
            .write()
            .await
            .insert(other_alias.clone(), active_sib);
        let (st, body) = call_delete(&state, durable_actor(), &route_alias).await?;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["reason"], "active_seat_under_alias");
        assert_eq!(state.named_groups.read().await.len(), 2);

        let mut withdrawn_sib = rec2.clone();
        withdrawn_sib.withdrawn = true;
        state
            .named_groups
            .write()
            .await
            .insert(other_alias.clone(), withdrawn_sib);
        let (st, body) = call_delete(&state, durable_actor(), &route_alias).await?;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        assert_eq!(state.named_groups.read().await.len(), 2);

        let mut unk_sib = rec2.clone();
        let mut m = GroupMember::new_member(local.clone(), None, None, 100);
        m.state = GroupMemberState::Active;
        m.role = GroupRole::Unknown;
        unk_sib.members_v2.insert(local.clone(), m);
        state
            .named_groups
            .write()
            .await
            .insert(other_alias.clone(), unk_sib);
        let (st, body) = call_delete(&state, durable_actor(), &route_alias).await?;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["reason"], "seat_state_unknown");
        assert_eq!(state.named_groups.read().await.len(), 2);
    }

    // Now install two clean inactive aliases sharing `stable`, plus caches, recovery_cache, and a live KV store under `stable`.
    rec1.recompute_state_hash();
    rec2.recompute_state_hash();
    {
        let mut groups = state.named_groups.write().await;
        groups.clear();
        groups.insert(route_alias.clone(), rec1.clone());
        groups.insert(other_alias.clone(), rec2.clone());
    }
    assert_eq!(
        save_named_groups_checked(&state).await?,
        AtomicWriteOutcome::Durable
    );

    let all_aliases = [&route_alias, &other_alias, &stable, &mls_alias];
    for alias in all_aliases {
        state
            .treekem_pending_events
            .write()
            .await
            .insert(alias.clone(), std::collections::VecDeque::new());
        state
            .parked_role_updates
            .lock()
            .unwrap()
            .insert(alias.clone(), Vec::new());
        group_recovery::insert_recovery_cache_for_test(
            &state,
            alias,
            serde_json::json!({"state": "stale"}),
        )
        .await;
    }

    let kv_topic = format!("x0x/group/{stable}/kv/notes");
    let kv_handle = state.agent.create_kv_store("notes", &kv_topic).await?;
    state
        .kv_stores
        .write()
        .await
        .insert(kv_topic.clone(), kv_handle.clone());

    let (st, body) = call_delete(&state, durable_actor(), &route_alias).await?;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["forgotten"], true);

    assert!(state.named_groups.read().await.is_empty());
    let on_disk =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(on_disk.is_empty());

    // Leave clock covers route alias, other alias, stable id, and mls_group_id.
    {
        let clock = state.left_group_clock.lock();
        for alias in all_aliases {
            assert!(
                clock.contains_key(alias),
                "left_group_clock missing alias {alias}"
            );
        }
    }
    for alias in all_aliases {
        assert!(
            !state
                .treekem_pending_events
                .read()
                .await
                .contains_key(alias),
            "treekem_pending_events not cleared for {alias}"
        );
        assert!(
            !state
                .parked_role_updates
                .lock()
                .unwrap()
                .contains_key(alias),
            "parked_role_updates not cleared for {alias}"
        );
        assert!(
            !group_recovery::has_recovery_cache_for_test(&state, alias).await,
            "recovery_cache not cleared for alias {alias}"
        );
    }
    assert!(
        !state.kv_stores.read().await.contains_key(&kv_topic),
        "KV store handle under stable id must be retired on forget by route alias"
    );
    Ok(())
}

#[tokio::test]
async fn reseat_phases_unreadable_sidecar_unrestored_failed_swap_and_held_back_refuse() -> Result<()>
{
    let (state, _dir) = secure_endpoint_test_state().await?;
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let gid = "60".repeat(32);
    let info = make_foreign_group(
        &foreign,
        &gid,
        &gid,
        "Recovery Gated",
        x0x::groups::GroupPolicyPreset::PublicOpen,
        x0x::mls::SecureGroupPlane::Gss,
    );
    install_and_save(&state, &gid, info.clone()).await?;

    // Prepared, Staging, Swapping -> 409 reseat_in_progress, journal intact in memory & on disk
    for phase in [
        x0x::groups::recovery::ReseatPhase::Prepared,
        x0x::groups::recovery::ReseatPhase::Staging,
        x0x::groups::recovery::ReseatPhase::Swapping,
    ] {
        assert!(
            group_recovery::open_reseat_journal_in_phase_for_test(&state, &gid, &info, phase)
                .await?
        );
        let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::CONFLICT, "phase={phase:?}: {body}");
        assert_eq!(body["reason"], "reseat_in_progress");
        assert!(!body["error"].as_str().unwrap().contains("durable"));
        assert!(state.named_groups.read().await.contains_key(&gid));
        assert_eq!(
            group_recovery::reseat_journal_phase_in_memory_for_test(&state, &gid).await,
            Some(phase),
            "re-seat journal must remain intact in memory after 409 for {phase:?}"
        );
        assert_eq!(
            group_recovery::reseat_journal_phase_on_disk_for_test(&state, &gid).await?,
            Some(phase),
            "re-seat journal must remain intact on disk after 409 for {phase:?}"
        );
    }

    // Unrestored sidecars return 503 EVEN WHEN a journal is already in memory.
    group_recovery::set_restored_for_test(&state, false);
    let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    group_recovery::set_restored_for_test(&state, true);

    // Fresh state for unreadable sidecar, failed swap, held back
    let (state2, _dir2) = secure_endpoint_test_state().await?;
    install_and_save(&state2, &gid, info.clone()).await?;
    group_recovery::set_sidecar_unreadable_for_test(&state2, &gid).await;
    let (st, body) = call_delete(&state2, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "recovery_state_unreadable");

    let (state3, _dir3) = secure_endpoint_test_state().await?;
    install_and_save(&state3, &gid, info.clone()).await?;
    group_recovery::set_failed_swap_for_test(&state3, &gid, true).await;
    let (st, body) = call_delete(&state3, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    group_recovery::set_failed_swap_for_test(&state3, &gid, false).await;

    group_recovery::set_held_back_for_test(&state3, &gid, &info);
    let (st, body) = call_delete(&state3, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    Ok(())
}

struct FaultCaseResources {
    gid: String,
    kv_topic: String,
    attempt_key: String,
}

async fn seed_fault_case_resources(
    state: &Arc<AppState>,
    foreign: &x0x::identity::AgentKeypair,
    gid_byte: u8,
    name: &str,
    token: u64,
) -> Result<FaultCaseResources> {
    let gid = format!("{gid_byte:02x}").repeat(32);
    let gid_bytes = hex::decode(&gid)?;
    let info = make_foreign_group(
        foreign,
        &gid,
        &gid,
        name,
        x0x::groups::GroupPolicyPreset::PrivateSecure,
        x0x::mls::SecureGroupPlane::TreeKem,
    );
    install_and_save(state, &gid, info).await?;

    let kv_topic = format!("x0x/group/{gid}/kv/data");
    let kv = state.agent.create_kv_store("data", &kv_topic).await?;
    state.kv_stores.write().await.insert(kv_topic.clone(), kv);

    let meta_task = tokio::spawn(std::future::pending::<()>());
    state.group_metadata_tasks.write().await.insert(
        gid.clone(),
        crate::server::routes::ListenerRegistration {
            token,
            handle: meta_task,
        },
    );
    let pub_task = tokio::spawn(std::future::pending::<()>());
    state
        .public_message_tasks
        .write()
        .await
        .insert(gid.clone(), pub_task);

    let attempt_key = join_result_key(&gid, &local_hex(state));
    state.pending_join_attempts.lock().unwrap().insert(
        attempt_key.clone(),
        PendingJoinAttempt {
            attempt_id: format!("att-{gid_byte:02x}"),
            local_group_key: gid.clone(),
            invite_fingerprint: format!("fp-{gid_byte:02x}"),
            invite_group_id: gid.clone(),
            inviter_public_key_b64: String::new(),
            stored_resend: None,
            polls: vec![tokio::spawn(std::future::pending::<()>())],
            tasks: Vec::new(),
            listener_token: None,
            held_pending_notice: None,
            artifact_failure: None,
            local_wait: LocalWaitState::new(),
        },
    );

    let mls_group = x0x::mls::MlsGroup::new(gid_bytes.clone(), foreign.agent_id()).await?;
    state
        .mls_groups
        .write()
        .await
        .insert(gid.clone(), mls_group);

    let tk_group =
        x0x::mls::TreeKemMlsGroup::create(gid_bytes, foreign.agent_id(), &[gid_byte; 32])?;
    state
        .treekem_groups
        .write()
        .await
        .insert(gid.clone(), Arc::new(tokio::sync::Mutex::new(tk_group)));

    Ok(FaultCaseResources {
        gid,
        kv_topic,
        attempt_key,
    })
}

async fn assert_fault_case_resources_present(
    state: &AppState,
    res: &FaultCaseResources,
    expected: bool,
    context: &str,
) {
    assert_eq!(
        state.named_groups.read().await.contains_key(&res.gid),
        expected,
        "{context}: named_groups"
    );
    assert_eq!(
        state.kv_stores.read().await.contains_key(&res.kv_topic),
        expected,
        "{context}: kv_stores"
    );
    assert_eq!(
        state
            .group_metadata_tasks
            .read()
            .await
            .contains_key(&res.gid),
        expected,
        "{context}: group_metadata_tasks"
    );
    assert_eq!(
        state
            .public_message_tasks
            .read()
            .await
            .contains_key(&res.gid),
        expected,
        "{context}: public_message_tasks"
    );
    assert_eq!(
        state
            .pending_join_attempts
            .lock()
            .unwrap()
            .contains_key(&res.attempt_key),
        expected,
        "{context}: pending_join_attempts"
    );
    assert_eq!(
        state.mls_groups.read().await.contains_key(&res.gid),
        expected,
        "{context}: mls_groups"
    );
    assert_eq!(
        state.treekem_groups.read().await.contains_key(&res.gid),
        expected,
        "{context}: treekem_groups"
    );
}

#[tokio::test]
async fn pre_commit_and_post_commit_faults_and_replaced_not_durable_no_deadlock() -> Result<()> {
    let foreign = x0x::identity::AgentKeypair::generate()?;

    // 1. Pre-commit PreAbsenceFsync -> 503, live state untouched, retry succeeds and clears all
    {
        let (state, _dir) = networked_test_state("issue2935-precommit").await?;
        let res = seed_fault_case_resources(&state, &foreign, 0x71, "PreCommit Fsync", 11).await?;

        {
            let _fault = set_delete_fault(Some(DeleteFault::PreAbsenceFsync));
            let (st, _) = call_delete(&state, durable_actor(), &res.gid).await?;
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        }
        assert_fault_case_resources_present(&state, &res, true, "PreAbsenceFsync pre-commit").await;

        let (st, body) = call_delete(&state, durable_actor(), &res.gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["forgotten"], true);
        assert_fault_case_resources_present(&state, &res, false, "PreAbsenceFsync retry").await;
        shutdown_test_state(&state).await;
    }

    // 2. Pre-commit SaveFault::NotReplaced -> 503, live state untouched, retry succeeds and clears all
    {
        let (state, _dir) = networked_test_state("issue2935-savefault").await?;
        let res = seed_fault_case_resources(&state, &foreign, 0x72, "PreCommit Save", 12).await?;
        {
            let _fault = set_save_fault(&state, SaveFault::NotReplaced);
            let (st, _) = call_delete(&state, durable_actor(), &res.gid).await?;
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        }
        assert_fault_case_resources_present(&state, &res, true, "NotReplaced pre-commit").await;

        let (st, body) = call_delete(&state, durable_actor(), &res.gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["forgotten"], true);
        assert_fault_case_resources_present(&state, &res, false, "NotReplaced retry").await;
        shutdown_test_state(&state).await;
    }

    // 3. Post-commit SnapshotCleanup -> 200 with cleanup_incomplete=["treekem_snapshot"], live state gone
    {
        let (state, _dir) = networked_test_state("issue2935-snapfail").await?;
        let res = seed_fault_case_resources(&state, &foreign, 0x73, "SnapFail", 13).await?;

        let _fault = set_delete_fault(Some(DeleteFault::SnapshotCleanup));
        let (st, body) = call_delete(&state, durable_actor(), &res.gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["forgotten"], true);
        assert_eq!(
            body["cleanup_incomplete"],
            serde_json::json!(["treekem_snapshot"])
        );
        assert_fault_case_resources_present(&state, &res, false, "SnapshotCleanup committed").await;
        shutdown_test_state(&state).await;
    }

    // 4. ReplacedNotDurable with confirmation succeeding (under timeout -> no self-deadlock)
    {
        let (state, _dir) = networked_test_state("issue2935-rnd-ok").await?;
        let res = seed_fault_case_resources(&state, &foreign, 0x74, "RND Confirm Ok", 14).await?;
        let _fault = set_save_fault(&state, SaveFault::ReplacedNotDurableAfterWrite);
        let (st, body) = tokio::time::timeout(
            Duration::from_secs(5),
            call_delete(&state, durable_actor(), &res.gid),
        )
        .await
        .expect("must not self-deadlock on ReplacedNotDurable confirmation")?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["forgotten"], true);
        assert!(
            body.get("cleanup_incomplete").is_none(),
            "confirmed durability must not report roster_durability: {body}"
        );
        assert_fault_case_resources_present(&state, &res, false, "ReplacedNotDurable confirmed")
            .await;
        shutdown_test_state(&state).await;
    }

    // 5. ReplacedNotDurable with confirmation failing (under timeout -> no self-deadlock)
    {
        let (state, _dir) = networked_test_state("issue2935-rnd-fail").await?;
        let res = seed_fault_case_resources(&state, &foreign, 0x75, "RND Confirm Fail", 15).await?;
        let _fault = set_save_fault(&state, SaveFault::ReplacedNotDurableAfterWriteThenError);
        let (st, body) = tokio::time::timeout(
            Duration::from_secs(5),
            call_delete(&state, durable_actor(), &res.gid),
        )
        .await
        .expect("must not self-deadlock on failed ReplacedNotDurable confirmation")?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["forgotten"], true);
        let items = body["cleanup_incomplete"]
            .as_array()
            .expect("cleanup_incomplete");
        assert!(
            items.iter().any(|v| v == "roster_durability"),
            "body: {body}"
        );
        assert_fault_case_resources_present(&state, &res, false, "ReplacedNotDurable unconfirmed")
            .await;
        shutdown_test_state(&state).await;
    }

    Ok(())
}

#[tokio::test]
async fn crash_points_before_and_after_commit_preserve_all_or_no_aliases() -> Result<()> {
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let stable = "80".repeat(32);
    let alias_a = "81".repeat(32);
    let alias_b = "82".repeat(32);

    // CrashBeforeAbsence: both aliases stay on disk
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let a = make_foreign_group(
            &foreign,
            &alias_a,
            &stable,
            "CrashTest",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        let b = make_foreign_group(
            &foreign,
            &alias_b,
            &stable,
            "CrashTest",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        state.named_groups.write().await.insert(alias_a.clone(), a);
        state.named_groups.write().await.insert(alias_b.clone(), b);
        assert_eq!(
            save_named_groups_checked(&state).await?,
            AtomicWriteOutcome::Durable
        );

        let _fault = set_delete_fault(Some(DeleteFault::CrashBeforeAbsence));
        let (st, _) = call_delete(&state, durable_actor(), &alias_a).await?;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        let on_disk =
            load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path)
                .await?;
        assert!(on_disk.contains_key(&alias_a));
        assert!(on_disk.contains_key(&alias_b));
    }

    // CrashAfterAbsence: neither alias remains on disk, even if orphan .grecov stays
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let a = make_foreign_group(
            &foreign,
            &alias_a,
            &stable,
            "CrashTest",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        let b = make_foreign_group(
            &foreign,
            &alias_b,
            &stable,
            "CrashTest",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        state
            .named_groups
            .write()
            .await
            .insert(alias_a.clone(), a.clone());
        state.named_groups.write().await.insert(alias_b.clone(), b);
        assert_eq!(
            save_named_groups_checked(&state).await?,
            AtomicWriteOutcome::Durable
        );
        let _ = group_recovery::record_conflict_at_head_for_test(&state, &a).await?;
        let grecov = group_recovery::sidecar_path_for_test(&state, &stable);
        assert!(grecov.exists());

        {
            let _fault = set_delete_fault(Some(DeleteFault::CrashAfterAbsence));
            let (st, body) = call_delete(&state, durable_actor(), &alias_a).await?;
            assert_eq!(st, StatusCode::OK, "{body}");
        }
        let on_disk =
            load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path)
                .await?;
        assert!(on_disk.is_empty(), "after commit no alias remains on disk");
        // Orphan .grecov left by simulated crash cannot resurrect the Space on reload.
        assert!(grecov.exists());
        group_recovery::reload_sidecars_for_test(&state).await;
        assert!(state.named_groups.read().await.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn recovery_sidecar_unlink_late_writers_and_uncommitted_trial_or_unconfirmed_absence(
) -> Result<()> {
    let foreign = x0x::identity::AgentKeypair::generate()?;

    // 1. Clean forget unlinks .grecov and .grevoke and clears memory
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "91".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "Sidecar Clean",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &gid, info.clone()).await?;
        assert!(group_recovery::record_conflict_at_head_for_test(&state, &info).await?);
        assert!(group_recovery::write_revoke_marker_for_test(&state, &gid).await);
        let grecov = group_recovery::sidecar_path_for_test(&state, &gid);
        let grevoke = group_recovery::revoke_marker_path_for_test(&state, &gid);
        assert!(grecov.exists());
        assert!(grevoke.exists());

        let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert!(body.get("cleanup_incomplete").is_none());
        assert!(!grecov.exists(), ".grecov must be unlinked");
        assert!(!grevoke.exists(), ".grevoke must be unlinked");
        assert!(!group_recovery::has_sidecar_in_memory_for_test(&state, &gid).await);

        // Rejoin + reload sidecars is not contained by stale conflict.
        install_and_save(&state, &gid, info).await?;
        group_recovery::reload_sidecars_for_test(&state).await;
        assert!(!group_recovery::has_sidecar_in_memory_for_test(&state, &gid).await);
    }

    // 2. Late record_conflict (normal and forced NotDurable) with existing active_ata
    //    sidecar leaves disk and memory unchanged; late arm_in_place creates no sidecar.
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "92".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "Late Writers",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &gid, info.clone()).await?;
        let (active_ata, conflict_ata) =
            group_recovery::seed_conflict_ata_pair_for_test(&state, &info, &foreign).await?;
        let grecov = group_recovery::sidecar_path_for_test(&state, &gid);
        assert!(grecov.exists());
        assert!(group_recovery::has_active_ata_in_memory_for_test(&state, &gid).await);
        assert!(!group_recovery::has_sidecar_conflict_in_memory_for_test(&state, &gid).await);
        let before_bytes = tokio::fs::read(&grecov).await?;

        // Remove the group record from `named_groups` while keeping the sidecar
        // with its active ATA in memory and on disk, so `still_diverges` would be
        // true if the `still_stored` guard in `record_conflict_locked` were missing.
        state.named_groups.write().await.remove(&gid);

        // Normal path: must not update sidecar on disk or in memory.
        group_recovery::call_record_conflict_for_test(&state, &gid, &info, conflict_ata.clone())
            .await;
        assert_eq!(
            tokio::fs::read(&grecov).await?,
            before_bytes,
            "late record_conflict must not rewrite sidecar on disk after group removal"
        );
        assert!(group_recovery::has_active_ata_in_memory_for_test(&state, &gid).await);
        assert!(
            !group_recovery::has_sidecar_conflict_in_memory_for_test(&state, &gid).await,
            "late record_conflict must not record conflict in memory after group removal"
        );

        // Force `write_sidecar` to fail (`SidecarWrite::NotDurable`) by placing a
        // non-empty directory at the sidecar path while `active_ata` stays in memory.
        tokio::fs::remove_file(&grecov).await?;
        tokio::fs::create_dir_all(grecov.join("blocked")).await?;
        group_recovery::call_record_conflict_for_test(&state, &gid, &info, conflict_ata).await;
        assert!(grecov.is_dir());
        assert!(group_recovery::has_active_ata_in_memory_for_test(&state, &gid).await);
        assert!(
            !group_recovery::has_sidecar_conflict_in_memory_for_test(&state, &gid).await,
            "late record_conflict NotDurable fallback must not mutate memory after group removal"
        );

        // Late arm_in_place on a forgotten group must refuse and create no sidecar.
        let gid_arm = "95".repeat(32);
        let arm_info = make_foreign_group(
            &foreign,
            &gid_arm,
            &gid_arm,
            "Late Arm",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &gid_arm, arm_info.clone()).await?;
        let (st, _) = call_delete(&state, durable_actor(), &gid_arm).await?;
        assert_eq!(st, StatusCode::OK);
        let armed =
            group_recovery::call_arm_in_place_for_test(&state, &gid_arm, &arm_info, active_ata)
                .await;
        assert!(!armed);
        assert!(!group_recovery::sidecar_path_for_test(&state, &gid_arm).exists());
        assert!(!group_recovery::has_sidecar_in_memory_for_test(&state, &gid_arm).await);
    }

    // 3. Uncommitted ADR 0094 trial: files stay, memory cleared, recovery_sidecar reported
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "93".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "Trial Keep",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &gid, info.clone()).await?;
        assert!(group_recovery::record_conflict_at_head_for_test(&state, &info).await?);
        assert!(group_recovery::write_revoke_marker_for_test(&state, &gid).await);
        tokio::fs::write(
            state
                .data_dir
                .join(crate::upgrade::journal::JOURNAL_FILE_NAME),
            b"{invalid",
        )
        .await?;

        let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(
            body["cleanup_incomplete"],
            serde_json::json!(["recovery_sidecar"])
        );
        assert!(group_recovery::sidecar_path_for_test(&state, &gid).exists());
        assert!(group_recovery::revoke_marker_path_for_test(&state, &gid).exists());
        assert!(!group_recovery::has_sidecar_in_memory_for_test(&state, &gid).await);
    }

    // 4. Unconfirmed absence (ReplacedNotDurable confirm fails): files stay, memory cleared, recovery_sidecar reported
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "94".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "Unconfirmed Keep",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &gid, info.clone()).await?;
        assert!(group_recovery::record_conflict_at_head_for_test(&state, &info).await?);
        let _fault = set_save_fault(&state, SaveFault::ReplacedNotDurableAfterWriteThenError);

        let (st, body) = tokio::time::timeout(
            Duration::from_secs(5),
            call_delete(&state, durable_actor(), &gid),
        )
        .await
        .expect("no deadlock")?;
        assert_eq!(st, StatusCode::OK, "{body}");
        let items = body["cleanup_incomplete"].as_array().unwrap();
        assert!(items.iter().any(|v| v == "roster_durability"));
        assert!(items.iter().any(|v| v == "recovery_sidecar"));
        assert!(group_recovery::sidecar_path_for_test(&state, &gid).exists());
        assert!(!group_recovery::has_sidecar_in_memory_for_test(&state, &gid).await);
    }
    Ok(())
}

#[tokio::test]
async fn fork_quarantine_non_member_forgets_with_durable_refuses_session_and_clears_on_rejoin(
) -> Result<()> {
    let (auth_state, _dir1) = secure_endpoint_test_state().await?;
    let (member_state, _dir2) = secure_endpoint_test_state().await?;
    let member_hex = local_hex(&member_state);
    let auth_hex = local_hex(&auth_state);

    let created = create_named_group(
        State(Arc::clone(&auth_state)),
        Json(CreateGroupRequest {
            name: "Forked Space".to_string(),
            description: String::new(),
            display_name: None,
            preset: Some("private_secure".to_string()),
            policy: None,
            tags: Vec::new(),
        }),
    )
    .await
    .into_response();
    let (status, body) = response_json(created).await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let gid = body["group_id"].as_str().expect("group_id").to_string();
    let (stable, mut member_copy) = {
        let groups = auth_state.named_groups.read().await;
        let info = groups.get(&gid).unwrap();
        (info.stable_group_id().to_string(), info.clone())
    };
    member_copy.fork_quarantine = Some(x0x::groups::ForkQuarantine {
        revision: member_copy.state_revision,
        state_hash: member_copy.state_hash.clone(),
        committed_by: auth_hex,
        observed_at_ms: 1_700_000_005_000,
        snapshot: x0x::groups::ForkSnapshot {
            terminal_commit: member_copy.terminal_commit_header(),
            conflicting_commit: member_copy.terminal_commit_header(),
            classification: None,
        },
        no_anchor: false,
    });
    install_and_save(&member_state, &gid, member_copy).await?;

    let (st, body) = call_delete(&member_state, session_actor(), &gid).await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["reason"], "durable_token_required");

    let (st, body) = call_delete(&member_state, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["forgotten"], true);
    assert!(!member_state.named_groups.read().await.contains_key(&gid));

    // Fresh rejoin through the real invite/admission handlers has no fork-quarantine marker.
    complete_invite_rejoin(&auth_state, &member_state, &gid, &stable).await?;
    let rejoined = member_state.named_groups.read().await;
    let live = rejoined.get(&gid).expect("rejoined group installed");
    assert!(live.has_active_member(&member_hex));
    assert!(!live.is_fork_quarantined());
    drop(rejoined);
    shutdown_test_state(&member_state).await;
    shutdown_test_state(&auth_state).await;
    Ok(())
}

#[tokio::test]
async fn banned_space_stops_listeners_authority_still_refuses_and_post_unban_rejoin_succeeds(
) -> Result<()> {
    let (auth_state, _dir1) = secure_endpoint_test_state().await?;
    let (member_state, _dir2) = secure_endpoint_test_state().await?;
    let member_hex = local_hex(&member_state);
    let member_kp = member_state.agent.identity().agent_keypair();

    let created = create_named_group(
        State(Arc::clone(&auth_state)),
        Json(CreateGroupRequest {
            name: "Banned Space".to_string(),
            description: String::new(),
            display_name: None,
            preset: Some("public_request_secure".to_string()),
            policy: None,
            tags: Vec::new(),
        }),
    )
    .await
    .into_response();
    let (status, body) = response_json(created).await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let gid = body["group_id"].as_str().expect("group_id").to_string();
    let stable = auth_state.named_groups.read().await[&gid]
        .stable_group_id()
        .to_string();

    // Seat member via real invite admission, then ban via real ban handler.
    complete_invite_rejoin(&auth_state, &member_state, &gid, &stable).await?;
    let (ban_st, ban_body) = response_json(
        ban_group_member(
            State(Arc::clone(&auth_state)),
            durable_actor(),
            Path((gid.clone(), member_hex.clone())),
        )
        .await
        .into_response(),
    )
    .await?;
    assert_eq!(ban_st, StatusCode::OK, "ban_group_member: {ban_body}");
    let banned_snapshot = auth_state.named_groups.read().await[&gid].clone();
    assert!(banned_snapshot.is_banned(&member_hex));
    install_and_save(&member_state, &gid, banned_snapshot.clone()).await?;

    let meta_task = tokio::spawn(std::future::pending::<()>());
    member_state.group_metadata_tasks.write().await.insert(
        gid.clone(),
        crate::server::routes::ListenerRegistration {
            token: 1,
            handle: meta_task,
        },
    );
    let pub_task = tokio::spawn(std::future::pending::<()>());
    member_state
        .public_message_tasks
        .write()
        .await
        .insert(gid.clone(), pub_task);

    let (st, body) = call_delete(&member_state, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["forgotten"], true);
    assert!(!member_state
        .group_metadata_tasks
        .read()
        .await
        .contains_key(&gid));
    assert!(!member_state
        .public_message_tasks
        .read()
        .await
        .contains_key(&gid));
    assert!(!member_state.named_groups.read().await.contains_key(&gid));

    // Authority still refuses both a join request and an invite join from the banned agent.
    let mut req_info = banned_snapshot.clone();
    let req = x0x::groups::JoinRequest::new(
        gid.clone(),
        member_hex.clone(),
        Some("please let me back".to_string()),
        1_700_000_012_000,
    );
    req_info
        .join_requests
        .insert(req.request_id.clone(), req.clone());
    let req_commit = req_info.seal_commit(member_kp, 1_700_000_012_000)?;
    let req_ev = NamedGroupMetadataEvent::JoinRequestCreated {
        group_id: stable.clone(),
        request_id: req.request_id.clone(),
        requester_agent_id: member_hex.clone(),
        message: req.message.clone(),
        ts: req.created_at,
        requester_kem_public_key_b64: None,
        treekem_key_package_b64: None,
        commit: Some(req_commit),
    };
    let req_applied = apply_named_group_metadata_event(
        &auth_state,
        req_ev,
        member_state.agent.agent_id(),
        true,
        None,
    )
    .await;
    assert!(
        !req_applied.accepted,
        "authority must refuse JoinRequestCreated from banned agent"
    );
    assert!(auth_state.named_groups.read().await[&gid]
        .join_requests
        .is_empty());

    // Even with a fresh invite link, authority refuses the banned joiner's admission volley.
    let pre_unban_link = mint_invite(&auth_state, &gid, Some(member_hex.clone())).await?;
    let _ = redeem_invite(&member_state, pre_unban_link).await?;
    let refused_join_ev = stored_join_attempt_event(&member_state, &stable);
    let join_applied = apply_named_group_metadata_event(
        &auth_state,
        refused_join_ev,
        member_state.agent.agent_id(),
        true,
        None,
    )
    .await;
    assert!(
        !join_applied.accepted,
        "authority must refuse MemberJoined from banned agent"
    );
    assert!(auth_state.named_groups.read().await[&gid].is_banned(&member_hex));
    assert!(!auth_state
        .pending_join_results
        .read()
        .await
        .contains_key(&join_result_key(&stable, &member_hex)));
    let (clean_st, _) = call_delete(&member_state, durable_actor(), &gid).await?;
    assert_eq!(clean_st, StatusCode::OK);

    // Unban via the real authority handler, then rejoin via real invite admission handlers.
    let (unban_st, unban_body) = response_json(
        unban_group_member(
            State(Arc::clone(&auth_state)),
            durable_actor(),
            Path((gid.clone(), member_hex.clone())),
        )
        .await
        .into_response(),
    )
    .await?;
    assert_eq!(unban_st, StatusCode::OK, "unban_group_member: {unban_body}");
    assert!(!auth_state.named_groups.read().await[&gid].is_banned(&member_hex));

    complete_invite_rejoin(&auth_state, &member_state, &gid, &stable).await?;
    assert!(auth_state.named_groups.read().await[&gid].has_active_member(&member_hex));
    assert!(member_state.named_groups.read().await[&gid].has_active_member(&member_hex));
    shutdown_test_state(&member_state).await;
    shutdown_test_state(&auth_state).await;
    Ok(())
}

#[tokio::test]
async fn pending_request_open_flag_covers_all_four_sources_and_omits_for_removed() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let local = local_hex(&state);

    // 1. Own pending entry in join_requests with no seat
    {
        let gid = "c1".repeat(32);
        let mut info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "ReqOnly",
            x0x::groups::GroupPolicyPreset::PublicRequestSecure,
            x0x::mls::SecureGroupPlane::Gss,
        );
        let req =
            x0x::groups::JoinRequest::new(gid.clone(), local.clone(), None, 1_700_000_020_000);
        info.join_requests.insert(req.request_id.clone(), req);
        install_and_save(&state, &gid, info).await?;
        let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["pending_request_open"], true);
    }

    // 2. Pending seat
    {
        let gid = "c2".repeat(32);
        let mut info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "PendingSeat",
            x0x::groups::GroupPolicyPreset::PublicRequestSecure,
            x0x::mls::SecureGroupPlane::Gss,
        );
        let mut m = x0x::groups::GroupMember::new_member(local.clone(), None, None, 100);
        m.state = x0x::groups::GroupMemberState::Pending;
        info.members_v2.insert(local.clone(), m);
        install_and_save(&state, &gid, info).await?;
        let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["pending_request_open"], true);
    }

    // 3. Registered pending_open_joins
    {
        let gid = "c3".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "OpenJoin",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &gid, info).await?;
        assert!(record_pending_open_join(&state, &gid, foreign.agent_id()));
        let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["pending_request_open"], true);
        assert!(state.pending_open_joins.lock().unwrap().is_empty());
    }

    // 4. Registered pending_join_attempts (retired without false "refused" outcome)
    {
        let gid = "c5".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "JoinAttempt",
            x0x::groups::GroupPolicyPreset::PrivateSecure,
            x0x::mls::SecureGroupPlane::TreeKem,
        );
        install_and_save(&state, &gid, info).await?;
        let attempt_key = join_result_key(&gid, &local);
        let poll_handle = tokio::spawn(std::future::pending::<()>());
        state.pending_join_attempts.lock().unwrap().insert(
            attempt_key.clone(),
            PendingJoinAttempt {
                attempt_id: "att-2935".to_string(),
                local_group_key: gid.clone(),
                invite_fingerprint: "fp-2935".to_string(),
                invite_group_id: gid.clone(),
                inviter_public_key_b64: String::new(),
                stored_resend: None,
                polls: vec![poll_handle],
                tasks: Vec::new(),
                listener_token: None,
                held_pending_notice: None,
                artifact_failure: None,
                local_wait: LocalWaitState::new(),
            },
        );
        let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["pending_request_open"], true);
        assert!(!state
            .pending_join_attempts
            .lock()
            .unwrap()
            .contains_key(&attempt_key));
        assert!(
            state.last_join_outcomes.lock().unwrap().get(&gid).is_none(),
            "forget must not record a false refused join outcome"
        );
    }

    // 5. Removed member with no request/attempt/open join -> flag absent
    {
        let gid = "c4".repeat(32);
        let mut info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "RemovedNoReq",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        let mut m = x0x::groups::GroupMember::new_member(local.clone(), None, None, 100);
        m.state = x0x::groups::GroupMemberState::Removed;
        info.members_v2.insert(local.clone(), m);
        install_and_save(&state, &gid, info).await?;
        let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert!(body.get("pending_request_open").is_none());
    }
    Ok(())
}

#[tokio::test]
async fn stale_inputs_after_forget_do_not_resurrect_and_bootstrap_requires_active_seat(
) -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let foreign_hex = hex::encode(foreign.agent_id().as_bytes());
    let local = local_hex(&state);
    let gid = "d1".repeat(32);
    let kept_gid = "d2".repeat(32);
    let info = make_foreign_group(
        &foreign,
        &gid,
        &gid,
        "NoResurrect",
        x0x::groups::GroupPolicyPreset::PublicOpen,
        x0x::mls::SecureGroupPlane::Gss,
    );
    let kept_info = make_foreign_group(
        &foreign,
        &kept_gid,
        &kept_gid,
        "KeptControl",
        x0x::groups::GroupPolicyPreset::PublicOpen,
        x0x::mls::SecureGroupPlane::Gss,
    );
    install_and_save(&state, &gid, info.clone()).await?;
    install_and_save(&state, &kept_gid, kept_info.clone()).await?;

    let make_log_add_event = |group_id: &str,
                              base: &x0x::groups::GroupInfo,
                              ts: u64|
     -> Result<NamedGroupMetadataEvent> {
        let mut next = base.clone();
        let peer = x0x::identity::AgentKeypair::generate()?;
        let peer_hex = hex::encode(peer.agent_id().as_bytes());
        next.add_member(
            peer_hex.clone(),
            x0x::groups::GroupRole::Member,
            Some(foreign_hex.clone()),
            None,
        );
        let commit = next.seal_commit(&foreign, ts)?;
        Ok(NamedGroupMetadataEvent::MemberAdded {
            group_id: group_id.to_string(),
            revision: next.roster_revision,
            actor: foreign_hex.clone(),
            agent_id: peer_hex,
            display_name: None,
            treekem_commit_b64: None,
            treekem_welcome_b64: None,
            welcome_ref: None,
            treekem_epoch: None,
            treekem_key_package_hash: None,
            member_joined_recovery: None,
            member_recovery_history: Vec::new(),
            certificate_b64: None,
            owner_mandate: None,
            reseat_mandate: None,
            commit: Some(commit),
            roster_certificates_b64: Vec::new(),
        })
    };
    let gid_log_ev = make_log_add_event(&gid, &info, 1_700_000_027_000)?;
    let kept_log_ev = make_log_add_event(&kept_gid, &kept_info, 1_700_000_028_000)?;
    remember_treekem_membership_event(&state, &gid_log_ev).await;
    remember_treekem_membership_event(&state, &kept_log_ev).await;
    let gid_log_path = treekem_catchup_log_path(&state, &gid);
    let kept_log_path = treekem_catchup_log_path(&state, &kept_gid);
    assert!(gid_log_path.exists());
    assert!(kept_log_path.exists());

    let (st, _) = call_delete(&state, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::OK);

    // 1. Metadata event (JoinRequestApproved) declined as unknown group
    let approve_ev = NamedGroupMetadataEvent::JoinRequestApproved {
        group_id: gid.clone(),
        request_id: "req-1".to_string(),
        revision: info.roster_revision + 1,
        actor: foreign_hex.clone(),
        requester_agent_id: local.clone(),
        treekem_commit_b64: None,
        treekem_welcome_b64: None,
        welcome_ref: None,
        treekem_key_package_hash: None,
        treekem_epoch: None,
        commit: None,
    };
    let _ =
        apply_named_group_metadata_event(&state, approve_ev, foreign.agent_id(), true, None).await;
    assert!(!state.named_groups.read().await.contains_key(&gid));

    // 2. Non-empty catch-up response carrying a real signed metadata event is rejected
    let mut renamed_info = info.clone();
    renamed_info.name = "Resurrected?".to_string();
    renamed_info.roster_revision = renamed_info.roster_revision.saturating_add(1);
    let rename_commit = renamed_info.seal_commit(&foreign, 1_700_000_029_000)?;
    let renamed_ev = NamedGroupMetadataEvent::GroupMetadataUpdated {
        group_id: gid.clone(),
        revision: renamed_info.roster_revision,
        actor: foreign_hex.clone(),
        name: Some("Resurrected?".to_string()),
        description: None,
        commit: Some(rename_commit),
    };
    let catchup = TreeKemCatchupResponse {
        message_type: "treekem_catchup_response".to_string(),
        group_id: gid.clone(),
        events: vec![renamed_ev],
        truncated: false,
        responder_state_hash: Some(renamed_info.state_hash.clone()),
        responder_state_revision: Some(renamed_info.state_revision),
        rejoin_answer: None,
    };
    handle_treekem_catchup_response(
        &state,
        &foreign.agent_id(),
        &clean_sender_machine(),
        true,
        catchup,
    )
    .await;
    assert!(!state.named_groups.read().await.contains_key(&gid));

    // 3. Gossip card replay (global discovery payload, metadata event, and stub refresh)
    let mut card = info.to_group_card().expect("public group card");
    card.sign(&foreign)?;
    let card_event = NamedGroupMetadataEvent::GroupCardPublished {
        group_id: gid.clone(),
        card: card.clone(),
    };
    let card_payload = serde_json::to_vec(&card_event)?;
    apply_global_discovery_payload(&state, &card_payload).await;
    assert!(!state.named_groups.read().await.contains_key(&gid));
    refresh_existing_stub_from_gossip_card(&state, &card, None).await;
    assert!(!state.named_groups.read().await.contains_key(&gid));
    let _ =
        apply_named_group_metadata_event(&state, card_event, foreign.agent_id(), true, None).await;
    assert!(!state.named_groups.read().await.contains_key(&gid));

    // 4. Welcome blob (Offer / Chunk / Complete) and TreeKEM Welcome metadata event
    let gid_bytes = hex::decode(&gid)?;
    let mut tk_owner =
        x0x::mls::TreeKemMlsGroup::create(gid_bytes.clone(), foreign.agent_id(), &[0xd1; 32])?;
    let local_seed = agent_treekem_seed(state.agent.as_ref(), &gid_bytes);
    let local_prepared =
        x0x::mls::TreeKemMlsGroup::prepare_member(state.agent.agent_id(), &local_seed)?;
    let tk_add = tk_owner.add_member(state.agent.agent_id(), local_prepared.key_package_bytes())?;
    let welcome_bytes = tk_add.welcome;
    let welcome_id = blake3::hash(&welcome_bytes).to_hex().to_string();
    handle_welcome_blob_message(
        &state,
        &foreign.agent_id(),
        WelcomeBlobMessage::Offer {
            group_id: gid.clone(),
            welcome_id: welcome_id.clone(),
            byte_len: welcome_bytes.len() as u64,
            chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
            total_chunks: 1,
            blake3_hex: welcome_id.clone(),
        },
    )
    .await;
    handle_welcome_blob_message(
        &state,
        &foreign.agent_id(),
        WelcomeBlobMessage::Chunk {
            welcome_id: welcome_id.clone(),
            sequence: 0,
            data: BASE64.encode(&welcome_bytes),
        },
    )
    .await;
    handle_welcome_blob_message(
        &state,
        &foreign.agent_id(),
        WelcomeBlobMessage::Complete {
            welcome_id: welcome_id.clone(),
        },
    )
    .await;
    assert!(!state.named_groups.read().await.contains_key(&gid));
    assert!(!state.treekem_groups.read().await.contains_key(&gid));

    let mut added_info = info.clone();
    added_info.add_member(
        local.clone(),
        x0x::groups::GroupRole::Member,
        Some(foreign_hex.clone()),
        None,
    );
    let added_commit = added_info.seal_commit(&foreign, 1_700_000_030_000)?;
    let member_added_ev = NamedGroupMetadataEvent::MemberAdded {
        group_id: gid.clone(),
        revision: added_info.roster_revision,
        actor: foreign_hex.clone(),
        agent_id: local.clone(),
        display_name: None,
        treekem_commit_b64: Some(BASE64.encode(&tk_add.commit)),
        treekem_welcome_b64: Some(BASE64.encode(&welcome_bytes)),
        welcome_ref: None,
        treekem_epoch: Some(tk_owner.epoch()),
        treekem_key_package_hash: None,
        member_joined_recovery: None,
        member_recovery_history: Vec::new(),
        certificate_b64: None,
        owner_mandate: None,
        reseat_mandate: None,
        commit: Some(added_commit),
        roster_certificates_b64: Vec::new(),
    };
    let _ = apply_named_group_metadata_event(
        &state,
        member_added_ev.clone(),
        foreign.agent_id(),
        true,
        None,
    )
    .await;
    assert!(!state.named_groups.read().await.contains_key(&gid));
    assert!(!state.treekem_groups.read().await.contains_key(&gid));

    // 5. Late JoinResultMessage::Result for the forgotten group is ignored
    handle_join_result_message(
        &state,
        &foreign.agent_id(),
        true,
        JoinResultMessage::Result {
            event: Box::new(member_added_ev),
            chain: Vec::new(),
            head_attestation: None,
            roster_certificates_b64: Vec::new(),
            intervening_events: Vec::new(),
            admin_attestation: None,
        },
    )
    .await;
    assert!(!state.named_groups.read().await.contains_key(&gid));

    // 6. Startup catch-up log load removes the forgotten group's retained log
    //    without resurrecting it, while preserving the control group's log.
    assert!(
        gid_log_path.exists(),
        "forget retains on-disk catch-up log until startup load"
    );
    assert!(kept_log_path.exists());
    state.treekem_event_log.write().await.clear();
    restore_treekem_catchup_logs(&state).await;
    assert!(
        !gid_log_path.exists(),
        "startup load must delete retained catch-up log for forgotten group"
    );
    assert!(!state.treekem_event_log.read().await.contains_key(&gid));
    assert!(!state.named_groups.read().await.contains_key(&gid));
    assert!(
        kept_log_path.exists(),
        "startup load must retain catch-up log for existing group"
    );
    assert!(
        state
            .treekem_event_log
            .read()
            .await
            .get(&kept_gid)
            .is_some_and(|log| !log.is_empty()),
        "startup load must restore catch-up log for existing group"
    );
    assert!(state.named_groups.read().await.contains_key(&kept_gid));

    // 7. Bootstrap exception: non-member snapshot does NOT install; Active seat from trusted contact DOES install
    let non_member_snapshot =
        signed_public_bootstrap_snapshot(info.clone()).expect("signed public snapshot");
    let boot_non_member = PublicGroupBootstrap {
        message_type:
            crate::server::routes::public_group_bootstrap_outbox::PUBLIC_GROUP_BOOTSTRAP_MESSAGE_TYPE
                .to_string(),
        group: Box::new(non_member_snapshot),
    };
    state.contacts.write().await.add(x0x::contacts::Contact {
        agent_id: foreign.agent_id(),
        trust_level: x0x::contacts::TrustLevel::Trusted,
        label: None,
        added_at: 1_700_000_000,
        last_seen: None,
        identity_type: x0x::contacts::IdentityType::Trusted,
        machines: Vec::new(),
        dm_capabilities: None,
    });
    let _ = crate::server::routes::public_group_bootstrap_outbox::admit_public_group_bootstrap(
        &state,
        foreign.agent_id(),
        Some(clean_sender_machine()),
        boot_non_member,
    )
    .await;
    assert!(
        !state.named_groups.read().await.contains_key(&gid),
        "bootstrap without an Active local seat must not install the forgotten Space"
    );

    let mut active_boot_info = info.clone();
    active_boot_info.add_member(
        local_hex(&state),
        x0x::groups::GroupRole::Member,
        Some(hex::encode(foreign.agent_id().as_bytes())),
        None,
    );
    active_boot_info.seal_commit(&foreign, 1_700_000_031_000)?;
    let active_snapshot =
        signed_public_bootstrap_snapshot(active_boot_info).expect("signed public snapshot");
    let boot_active = PublicGroupBootstrap {
        message_type:
            crate::server::routes::public_group_bootstrap_outbox::PUBLIC_GROUP_BOOTSTRAP_MESSAGE_TYPE
                .to_string(),
        group: Box::new(active_snapshot),
    };
    let _ = crate::server::routes::public_group_bootstrap_outbox::admit_public_group_bootstrap(
        &state,
        foreign.agent_id(),
        Some(clean_sender_machine()),
        boot_active,
    )
    .await;
    assert!(
        state
            .named_groups
            .read()
            .await
            .get(&gid)
            .is_some_and(|g| g.has_active_member(&local_hex(&state))),
        "bootstrap with an Active seat from a trusted contact is the documented admission exception"
    );
    Ok(())
}

#[tokio::test]
async fn canonical_home_unseated_and_mid_adoption_pending_preserve_resolution_and_pointer(
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = crate::server::routes::home::tests::owned_state(dir.path(), [0x42; 32]).await?;
    let user_kp = state.agent.identity().user_keypair().expect("user key");
    let owner = user_kp.user_id();
    let other_device = x0x::identity::AgentKeypair::generate()?;
    let local = local_hex(&state);

    let canonical_id = "e1".repeat(32);
    let local_home_id = "e2".repeat(32);

    // Mint canonical HomePointer in owner_sync
    let sync = state.owner_sync.as_ref().expect("owner_sync");
    sync.store()
        .mint(
            crate::owner_sync::SyncKind::HomePointer,
            crate::owner_sync::HOME_POINTER_KEY,
            &crate::owner_sync::SyncValue::HomePointer {
                group_id: canonical_id.clone(),
                policy: crate::server::routes::home::home_policy(&owner),
                roster: vec![],
                primary_agent: hex::encode(other_device.agent_id().as_bytes()),
                provisioned_at_ms: 1_700_000_040_000,
            },
            user_kp,
            state.agent.machine_id(),
        )
        .await?;

    // 1. Unseated canonical Home record -> Elsewhere before and after forget
    let mut canon_info = x0x::groups::GroupInfo::with_policy(
        "Canonical Home".to_string(),
        String::new(),
        other_device.agent_id(),
        canonical_id.clone(),
        crate::server::routes::home::home_policy(&owner),
    );
    canon_info.home = Some(x0x::groups::HomeMetadata {
        primary_agent: hex::encode(other_device.agent_id().as_bytes()),
        placements: std::collections::BTreeMap::new(),
        provisioned_at_ms: 1_700_000_040_000,
    });
    canon_info.recompute_state_hash();
    install_and_save(&state, &canonical_id, canon_info.clone()).await?;
    assert!(matches!(
        crate::server::routes::home::resolve_home(&state).await,
        crate::server::routes::home::HomeResolution::Elsewhere { ref canonical } if canonical == &canonical_id
    ));

    // Session token refused by Home fence (403 with "durable")
    let (st, body) = call_delete(&state, session_actor(), &canonical_id).await?;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert!(body["error"].as_str().unwrap().contains("durable"));

    let (st, body) = call_delete(&state, durable_actor(), &canonical_id).await?;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["forgotten"], true);
    assert!(matches!(
        crate::server::routes::home::resolve_home(&state).await,
        crate::server::routes::home::HomeResolution::Elsewhere { ref canonical } if canonical == &canonical_id
    ));
    assert_eq!(
        stored_canonical_home_group_id(&state).await.as_deref(),
        Some(canonical_id.as_str())
    );

    // 2. Mid-adoption: Active in losing local Home + Pending in canonical Home
    let mut losing_home = x0x::groups::GroupInfo::with_policy(
        "Local Home".to_string(),
        String::new(),
        state.agent.agent_id(),
        local_home_id.clone(),
        crate::server::routes::home::home_policy(&owner),
    );
    losing_home.home = Some(x0x::groups::HomeMetadata {
        primary_agent: local.clone(),
        placements: std::collections::BTreeMap::new(),
        provisioned_at_ms: 1_700_000_040_001,
    });
    losing_home.recompute_state_hash();
    install_and_save(&state, &local_home_id, losing_home).await?;

    let mut pending_canon = canon_info;
    let mut pending_seat = x0x::groups::GroupMember::new_member(local.clone(), None, None, 100);
    pending_seat.state = x0x::groups::GroupMemberState::Pending;
    pending_canon.members_v2.insert(local, pending_seat);
    pending_canon.recompute_state_hash();
    install_and_save(&state, &canonical_id, pending_canon).await?;

    assert!(matches!(
        crate::server::routes::home::resolve_home(&state).await,
        crate::server::routes::home::HomeResolution::AdoptionPending { ref local, ref canonical }
            if local == &local_home_id && canonical == &canonical_id
    ));

    let (st, body) = call_delete(&state, session_actor(), &canonical_id).await?;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert!(body["error"].as_str().unwrap().contains("durable"));

    let (st, body) = call_delete(&state, durable_actor(), &canonical_id).await?;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["forgotten"], true);
    assert_eq!(body["pending_request_open"], true);
    assert!(state.named_groups.read().await.contains_key(&local_home_id));
    assert!(!state.named_groups.read().await.contains_key(&canonical_id));
    assert_eq!(
        stored_canonical_home_group_id(&state).await.as_deref(),
        Some(canonical_id.as_str())
    );
    assert!(matches!(
        crate::server::routes::home::resolve_home(&state).await,
        crate::server::routes::home::HomeResolution::AdoptionPending { ref local, ref canonical }
            if local == &local_home_id && canonical == &canonical_id
    ));
    Ok(())
}

#[tokio::test]
async fn races_alias_retry_3_attempt_exhaustion_busy_alias_and_concurrent_save_conflict(
) -> Result<()> {
    let foreign = x0x::identity::AgentKeypair::generate()?;

    // 1. Alias added on attempt 0 triggers retry on attempt 1 and removes BOTH aliases
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let stable = "f1".repeat(32);
        let alias1 = "f2".repeat(32);
        let alias2 = "f3".repeat(32);
        let g1 = make_foreign_group(
            &foreign,
            &alias1,
            &stable,
            "RaceRetry",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        let g2 = make_foreign_group(
            &foreign,
            &alias2,
            &stable,
            "RaceRetry",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &alias1, g1).await?;

        let g2_clone = g2.clone();
        let alias2_clone = alias2.clone();
        let _hook = set_forget_alias_lock_hook(
            &state,
            Arc::new(move |st, _route_id, attempt| {
                if attempt == 0 {
                    if let Ok(mut groups) = st.named_groups.try_write() {
                        groups.insert(alias2_clone.clone(), g2_clone.clone());
                    }
                }
            }),
        );

        let (st, body) = call_delete(&state, durable_actor(), &alias1).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["forgotten"], true);
        assert!(state.named_groups.read().await.is_empty());
    }

    // 2. Alias added on all 3 attempts -> 503, nothing removed, no lock left held
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let stable = "f4".repeat(32);
        let alias1 = "f5".repeat(32);
        let g1 = make_foreign_group(
            &foreign,
            &alias1,
            &stable,
            "RaceExhaust",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &alias1, g1.clone()).await?;

        let foreign_id = foreign.agent_id();
        let stable_clone = stable.clone();
        let _hook = set_forget_alias_lock_hook(
            &state,
            Arc::new(move |st, _route_id, attempt| {
                let extra_key = format!("extra-alias-{attempt}");
                let mut extra = x0x::groups::GroupInfo::with_policy(
                    "RaceExhaust".to_string(),
                    String::new(),
                    foreign_id,
                    extra_key.clone(),
                    x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
                );
                extra.genesis = Some(x0x::groups::state_commit::GroupGenesis::with_existing_id(
                    stable_clone.clone(),
                    hex::encode(foreign_id.as_bytes()),
                    extra.created_at,
                    String::new(),
                ));
                if let Ok(mut groups) = st.named_groups.try_write() {
                    groups.insert(extra_key, extra);
                }
            }),
        );

        let (st, body) = call_delete(&state, durable_actor(), &alias1).await?;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(state.named_groups.read().await.contains_key(&alias1));
        for lock in state.group_membership_locks.read().await.values() {
            assert!(
                lock.try_lock().is_ok(),
                "no group membership lock may remain held after 3-attempt exhaustion"
            );
        }
    }

    // 3. Busy sibling alias lock -> 503 immediately, nothing changed
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let stable = "f6".repeat(32);
        let alias1 = "f7".repeat(32);
        let alias2 = "f8".repeat(32);
        let g1 = make_foreign_group(
            &foreign,
            &alias1,
            &stable,
            "BusySib",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        let g2 = make_foreign_group(
            &foreign,
            &alias2,
            &stable,
            "BusySib",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        state.named_groups.write().await.insert(alias1.clone(), g1);
        state.named_groups.write().await.insert(alias2.clone(), g2);
        assert_eq!(
            save_named_groups_checked(&state).await?,
            AtomicWriteOutcome::Durable
        );

        let sib_lock = {
            let mut locks = state.group_membership_locks.write().await;
            Arc::clone(
                locks
                    .entry(alias2.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _sib_guard = sib_lock.lock().await;

        let (st, body) = tokio::time::timeout(
            Duration::from_secs(5),
            call_delete(&state, durable_actor(), &alias1),
        )
        .await
        .expect("busy alias must return 503 without deadlocking")?;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(state.named_groups.read().await.len(), 2);
    }

    // 4. Forget against concurrent roster save + concurrent record_conflict under timeout
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "f9".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "ConcurrentLockOrder",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &gid, info.clone()).await?;
        let (_active, conflict) =
            group_recovery::seed_conflict_ata_pair_for_test(&state, &info, &foreign).await?;

        let s1 = Arc::clone(&state);
        let s2 = Arc::clone(&state);
        let s3 = Arc::clone(&state);
        let gid_c = gid.clone();
        let gid_f = gid.clone();
        let info_c = info.clone();

        let (forget_res, _, _) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                call_delete(&s1, durable_actor(), &gid_f),
                async move {
                    let _ = save_named_groups_checked(&s2).await;
                },
                async move {
                    group_recovery::call_record_conflict_for_test(&s3, &gid_c, &info_c, conflict)
                        .await;
                }
            )
        })
        .await
        .expect("concurrent forget + roster save + record_conflict must not deadlock");

        let (st, body) = forget_res?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert!(!state.named_groups.read().await.contains_key(&gid));
        assert!(!group_recovery::sidecar_path_for_test(&state, &gid).exists());
    }
    Ok(())
}

#[tokio::test]
async fn push_event_group_updated_forgotten_reaches_durable_sse_and_not_session_sse() -> Result<()>
{
    let (state, _dir) = secure_endpoint_test_state().await?;
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let gid = "ea".repeat(32);
    let info = make_foreign_group(
        &foreign,
        &gid,
        &gid,
        "Event Space",
        x0x::groups::GroupPolicyPreset::PublicOpen,
        x0x::mls::SecureGroupPlane::Gss,
    );
    let expected_rev = info.state_revision;
    install_and_save(&state, &gid, info).await?;

    let durable_token = state.api_token.clone();
    let session_token = state.sessions.issue();

    let app = axum::Router::new()
        .route("/events", get(crate::server::sse::events_sse))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::auth_middleware,
        ))
        .with_state(Arc::clone(&state));

    let connect = |token: String| {
        let app = app.clone();
        async move {
            let req = Request::get("/events")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())?;
            let resp = app.oneshot(req).await?;
            assert_eq!(resp.status(), StatusCode::OK);
            Ok::<_, anyhow::Error>(resp.into_body().into_data_stream())
        }
    };

    let mut durable_stream = connect(durable_token).await?;
    let mut session_stream = connect(session_token).await?;

    tokio::task::yield_now().await;

    let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::OK, "{body}");

    let mut durable_buf = String::new();
    let durable_event = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(pos) = durable_buf.find("\n\n") {
                let frame = durable_buf[..pos].to_string();
                durable_buf.drain(..pos + 2);
                let mut ev_name = String::new();
                let mut data = String::new();
                for line in frame.lines() {
                    let line = line.trim_end_matches('\r');
                    if let Some(ev) = line.strip_prefix("event:") {
                        ev_name = ev.trim().to_string();
                    } else if let Some(d) = line.strip_prefix("data:") {
                        data.push_str(d.trim_start());
                    }
                }
                if ev_name == "group.updated" {
                    let val: serde_json::Value = serde_json::from_str(&data)?;
                    return Ok::<_, anyhow::Error>(val);
                }
                continue;
            }
            let Some(Ok(chunk)) = durable_stream.next().await else {
                anyhow::bail!("durable SSE stream ended before group.updated");
            };
            durable_buf.push_str(&String::from_utf8_lossy(&chunk).replace('\r', ""));
        }
    })
    .await
    .expect("timed out waiting for durable group.updated")?;

    let payload = durable_event.get("data").unwrap_or(&durable_event);
    assert_eq!(payload["group_id"], gid);
    assert_eq!(payload["kind"], "forgotten");
    assert_eq!(payload["forgotten"], true);
    assert_eq!(payload["local_only"], true);
    assert_eq!(payload["state_revision"], expected_rev);

    let session_got = tokio::time::timeout(Duration::from_millis(200), session_stream.next()).await;
    if let Ok(Some(Ok(chunk))) = session_got {
        let text = String::from_utf8_lossy(&chunk);
        assert!(
            !text.contains("\"forgotten\""),
            "session SSE stream must not receive group.updated forgotten: {text}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn restart_and_rejoin_keep_store_files_block_restore_while_unknown_and_reopen_after_rejoin(
) -> Result<()> {
    let (state, _dir) = networked_test_state("issue2935-restart-rejoin").await?;
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let gid = "da".repeat(32);
    let mut info = make_foreign_group(
        &foreign,
        &gid,
        &gid,
        "Store Space",
        x0x::groups::GroupPolicyPreset::PrivateSecure,
        x0x::mls::SecureGroupPlane::Gss,
    );
    info.shared_secret = Some(vec![0x77; 32]);
    info.secret_epoch = 1;
    install_and_save(&state, &gid, info.clone()).await?;

    let (_, kv_topic) = x0x::kv::encrypted::group_store_identity(&gid, "vault");
    let kv_handle = state.agent.create_kv_store("vault", &kv_topic).await?;
    state
        .kv_stores
        .write()
        .await
        .insert(kv_topic.clone(), kv_handle);

    let mut extra = serde_json::Map::new();
    extra.insert("stable_group_id".to_string(), serde_json::json!(gid));
    extra.insert(
        "expected_owner".to_string(),
        serde_json::json!(hex::encode(foreign.agent_id().as_bytes())),
    );
    extra.insert("policy".to_string(), serde_json::json!("encrypted"));
    extra.insert("secure_plane".to_string(), serde_json::json!("gss"));
    let store_entry = crate::server::crdt_subscriptions::CrdtSubscriptionEntry {
        kind: crate::server::crdt_subscriptions::KIND_KV_STORE.to_string(),
        id: kv_topic.clone(),
        name: "vault".to_string(),
        topic: kv_topic.clone(),
        role: crate::server::crdt_subscriptions::ROLE_CREATED.to_string(),
        extra,
    };
    state
        .crdt_subscriptions
        .write()
        .await
        .entries
        .push(store_entry.clone());

    let task_topic = format!("x0x.group.{gid}.symphony.board");
    let task_binding =
        crate::server::routes::tasks::group_task_list_binding(&state, &task_topic).await;
    let task_protector = task_binding
        .delta_protector
        .expect("group-scoped task list must carry GroupTaskDeltaProtector");
    let foreign_signing = x0x::kv::AuthorSigning::from_keypair(&foreign)?;
    let peer_sealed_delta = x0x::crdt::sealed::seal_gss_task_payload(
        &info,
        &foreign_signing,
        x0x::kv::KvMutationKind::Delta,
        &task_topic,
        b"peer-task-delta",
    )?;

    let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["forgotten"], true);

    // Live handle is retired, manifest row remains, and restart restore rejects unknown group.
    assert!(!state.kv_stores.read().await.contains_key(&kv_topic));
    assert_eq!(state.crdt_subscriptions.read().await.entries.len(), 1);
    let reloaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(reloaded.is_empty());
    let restore_err = crate::server::routes::stores::restore_bound_gss_store(&state, &store_entry)
        .await
        .expect_err("restore_bound_gss_store must fail while group is forgotten");
    assert_eq!(restore_err.0, StatusCode::NOT_FOUND);

    // Retained group-scoped task list protector fails closed while the group is unknown:
    // it neither seals (publishes), opens (merges), nor admits plaintext.
    assert!(
        task_protector
            .seal(x0x::kv::KvMutationKind::Delta, b"local-task-delta")
            .await
            .is_err(),
        "GroupTaskDeltaProtector must not publish while group is unknown"
    );
    assert!(
        task_protector.open(&peer_sealed_delta).await.is_err(),
        "GroupTaskDeltaProtector must not merge while group is unknown"
    );
    assert!(
        !task_protector.admits_plaintext().await,
        "GroupTaskDeltaProtector must not admit plaintext while group is unknown"
    );

    // Fresh rejoin seats the agent Active and allows reopening the retained store and task list.
    let mut rejoined = info;
    rejoined.add_member(
        local_hex(&state),
        x0x::groups::GroupRole::Member,
        Some(hex::encode(foreign.agent_id().as_bytes())),
        None,
    );
    rejoined.seal_commit(&foreign, 1_700_000_050_000)?;
    install_and_save(&state, &gid, rejoined).await?;
    let restored = crate::server::routes::stores::restore_bound_gss_store(&state, &store_entry)
        .await
        .expect("restore_bound_gss_store succeeds once rejoined");
    assert!(restored);
    assert!(state.kv_stores.read().await.contains_key(&kv_topic));
    assert!(
        task_protector
            .seal(x0x::kv::KvMutationKind::Delta, b"local-task-delta")
            .await
            .is_ok(),
        "GroupTaskDeltaProtector resumes sealing after rejoin"
    );
    assert!(
        task_protector.open(&peer_sealed_delta).await.is_ok(),
        "GroupTaskDeltaProtector resumes opening after rejoin"
    );
    Ok(())
}

#[tokio::test]
async fn race_with_inflight_apply_seating_member_active_transitions_to_leave_arm() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let gid = "db".repeat(32);
    let info = make_foreign_group(
        &foreign,
        &gid,
        &gid,
        "InflightSeat",
        x0x::groups::GroupPolicyPreset::PublicOpen,
        x0x::mls::SecureGroupPlane::Gss,
    );
    install_and_save(&state, &gid, info).await?;

    let lock = group_membership_lock(&state, &gid).await;
    let guard = lock.lock().await;

    let state_bg = Arc::clone(&state);
    let gid_bg = gid.clone();
    let delete_task =
        tokio::spawn(async move { call_delete(&state_bg, durable_actor(), &gid_bg).await });
    tokio::task::yield_now().await;
    assert!(
        !delete_task.is_finished(),
        "forget waits for in-flight apply"
    );

    {
        let mut groups = state.named_groups.write().await;
        let g = groups.get_mut(&gid).unwrap();
        g.add_member(
            local_hex(&state),
            x0x::groups::GroupRole::Member,
            Some(hex::encode(foreign.agent_id().as_bytes())),
            None,
        );
        g.seal_commit(&foreign, 1_700_000_060_000)?;
    }
    drop(guard);

    let (st, body) = tokio::time::timeout(Duration::from_secs(5), delete_task)
        .await
        .expect("no deadlock")??;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["left"], "InflightSeat");
    assert!(
        body.get("forgotten").is_none(),
        "once in-flight apply seated us Active, DELETE must take the active Leave arm: {body}"
    );
    shutdown_test_state(&state).await;
    Ok(())
}

#[tokio::test]
async fn forget_with_live_treekem_store_completes_without_drain_deadlock() -> Result<()> {
    let (state, _dir) = networked_test_state("issue2935-treekem-store").await?;
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let gid = "dc".repeat(32);
    let gid_bytes = hex::decode(&gid)?;
    let local_id = state.agent.agent_id();
    let local_seed = agent_treekem_seed(state.agent.as_ref(), &gid_bytes);

    let mut owner_tk =
        x0x::mls::TreeKemMlsGroup::create(gid_bytes.clone(), foreign.agent_id(), &[0xdc; 32])?;
    let local_prepared = x0x::mls::TreeKemMlsGroup::prepare_member(local_id, &local_seed)?;
    let add = owner_tk.add_member(local_id, local_prepared.key_package_bytes())?;
    let local_tk = x0x::mls::TreeKemMlsGroup::join_from_welcome(local_prepared, &add.welcome)?;
    let tk_epoch = local_tk.epoch();

    let mut info = make_foreign_group(
        &foreign,
        &gid,
        &gid,
        "Live TreeKEM Store",
        x0x::groups::GroupPolicyPreset::PrivateSecure,
        x0x::mls::SecureGroupPlane::TreeKem,
    );
    info.shared_secret = None;
    info.secret_epoch = tk_epoch;
    info.security_binding = Some(format!("treekem:epoch={tk_epoch}"));
    info.add_member(
        local_hex(&state),
        x0x::groups::GroupRole::Member,
        Some(hex::encode(foreign.agent_id().as_bytes())),
        None,
    );
    info.seal_commit(&foreign, 1_700_000_070_000)?;
    install_and_save(&state, &gid, info).await?;
    state
        .treekem_groups
        .write()
        .await
        .insert(gid.clone(), Arc::new(tokio::sync::Mutex::new(local_tk)));

    // Open a real live TreeKEM KV store backed by TreeKemGroupStoreProtector.
    let create_req: crate::server::routes::stores::CreateGroupStoreRequest =
        serde_json::from_value(serde_json::json!({ "name": "tkvault" }))?;
    let (create_status, create_body) = crate::server::routes::stores::create_group_kv_store(
        State(Arc::clone(&state)),
        Path(gid.clone()),
        durable_actor(),
        Json(create_req),
    )
    .await;
    assert_eq!(create_status, StatusCode::CREATED, "{create_body:?}");
    let topic = create_body.0["topic"]
        .as_str()
        .expect("TreeKEM store topic")
        .to_string();
    let retained_handle = state
        .kv_stores
        .read()
        .await
        .get(&topic)
        .cloned()
        .expect("live TreeKEM store registered");

    {
        let mut groups = state.named_groups.write().await;
        let g = groups.get_mut(&gid).unwrap();
        g.members_v2.get_mut(&local_hex(&state)).unwrap().state =
            x0x::groups::GroupMemberState::Removed;
        g.seal_commit(&foreign, 1_700_000_071_000)?;
    }
    assert_eq!(
        save_named_groups_checked(&state).await?,
        AtomicWriteOutcome::Durable
    );

    let (st, body) = tokio::time::timeout(
        Duration::from_secs(5),
        call_delete(&state, durable_actor(), &gid),
    )
    .await
    .expect("forget with live TreeKEM store must not drain-deadlock")?;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["forgotten"], true);
    assert!(!state.named_groups.read().await.contains_key(&gid));
    assert!(!state.kv_stores.read().await.contains_key(&topic));
    assert!(!state.treekem_groups.read().await.contains_key(&gid));

    // A retained handle clone must fail closed after retirement.
    let write_err = retained_handle
        .put_with_delta("k".to_string(), b"v".to_vec(), "text/plain".to_string())
        .await
        .expect_err("retired TreeKEM store handle must fail closed on write");
    assert!(
        matches!(write_err, x0x::error::IdentityError::Unauthorized(_)),
        "expected Unauthorized on retired handle, got {write_err:?}"
    );
    Ok(())
}

#[tokio::test]
async fn forget_versus_rejoin_under_another_alias_race() -> Result<()> {
    // 1. Deterministic hook race: while forget locks `alias_a`, a concurrent rejoin
    //    installs an Active seat under sibling `alias_b` sharing `stable`. Forget
    //    retries, locks both aliases, sees the Active sibling, and refuses 403.
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let foreign = x0x::identity::AgentKeypair::generate()?;
        let stable = "dd".repeat(32);
        let alias_a = "de".repeat(32);
        let alias_b = "df".repeat(32);

        let mut removed_a = make_foreign_group(
            &foreign,
            &alias_a,
            &stable,
            "RejoinAliasRace",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        let mut m = x0x::groups::GroupMember::new_member(local_hex(&state), None, None, 100);
        m.state = x0x::groups::GroupMemberState::Removed;
        removed_a.members_v2.insert(local_hex(&state), m);
        removed_a.seal_commit(&foreign, 1_700_000_080_000)?;
        install_and_save(&state, &alias_a, removed_a).await?;

        let mut active_b = make_foreign_group(
            &foreign,
            &alias_b,
            &stable,
            "RejoinAliasRace",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        active_b.add_member(
            local_hex(&state),
            x0x::groups::GroupRole::Member,
            Some(hex::encode(foreign.agent_id().as_bytes())),
            None,
        );
        active_b.seal_commit(&foreign, 1_700_000_081_000)?;

        let alias_b_clone = alias_b.clone();
        let _hook = set_forget_alias_lock_hook(
            &state,
            Arc::new(move |st, _route_id, attempt| {
                if attempt == 0 {
                    if let Ok(mut groups) = st.named_groups.try_write() {
                        groups.insert(alias_b_clone.clone(), active_b.clone());
                    }
                }
            }),
        );

        let (st, body) = call_delete(&state, durable_actor(), &alias_a).await?;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["reason"], "active_seat_under_alias");
        assert!(state.named_groups.read().await.contains_key(&alias_a));
        assert!(state.named_groups.read().await.contains_key(&alias_b));
        for lock in state.group_membership_locks.read().await.values() {
            assert!(
                lock.try_lock().is_ok(),
                "no membership lock may stay held after active-sibling refusal"
            );
        }
    }

    // 2. Concurrent task race: forget on `alias_a` runs concurrently with
    //    `join_group_via_invite` targeting the Space's canonical group_id/stable_id
    //    under a timeout — must not deadlock or leave locks held.
    {
        let (auth_state, _dir1) = secure_endpoint_test_state().await?;
        let (member_state, _dir2) = secure_endpoint_test_state().await?;
        let created = create_named_group(
            State(Arc::clone(&auth_state)),
            Json(CreateGroupRequest {
                name: "ConcurrentRejoin".to_string(),
                description: String::new(),
                display_name: None,
                preset: Some("private_secure".to_string()),
                policy: None,
                tags: Vec::new(),
            }),
        )
        .await
        .into_response();
        let (status, body) = response_json(created).await?;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let auth_gid = body["group_id"].as_str().expect("group_id").to_string();
        let auth_info = auth_state.named_groups.read().await[&auth_gid].clone();
        let alias_a = "e0".repeat(32);
        install_and_save(&member_state, &alias_a, auth_info).await?;

        let link = mint_invite(&auth_state, &auth_gid, Some(local_hex(&member_state))).await?;
        let s_del = Arc::clone(&member_state);
        let s_join = Arc::clone(&member_state);
        let alias_del = alias_a.clone();
        let (del_res, join_resp) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                call_delete(&s_del, durable_actor(), &alias_del),
                join_group_via_invite(
                    State(s_join),
                    Json(JoinGroupRequest {
                        invite: link,
                        display_name: None,
                        mode: None,
                        expected_owner_user_id: None,
                    }),
                )
            )
        })
        .await
        .expect("concurrent forget and rejoin under another alias must not deadlock");
        let (del_st, _) = del_res?;
        let (join_st, _) = response_json(join_resp.into_response()).await?;
        assert!(
            matches!(
                del_st,
                StatusCode::OK
                    | StatusCode::NOT_FOUND
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::FORBIDDEN
            ),
            "unexpected delete status: {del_st}"
        );
        assert!(
            matches!(
                join_st,
                StatusCode::OK | StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE
            ),
            "unexpected join status: {join_st}"
        );
        for lock in member_state.group_membership_locks.read().await.values() {
            assert!(
                lock.try_lock().is_ok(),
                "no membership lock may stay held after concurrent forget vs rejoin"
            );
        }
        shutdown_test_state(&member_state).await;
        shutdown_test_state(&auth_state).await;
    }
    Ok(())
}
