#![cfg(test)]

use super::super::group_recovery;
use super::super::left_group_sweep::LEFT_GROUP_GRACE;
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
    let _ = LEFT_GROUP_GRACE;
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

    // Prepared, Staging, Swapping -> 409 reseat_in_progress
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

#[tokio::test]
async fn pre_commit_and_post_commit_faults_and_replaced_not_durable_no_deadlock() -> Result<()> {
    let foreign = x0x::identity::AgentKeypair::generate()?;

    // 1. Pre-commit PreAbsenceFsync -> 503, live state untouched, retry succeeds
    {
        let (state, _dir) = networked_test_state("issue2935-precommit").await?;
        let gid = "71".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "PreCommit Fsync",
            x0x::groups::GroupPolicyPreset::PrivateSecure,
            x0x::mls::SecureGroupPlane::TreeKem,
        );
        install_and_save(&state, &gid, info).await?;
        let kv_topic = format!("x0x/group/{gid}/kv/data");
        let kv = state.agent.create_kv_store("data", &kv_topic).await?;
        state.kv_stores.write().await.insert(kv_topic.clone(), kv);

        {
            let _fault = set_delete_fault(Some(DeleteFault::PreAbsenceFsync));
            let (st, _) = call_delete(&state, durable_actor(), &gid).await?;
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        }
        assert!(state.named_groups.read().await.contains_key(&gid));
        assert!(state.kv_stores.read().await.contains_key(&kv_topic));

        let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["forgotten"], true);
        assert!(!state.kv_stores.read().await.contains_key(&kv_topic));
    }

    // 2. Pre-commit SaveFault::NotReplaced -> 503, retry succeeds
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "72".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "PreCommit Save",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &gid, info).await?;
        {
            let _fault = set_save_fault(&state, SaveFault::NotReplaced);
            let (st, _) = call_delete(&state, durable_actor(), &gid).await?;
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        }
        assert!(state.named_groups.read().await.contains_key(&gid));
        let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["forgotten"], true);
    }

    // 3. Post-commit SnapshotCleanup -> 200 with cleanup_incomplete=["treekem_snapshot"], state gone
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "73".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "SnapFail",
            x0x::groups::GroupPolicyPreset::PrivateSecure,
            x0x::mls::SecureGroupPlane::TreeKem,
        );
        install_and_save(&state, &gid, info).await?;
        let _fault = set_delete_fault(Some(DeleteFault::SnapshotCleanup));
        let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["forgotten"], true);
        assert_eq!(
            body["cleanup_incomplete"],
            serde_json::json!(["treekem_snapshot"])
        );
        assert!(!state.named_groups.read().await.contains_key(&gid));
    }

    // 4. ReplacedNotDurable with confirmation succeeding (under timeout -> no self-deadlock)
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "74".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "RND Confirm Ok",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &gid, info).await?;
        let _fault = set_save_fault(&state, SaveFault::ReplacedNotDurableAfterWrite);
        let (st, body) = tokio::time::timeout(
            Duration::from_secs(5),
            call_delete(&state, durable_actor(), &gid),
        )
        .await
        .expect("must not self-deadlock on ReplacedNotDurable confirmation")?;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["forgotten"], true);
        assert!(
            body.get("cleanup_incomplete").is_none(),
            "confirmed durability must not report roster_durability: {body}"
        );
        assert!(!state.named_groups.read().await.contains_key(&gid));
    }

    // 5. ReplacedNotDurable with confirmation failing (under timeout -> no self-deadlock)
    {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let gid = "75".repeat(32);
        let info = make_foreign_group(
            &foreign,
            &gid,
            &gid,
            "RND Confirm Fail",
            x0x::groups::GroupPolicyPreset::PublicOpen,
            x0x::mls::SecureGroupPlane::Gss,
        );
        install_and_save(&state, &gid, info).await?;
        let _fault = set_save_fault(&state, SaveFault::ReplacedNotDurableAfterWriteThenError);
        let (st, body) = tokio::time::timeout(
            Duration::from_secs(5),
            call_delete(&state, durable_actor(), &gid),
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
        assert!(!state.named_groups.read().await.contains_key(&gid));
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

    // 2. Late record_conflict (normal and forced NotDurable) and late arm_in_place create no sidecar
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
        let (st, _) = call_delete(&state, durable_actor(), &gid).await?;
        assert_eq!(st, StatusCode::OK);

        group_recovery::call_record_conflict_for_test(&state, &gid, &info, conflict_ata.clone())
            .await;
        assert!(!group_recovery::sidecar_path_for_test(&state, &gid).exists());
        assert!(!group_recovery::has_sidecar_in_memory_for_test(&state, &gid).await);

        // Force NotDurable fallback by making sidecar dir unwritable / uncommitted trial
        tokio::fs::write(
            state
                .data_dir
                .join(crate::upgrade::journal::JOURNAL_FILE_NAME),
            b"{invalid",
        )
        .await?;
        group_recovery::call_record_conflict_for_test(&state, &gid, &info, conflict_ata).await;
        assert!(!group_recovery::sidecar_path_for_test(&state, &gid).exists());
        assert!(!group_recovery::has_sidecar_in_memory_for_test(&state, &gid).await);

        let armed =
            group_recovery::call_arm_in_place_for_test(&state, &gid, &info, active_ata).await;
        assert!(!armed);
        assert!(!group_recovery::sidecar_path_for_test(&state, &gid).exists());
        assert!(!group_recovery::has_sidecar_in_memory_for_test(&state, &gid).await);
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
    let (state, _dir) = secure_endpoint_test_state().await?;
    let foreign = x0x::identity::AgentKeypair::generate()?;
    let gid = "a1".repeat(32);
    let mut info = make_foreign_group(
        &foreign,
        &gid,
        &gid,
        "Forked Space",
        x0x::groups::GroupPolicyPreset::PublicOpen,
        x0x::mls::SecureGroupPlane::Gss,
    );
    info.fork_quarantine = Some(x0x::groups::ForkQuarantine {
        revision: info.state_revision,
        state_hash: info.state_hash.clone(),
        committed_by: hex::encode(foreign.agent_id().as_bytes()),
        observed_at_ms: 1_700_000_005_000,
        snapshot: x0x::groups::ForkSnapshot {
            terminal_commit: info.terminal_commit_header(),
            conflicting_commit: info.terminal_commit_header(),
            classification: None,
        },
        no_anchor: false,
    });
    install_and_save(&state, &gid, info).await?;

    let (st, body) = call_delete(&state, session_actor(), &gid).await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["reason"], "durable_token_required");

    let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["forgotten"], true);

    // Rejoin from authority's current roster has no fork-quarantine marker.
    let mut rejoined = make_foreign_group(
        &foreign,
        &gid,
        &gid,
        "Forked Space",
        x0x::groups::GroupPolicyPreset::PublicOpen,
        x0x::mls::SecureGroupPlane::Gss,
    );
    rejoined.add_member(
        local_hex(&state),
        x0x::groups::GroupRole::Member,
        Some(hex::encode(foreign.agent_id().as_bytes())),
        None,
    );
    rejoined.seal_commit(&foreign, 1_700_000_006_000)?;
    install_and_save(&state, &gid, rejoined).await?;
    assert!(!state.named_groups.read().await[&gid].is_fork_quarantined());
    Ok(())
}

#[tokio::test]
async fn banned_space_stops_listeners_authority_still_refuses_and_post_unban_rejoin_succeeds(
) -> Result<()> {
    let (member_state, _dir1) = secure_endpoint_test_state().await?;
    let (auth_state, _dir2) = secure_endpoint_test_state().await?;
    let member_hex = local_hex(&member_state);
    let auth_kp = auth_state.agent.identity().agent_keypair();
    let gid = "b1".repeat(32);

    let mut auth_info = x0x::groups::GroupInfo::with_policy(
        "Banned Space".to_string(),
        String::new(),
        auth_kp.agent_id(),
        gid.clone(),
        x0x::groups::GroupPolicyPreset::PublicRequestSecure.to_policy(),
    );
    auth_info.add_member(
        member_hex.clone(),
        x0x::groups::GroupRole::Member,
        None,
        None,
    );
    auth_info.ban_member(&member_hex, Some(local_hex(&auth_state)));
    auth_info.seal_commit(auth_kp, 1_700_000_010_000)?;

    install_and_save(&auth_state, &gid, auth_info.clone()).await?;
    install_and_save(&member_state, &gid, auth_info.clone()).await?;

    // Register a metadata listener and public-message task to verify both stop on forget.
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

    // Authority still holds the ban and refuses the member.
    assert!(auth_state.named_groups.read().await[&gid].is_banned(&member_hex));

    // After authority unbans, a fresh admission seats the member again.
    {
        let mut groups = auth_state.named_groups.write().await;
        let g = groups.get_mut(&gid).unwrap();
        g.unban_member(&member_hex);
        g.add_member(
            member_hex.clone(),
            x0x::groups::GroupRole::Member,
            None,
            None,
        );
        g.seal_commit(auth_kp, 1_700_000_011_000)?;
    }
    let updated = auth_state.named_groups.read().await[&gid].clone();
    assert!(updated.has_active_member(&member_hex));
    install_and_save(&member_state, &gid, updated).await?;
    assert!(member_state.named_groups.read().await[&gid].has_active_member(&member_hex));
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
    let gid = "d1".repeat(32);
    let info = make_foreign_group(
        &foreign,
        &gid,
        &gid,
        "NoResurrect",
        x0x::groups::GroupPolicyPreset::PublicOpen,
        x0x::mls::SecureGroupPlane::Gss,
    );
    install_and_save(&state, &gid, info.clone()).await?;
    let (st, _) = call_delete(&state, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::OK);

    // 1. Metadata event (JoinRequestApproved) declined as unknown group
    let approve_ev = NamedGroupMetadataEvent::JoinRequestApproved {
        group_id: gid.clone(),
        request_id: "req-1".to_string(),
        revision: info.roster_revision + 1,
        actor: hex::encode(foreign.agent_id().as_bytes()),
        requester_agent_id: local_hex(&state),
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

    // 2. Catch-up response rejected for unknown group
    let catchup = TreeKemCatchupResponse {
        message_type: "treekem_catchup_response".to_string(),
        group_id: gid.clone(),
        events: Vec::new(),
        truncated: false,
        responder_state_hash: None,
        responder_state_revision: None,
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

    // 3. Bootstrap exception: non-member snapshot does NOT install; Active seat from trusted contact DOES install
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

    // Wait a turn so both broadcast subscribers are registered.
    tokio::task::yield_now().await;

    let (st, body) = call_delete(&state, durable_actor(), &gid).await?;
    assert_eq!(st, StatusCode::OK, "{body}");

    // Read the forgotten event from the durable SSE stream.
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

    // Session SSE stream must NOT receive the forgotten event.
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

    // Fresh rejoin seats the agent Active and allows reopening the retained store.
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

    // Hold lock(stable_id) to simulate an in-flight apply that seats us Active.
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

    // In-flight apply seats the local agent as an active Member before releasing lock.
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
    Ok(())
}
