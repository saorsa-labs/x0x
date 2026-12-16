//! #2580: out-of-order state-only commits (`GroupMetadataUpdated`,
//! `MemberRoleUpdated`, `MemberUnbanned`, `JoinRequestRejected`) must queue in
//! `treekem_pending_events` and request TreeKEM catch-up just like membership
//! commits, while rejecting unauthorized or unauthenticated senders without
//! queue growth or catch-up requests. Inert: no daemon, no network.

use super::*;
use x0x::groups::{GroupInfo, GroupPolicy, GroupRole, GroupStateCommit};
use x0x::identity::{AgentKeypair, MachineId};

async fn install_treekem_group_with_tree(
    state: &Arc<AppState>,
    info: GroupInfo,
) -> anyhow::Result<String> {
    let key = info.mls_group_id.clone();
    state.named_groups.write().await.insert(key.clone(), info);
    anyhow::ensure!(
        matches!(
            save_named_groups_checked(state).await?,
            AtomicWriteOutcome::Durable
        ),
        "group persisted durably"
    );
    let group_bytes = hex::decode(&key)?;
    let seed = agent_treekem_seed(&state.agent, &group_bytes);
    let tree = x0x::mls::TreeKemMlsGroup::create(group_bytes, state.agent.agent_id(), &seed)?;
    state
        .treekem_groups
        .write()
        .await
        .insert(key.clone(), Arc::new(tokio::sync::Mutex::new(tree)));
    Ok(key)
}

async fn make_base_treekem_group(
    authority: &Arc<AppState>,
    members: &[(&str, GroupRole)],
) -> anyhow::Result<GroupInfo> {
    let owner = authority.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let mut info = GroupInfo::with_policy(
        "base-group".to_string(),
        String::new(),
        owner.agent_id(),
        "2580".repeat(16),
        GroupPolicy::default(),
    );
    info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    info.secret_epoch = 1;
    info.security_binding = Some("treekem:epoch=1".to_string());
    for (member_hex, role) in members {
        info.add_member(
            (*member_hex).to_string(),
            *role,
            Some(owner_hex.clone()),
            None,
        );
    }
    info.seal_commit(owner, 1_000)?;
    Ok(info)
}

async fn apply_rename_on_authority(
    authority: &Arc<AppState>,
    key: &str,
    new_name: &str,
) -> anyhow::Result<NamedGroupMetadataEvent> {
    authority
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .expect("publish_bytes")
        .clear();
    let response = update_named_group(
        State(Arc::clone(authority)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(key.to_string()),
        Json(UpdateGroupRequest {
            name: Some(new_name.to_string()),
            description: None,
        }),
    )
    .await
    .into_response();
    anyhow::ensure!(response.status() == StatusCode::OK, "authority rename ok");
    let (_, bytes) = authority
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .expect("publish_bytes")
        .pop()
        .ok_or_else(|| anyhow::anyhow!("missing published rename bytes"))?;
    let event: NamedGroupMetadataEvent = serde_json::from_slice(&bytes)?;
    Ok(event)
}

async fn serve_one_catchup_page(
    authority: &Arc<AppState>,
    member: &Arc<AppState>,
    key: &str,
) -> anyhow::Result<TreeKemCatchupResponse> {
    let member_head = member
        .named_groups
        .read()
        .await
        .get(key)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("member group missing"))?;
    let member_hex = hex::encode(member.agent.agent_id().as_bytes());
    let from_epoch = treekem_catchup_cursor_epoch(
        member,
        &[key.to_string()],
        (
            member_head.secret_epoch,
            member_head.security_binding.clone(),
        ),
    )
    .await;
    let request = TreeKemCatchupRequest {
        message_type: "treekem_catchup_request".to_string(),
        group_id: key.to_string(),
        requester_agent_id: member_hex,
        from_revision: member_head.state_revision,
        from_treekem_epoch: from_epoch,
        current_state_hash: member_head.state_hash,
        missing_prev_state_hash: None,
        target_member_id: None,
        limit: TREEKEM_CATCHUP_RESPONSE_EVENT_CAP,
    };
    authority
        .named_group_test_recorders
        .catchup_responses
        .lock()
        .expect("catchup_responses")
        .clear();
    handle_treekem_catchup_request(
        authority,
        &member.agent.agent_id(),
        &MachineId([0x25; 32]),
        true,
        request,
    )
    .await;
    let payload = authority
        .named_group_test_recorders
        .catchup_responses
        .lock()
        .expect("catchup_responses")
        .pop()
        .ok_or_else(|| anyhow::anyhow!("authority did not emit catch-up response"))?;
    let page: TreeKemCatchupResponse = serde_json::from_slice(&payload)?;
    handle_treekem_catchup_response(
        member,
        &authority.agent.agent_id(),
        &MachineId([0x26; 32]),
        true,
        page.clone(),
    )
    .await;
    Ok(page)
}

#[tokio::test]
async fn out_of_order_rename_queues_triggers_catchup_and_converges_without_membership_event(
) -> anyhow::Result<()> {
    let (authority, _auth_dir) = secure_endpoint_test_state().await?;
    let (member, _mem_dir) = secure_endpoint_test_state().await?;
    authority
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let authority_id = authority.agent.agent_id();
    let authority_hex = hex::encode(authority_id.as_bytes());
    let member_hex = hex::encode(member.agent.agent_id().as_bytes());

    let base = make_base_treekem_group(&authority, &[(&member_hex, GroupRole::Member)]).await?;
    let base_rev = base.state_revision;
    let key = install_treekem_group_with_tree(&authority, base.clone()).await?;
    install_treekem_group_with_tree(&member, base.clone()).await?;

    let _rename_1 = apply_rename_on_authority(&authority, &key, "rename-1").await?;
    let rename_2 = apply_rename_on_authority(&authority, &key, "rename-2").await?;

    // Deliver r+2 ahead of r+1 to member (no membership event anywhere).
    let applied =
        apply_named_group_metadata_event(&member, rename_2, authority_id, true, None).await;
    assert!(!applied.accepted, "r+2 cannot apply before r+1");

    {
        let pending = member.treekem_pending_events.read().await;
        let queued = pending.get(&key).map(VecDeque::len).unwrap_or(0);
        assert_eq!(
            queued, 1,
            "out-of-order state-only rename r+2 must queue in treekem_pending_events"
        );
    }
    {
        let throttle = member.treekem_catchup_throttle.read().await;
        let expected_key = format!("{key}:{authority_hex}:{base_rev}:1");
        assert!(
            throttle.contains_key(&expected_key),
            "out-of-order state-only rename must request catch-up from authority ({expected_key}); got {:?}",
            throttle.keys().collect::<Vec<_>>()
        );
    }

    // Catch-up serves r+1 from authority's log; replay applies queued r+2.
    let page = serve_one_catchup_page(&authority, &member, &key).await?;
    assert_eq!(page.events.len(), 1, "catch-up page serves r+1 rename");
    assert!(
        matches!(
            &page.events[0],
            NamedGroupMetadataEvent::GroupMetadataUpdated { name: Some(n), .. } if n == "rename-1"
        ),
        "expected rename-1 on catch-up page, got {:?}",
        page.events[0]
    );

    let authority_head = authority
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("authority group");
    let member_head = member
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("member group");
    assert_eq!(member_head.state_revision, base_rev + 2);
    assert_eq!(member_head.state_revision, authority_head.state_revision);
    assert_eq!(member_head.state_hash, authority_head.state_hash);
    assert_eq!(member_head.name, "rename-2");
    assert!(
        member
            .treekem_pending_events
            .read()
            .await
            .get(&key)
            .is_none_or(VecDeque::is_empty),
        "pending queue drains after catch-up replay"
    );
    Ok(())
}

#[tokio::test]
async fn multi_link_state_only_gap_retains_queued_commit_across_catchup_pages() -> anyhow::Result<()>
{
    let (authority, _auth_dir) = secure_endpoint_test_state().await?;
    let (member, _mem_dir) = secure_endpoint_test_state().await?;
    authority
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let authority_id = authority.agent.agent_id();
    let member_hex = hex::encode(member.agent.agent_id().as_bytes());

    let base = make_base_treekem_group(&authority, &[(&member_hex, GroupRole::Member)]).await?;
    let base_rev = base.state_revision;
    let key = install_treekem_group_with_tree(&authority, base.clone()).await?;
    install_treekem_group_with_tree(&member, base.clone()).await?;

    let _rename_1 = apply_rename_on_authority(&authority, &key, "step-1").await?;
    let _rename_2 = apply_rename_on_authority(&authority, &key, "step-2").await?;
    let rename_3 = apply_rename_on_authority(&authority, &key, "step-3").await?;

    // Deliver r+3 while r+1 and r+2 are both missing.
    let applied =
        apply_named_group_metadata_event(&member, rename_3, authority_id, true, None).await;
    assert!(!applied.accepted);
    assert_eq!(
        member
            .treekem_pending_events
            .read()
            .await
            .get(&key)
            .map(VecDeque::len),
        Some(1)
    );

    // Page 1 serves r+1; r+3 must stay queued because r+2 is still missing.
    let page1 = serve_one_catchup_page(&authority, &member, &key).await?;
    assert!(page1.truncated);
    assert_eq!(
        member
            .named_groups
            .read()
            .await
            .get(&key)
            .expect("member group")
            .state_revision,
        base_rev + 1
    );
    assert_eq!(
        member
            .treekem_pending_events
            .read()
            .await
            .get(&key)
            .map(VecDeque::len),
        Some(1),
        "queued r+3 state-only link must survive replay after page 1"
    );

    // Page 2 serves r+2; replay then advances member to r+3 and drains the queue.
    let _page2 = serve_one_catchup_page(&authority, &member, &key).await?;
    let authority_head = authority
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("authority group");
    let member_head = member
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("member group");
    assert_eq!(member_head.state_revision, base_rev + 3);
    assert_eq!(member_head.state_revision, authority_head.state_revision);
    assert_eq!(member_head.state_hash, authority_head.state_hash);
    assert_eq!(member_head.name, "step-3");
    assert!(member
        .treekem_pending_events
        .read()
        .await
        .get(&key)
        .is_none_or(VecDeque::is_empty));
    Ok(())
}

#[tokio::test]
async fn unauthorized_and_unauthenticated_out_of_order_state_only_events_never_queue_or_request_catchup(
) -> anyhow::Result<()> {
    let (authority, _auth_dir) = secure_endpoint_test_state().await?;
    let (member, _mem_dir) = secure_endpoint_test_state().await?;
    let non_admin = AgentKeypair::generate()?;
    let authority_id = authority.agent.agent_id();
    let authority_hex = hex::encode(authority_id.as_bytes());
    let member_hex = hex::encode(member.agent.agent_id().as_bytes());
    let non_admin_id = non_admin.agent_id();
    let non_admin_hex = hex::encode(non_admin_id.as_bytes());

    let base = make_base_treekem_group(
        &authority,
        &[
            (&member_hex, GroupRole::Member),
            (&non_admin_hex, GroupRole::Member),
        ],
    )
    .await?;
    let key = install_treekem_group_with_tree(&member, base.clone()).await?;

    let sign_future_commit = |signer: &AgentKeypair, rev: u64, prev: &str| {
        GroupStateCommit::sign(
            base.stable_group_id().to_string(),
            rev,
            Some(prev.to_string()),
            "future-roster".to_string(),
            "future-policy".to_string(),
            "future-meta".to_string(),
            base.security_binding.clone(),
            false,
            2_000 + rev,
            signer,
        )
        .expect("signed future commit")
    };

    let admin_commit = sign_future_commit(
        authority.agent.identity().agent_keypair(),
        base.state_revision + 2,
        "missing-predecessor",
    );
    let admin_rename = NamedGroupMetadataEvent::GroupMetadataUpdated {
        group_id: base.stable_group_id().to_string(),
        revision: base.roster_revision + 2,
        actor: authority_hex.clone(),
        name: Some("future-admin-rename".to_string()),
        description: None,
        commit: Some(admin_commit.clone()),
    };

    // 1. Non-admin active member signs a future rename.
    let non_admin_commit =
        sign_future_commit(&non_admin, base.state_revision + 2, "missing-predecessor");
    let non_admin_rename = NamedGroupMetadataEvent::GroupMetadataUpdated {
        group_id: base.stable_group_id().to_string(),
        revision: base.roster_revision + 2,
        actor: non_admin_hex.clone(),
        name: Some("non-admin-rename".to_string()),
        description: None,
        commit: Some(non_admin_commit.clone()),
    };
    let r =
        apply_named_group_metadata_event(&member, non_admin_rename, non_admin_id, true, None).await;
    assert!(!r.accepted);

    // 2. Unauthenticated admin event (`verified = false`).
    let r =
        apply_named_group_metadata_event(&member, admin_rename.clone(), authority_id, false, None)
            .await;
    assert!(!r.accepted);

    // 3. Spoofed sender (`actor` is admin, transport `sender` is non-admin).
    let r =
        apply_named_group_metadata_event(&member, admin_rename.clone(), non_admin_id, true, None)
            .await;
    assert!(!r.accepted);

    // 4. Tampered commit signature from admin.
    let mut bad_sig_rename = admin_rename.clone();
    if let NamedGroupMetadataEvent::GroupMetadataUpdated {
        commit: Some(ref mut commit),
        ..
    } = bad_sig_rename
    {
        commit.signature = "00".to_string();
    }
    let r =
        apply_named_group_metadata_event(&member, bad_sig_rename, authority_id, true, None).await;
    assert!(!r.accepted);

    // 5. Non-admin MemberRoleUpdated and MemberUnbanned.
    let non_admin_role = NamedGroupMetadataEvent::MemberRoleUpdated {
        group_id: base.stable_group_id().to_string(),
        revision: base.roster_revision + 2,
        actor: non_admin_hex.clone(),
        agent_id: member_hex.clone(),
        role: GroupRole::Admin,
        commit: Some(non_admin_commit.clone()),
        card_delegation: None,
    };
    let r =
        apply_named_group_metadata_event(&member, non_admin_role, non_admin_id, true, None).await;
    assert!(!r.accepted);

    let non_admin_unban = NamedGroupMetadataEvent::MemberUnbanned {
        group_id: base.stable_group_id().to_string(),
        revision: base.roster_revision + 2,
        actor: non_admin_hex.clone(),
        agent_id: member_hex.clone(),
        commit: Some(non_admin_commit),
    };
    let r =
        apply_named_group_metadata_event(&member, non_admin_unban, non_admin_id, true, None).await;
    assert!(!r.accepted);

    assert!(
        member
            .treekem_pending_events
            .read()
            .await
            .get(&key)
            .is_none_or(VecDeque::is_empty),
        "unauthorized/unauthenticated state-only events must not grow treekem_pending_events"
    );
    assert!(
        member.treekem_catchup_throttle.read().await.is_empty(),
        "unauthorized/unauthenticated state-only events must not trigger catch-up requests"
    );

    // 6. Queue cap check: > TREEKEM_PENDING_EVENTS_PER_GROUP_CAP valid admin renames remain bounded.
    let mut queue = VecDeque::new();
    for offset in 2..=(TREEKEM_PENDING_EVENTS_PER_GROUP_CAP as u64 + 10) {
        let rev = base.state_revision + offset;
        let commit = sign_future_commit(
            authority.agent.identity().agent_keypair(),
            rev,
            &format!("missing-{offset}"),
        );
        let event = NamedGroupMetadataEvent::GroupMetadataUpdated {
            group_id: base.stable_group_id().to_string(),
            revision: rev,
            actor: authority_hex.clone(),
            name: Some(format!("cap-rename-{offset}")),
            description: None,
            commit: Some(commit),
        };
        assert!(admit_treekem_pending_event(
            &key,
            &base,
            &mut queue,
            &event,
            authority_id,
            &member_hex,
        )
        .is_some());
    }
    assert_eq!(queue.len(), TREEKEM_PENDING_EVENTS_PER_GROUP_CAP);
    Ok(())
}

#[tokio::test]
async fn mixed_state_only_and_membership_pending_queue_sorts_by_commit_revision_and_converges_in_one_pass(
) -> anyhow::Result<()> {
    let (authority, _auth_dir) = secure_endpoint_test_state().await?;
    let (member, _mem_dir) = secure_endpoint_test_state().await?;
    authority
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let leaver = AgentKeypair::generate()?;
    let leaver_id = leaver.agent_id();
    let leaver_hex = hex::encode(leaver_id.as_bytes());
    let authority_id = authority.agent.agent_id();
    let member_hex = hex::encode(member.agent.agent_id().as_bytes());

    let mut base = make_base_treekem_group(
        &authority,
        &[
            (&member_hex, GroupRole::Member),
            (&leaver_hex, GroupRole::Member),
        ],
    )
    .await?;
    // Advance the state chain past the roster clock so M(k+2)'s roster clock
    // lags S(k+1)'s commit revision while still exceeding `member.roster_revision`.
    for ts in 1_001..=1_003 {
        base.seal_commit(authority.agent.identity().agent_keypair(), ts)?;
    }
    let base_rev = base.state_revision;
    let key = install_treekem_group_with_tree(&authority, base.clone()).await?;
    install_treekem_group_with_tree(&member, base.clone()).await?;

    // Missing link k (stays only in authority's catch-up log) and S(k+1).
    let _rename_1 = apply_rename_on_authority(&authority, &key, "rename-1").await?;
    let rename_2 = apply_rename_on_authority(&authority, &key, "rename-2").await?;

    // Build M(k+2): an active member self-leave whose roster clock lags S(k+1)'s commit revision.
    let mut after_leave = authority
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("authority group after rename-2");
    after_leave.roster_revision = after_leave.roster_revision.saturating_add(1);
    after_leave.remove_member(&leaver_hex, Some(leaver_hex.clone()));
    let leave_roster_rev = after_leave.roster_revision;
    let leave_commit = after_leave.seal_commit(&leaver, now_millis_u64().saturating_add(1))?;
    assert_eq!(leave_commit.revision, base_rev + 3);
    assert!(
        leave_roster_rev < base_rev + 2,
        "roster clock ({leave_roster_rev}) must lag state-only commit revision ({})",
        base_rev + 2
    );
    let leave_event = NamedGroupMetadataEvent::MemberRemoved {
        group_id: after_leave.stable_group_id().to_string(),
        revision: leave_roster_rev,
        actor: leaver_hex.clone(),
        agent_id: leaver_hex.clone(),
        secret_epoch: None,
        treekem_commit_b64: None,
        treekem_epoch: None,
        target_key_package_b64: None,
        commit: Some(leave_commit),
    };

    // Deliver both M(k+2) and S(k+1) out of order while k (rename-1) is missing.
    let applied_m =
        apply_named_group_metadata_event(&member, leave_event, leaver_id, true, None).await;
    assert!(!applied_m.accepted);
    let applied_s =
        apply_named_group_metadata_event(&member, rename_2, authority_id, true, None).await;
    assert!(!applied_s.accepted);

    let queued_commit_revs: Vec<u64> = {
        let pending = member.treekem_pending_events.read().await;
        pending
            .get(&key)
            .map(|queue| {
                queue
                    .iter()
                    .filter_map(|p| named_group_metadata_event_commit(&p.event).map(|c| c.revision))
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(
        queued_commit_revs.len(),
        2,
        "both S(k+1) and M(k+2) must queue"
    );

    // Serve only ONE catch-up page (k = rename-1); one replay pass must apply S(k+1) then M(k+2).
    let page = serve_one_catchup_page(&authority, &member, &key).await?;
    assert_eq!(
        page.events.len(),
        1,
        "single catch-up page serves only missing link k (rename-1)"
    );

    let member_head = member
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("member group");
    assert_eq!(
        member_head.state_revision,
        base_rev + 3,
        "single replay pass must apply S(k+1) then M(k+2) and converge to k+2; queued commit order was {queued_commit_revs:?}"
    );
    assert_eq!(
        queued_commit_revs,
        vec![base_rev + 2, base_rev + 3],
        "mixed pending queue must sort by state-chain commit revision"
    );
    assert_eq!(member_head.state_hash, after_leave.state_hash);
    assert_eq!(member_head.name, "rename-2");
    assert_eq!(member_head.roster_revision, leave_roster_rev);
    assert!(!member_head.has_active_member(&leaver_hex));
    assert!(
        member
            .treekem_pending_events
            .read()
            .await
            .get(&key)
            .is_none_or(VecDeque::is_empty),
        "pending queue drains after one catch-up replay pass"
    );
    Ok(())
}

fn sign_future_commit(
    base: &GroupInfo,
    signer: &AgentKeypair,
    rev: u64,
    prev: &str,
) -> anyhow::Result<GroupStateCommit> {
    let commit = GroupStateCommit::sign(
        base.stable_group_id().to_string(),
        rev,
        Some(prev.to_string()),
        "future-roster".to_string(),
        "future-policy".to_string(),
        "future-meta".to_string(),
        base.security_binding.clone(),
        false,
        2_000 + rev,
        signer,
    )?;
    commit.verify_structure()?;
    Ok(commit)
}

#[tokio::test]
async fn out_of_order_member_role_updated_to_owner_is_not_queued_or_caught_up() -> anyhow::Result<()>
{
    let (authority, _auth_dir) = secure_endpoint_test_state().await?;
    let (member, _mem_dir) = secure_endpoint_test_state().await?;
    let authority_id = authority.agent.agent_id();
    let authority_hex = hex::encode(authority_id.as_bytes());
    let member_hex = hex::encode(member.agent.agent_id().as_bytes());

    let base = make_base_treekem_group(&authority, &[(&member_hex, GroupRole::Member)]).await?;
    let key = install_treekem_group_with_tree(&member, base.clone()).await?;

    let commit = sign_future_commit(
        &base,
        authority.agent.identity().agent_keypair(),
        base.state_revision + 2,
        "missing-predecessor",
    )?;
    let event = NamedGroupMetadataEvent::MemberRoleUpdated {
        group_id: base.stable_group_id().to_string(),
        revision: base.roster_revision + 2,
        actor: authority_hex,
        agent_id: member_hex.clone(),
        role: GroupRole::Owner,
        commit: Some(commit),
        card_delegation: None,
    };

    let applied =
        apply_named_group_metadata_event(&member, event.clone(), authority_id, true, None).await;
    assert!(!applied.accepted);
    assert!(
        member.treekem_pending_events.read().await.is_empty(),
        "out-of-order MemberRoleUpdated to Owner must not queue in treekem_pending_events"
    );
    assert!(
        member.treekem_catchup_throttle.read().await.is_empty(),
        "out-of-order MemberRoleUpdated to Owner must not trigger catch-up"
    );

    let mut queue = VecDeque::new();
    assert!(admit_treekem_pending_event(
        &key,
        &base,
        &mut queue,
        &event,
        authority_id,
        &member_hex,
    )
    .is_none());
    assert!(queue.is_empty());
    Ok(())
}

#[tokio::test]
async fn out_of_order_join_request_rejected_with_mismatched_binding_is_not_queued_or_caught_up(
) -> anyhow::Result<()> {
    let (authority, _auth_dir) = secure_endpoint_test_state().await?;
    let (member, _mem_dir) = secure_endpoint_test_state().await?;
    let requester = AgentKeypair::generate()?;
    let authority_id = authority.agent.agent_id();
    let authority_hex = hex::encode(authority_id.as_bytes());
    let member_hex = hex::encode(member.agent.agent_id().as_bytes());
    let requester_hex = hex::encode(requester.agent_id().as_bytes());

    let base = make_base_treekem_group(&authority, &[(&member_hex, GroupRole::Member)]).await?;
    let key = install_treekem_group_with_tree(&member, base.clone()).await?;

    let authority_keypair = authority.agent.identity().agent_keypair();
    let commit = sign_future_commit(
        &base,
        authority_keypair,
        base.state_revision + 2,
        "missing-predecessor",
    )?;
    let binding = x0x::groups::state_commit::sign_join_request_reject(
        &commit,
        "req-original",
        &requester_hex,
        authority_keypair,
    )?;

    let wrong_request_id = NamedGroupMetadataEvent::JoinRequestRejected {
        group_id: base.stable_group_id().to_string(),
        request_id: "req-other".to_string(),
        actor: authority_hex.clone(),
        requester_agent_id: requester_hex,
        commit: Some(commit.clone()),
        request_binding: Some(binding.clone()),
    };
    let wrong_requester = NamedGroupMetadataEvent::JoinRequestRejected {
        group_id: base.stable_group_id().to_string(),
        request_id: "req-original".to_string(),
        actor: authority_hex,
        requester_agent_id: member_hex.clone(),
        commit: Some(commit),
        request_binding: Some(binding),
    };

    let applied_req = apply_named_group_metadata_event(
        &member,
        wrong_request_id.clone(),
        authority_id,
        true,
        None,
    )
    .await;
    assert!(!applied_req.accepted);
    let applied_requester = apply_named_group_metadata_event(
        &member,
        wrong_requester.clone(),
        authority_id,
        true,
        None,
    )
    .await;
    assert!(!applied_requester.accepted);

    {
        let pending = member.treekem_pending_events.read().await;
        assert!(
            pending.get(&key).is_none_or(VecDeque::is_empty)
                && pending.values().all(VecDeque::is_empty),
            "mismatched JoinRequestRejected binding must not queue in treekem_pending_events"
        );
    }
    assert!(
        member.treekem_catchup_throttle.read().await.is_empty(),
        "mismatched JoinRequestRejected binding must not trigger catch-up"
    );

    let mut queue = VecDeque::new();
    assert!(admit_treekem_pending_event(
        &key,
        &base,
        &mut queue,
        &wrong_request_id,
        authority_id,
        &member_hex,
    )
    .is_none());
    assert!(admit_treekem_pending_event(
        &key,
        &base,
        &mut queue,
        &wrong_requester,
        authority_id,
        &member_hex,
    )
    .is_none());
    assert!(queue.is_empty());
    Ok(())
}

#[tokio::test]
async fn out_of_order_policy_updated_is_not_queued_or_caught_up() -> anyhow::Result<()> {
    let (authority, _auth_dir) = secure_endpoint_test_state().await?;
    let (member, _mem_dir) = secure_endpoint_test_state().await?;
    let authority_id = authority.agent.agent_id();
    let authority_hex = hex::encode(authority_id.as_bytes());
    let member_hex = hex::encode(member.agent.agent_id().as_bytes());

    let base = make_base_treekem_group(&authority, &[(&member_hex, GroupRole::Member)]).await?;
    let key = install_treekem_group_with_tree(&member, base.clone()).await?;

    let commit = sign_future_commit(
        &base,
        authority.agent.identity().agent_keypair(),
        base.state_revision + 2,
        "missing-predecessor",
    )?;
    let event = NamedGroupMetadataEvent::PolicyUpdated {
        group_id: base.stable_group_id().to_string(),
        revision: base.roster_revision + 2,
        actor: authority_hex,
        policy: GroupPolicy::default(),
        commit: Some(commit),
    };

    let applied =
        apply_named_group_metadata_event(&member, event.clone(), authority_id, true, None).await;
    assert!(!applied.accepted);
    assert!(
        member.treekem_pending_events.read().await.is_empty(),
        "out-of-order PolicyUpdated must never queue in treekem_pending_events"
    );
    assert!(
        member.treekem_catchup_throttle.read().await.is_empty(),
        "out-of-order PolicyUpdated must never trigger catch-up"
    );

    let mut queue = VecDeque::new();
    assert!(admit_treekem_pending_event(
        &key,
        &base,
        &mut queue,
        &event,
        authority_id,
        &member_hex,
    )
    .is_none());
    assert!(queue.is_empty());
    Ok(())
}
