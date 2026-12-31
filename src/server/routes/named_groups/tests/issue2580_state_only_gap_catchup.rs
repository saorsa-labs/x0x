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
    // #2499: a hidden group's rename is not gossiped; the catch-up log keeps it.
    let logs = authority.treekem_event_log.read().await;
    logs.values()
        .flatten()
        .find(|event| {
            matches!(
                event,
                NamedGroupMetadataEvent::GroupMetadataUpdated { name: Some(name), .. }
                    if name == new_name
            )
        })
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("rename missing from the catch-up log"))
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
        rejoin_query: None,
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

#[tokio::test]
async fn state_only_r_plus_1_prev_hash_mismatch_is_not_queued_and_records_fork_evidence(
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

    let branch_a = apply_rename_on_authority(&authority, &key, "branch-a").await?;
    let applied_a =
        apply_named_group_metadata_event(&member, branch_a, authority_id, true, None).await;
    assert!(applied_a.accepted, "canonical branch-a at r must apply");

    let owner = authority.agent.identity().agent_keypair();
    let mut fork_b = base.clone();
    fork_b.roster_revision = fork_b.roster_revision.saturating_add(1);
    fork_b.name = "branch-b".to_string();
    let fork_b_rev2 = fork_b.seal_commit(owner, 2_001)?;

    fork_b.roster_revision = fork_b.roster_revision.saturating_add(1);
    fork_b.name = "branch-b-next".to_string();
    let fork_b_rev3 = fork_b.seal_commit(owner, 3_001)?;
    assert_eq!(fork_b_rev3.revision, base_rev + 2);
    assert_eq!(
        fork_b_rev3.prev_state_hash.as_deref(),
        Some(fork_b_rev2.state_hash.as_str())
    );

    let conflict_event = NamedGroupMetadataEvent::GroupMetadataUpdated {
        group_id: base.stable_group_id().to_string(),
        revision: fork_b.roster_revision,
        actor: authority_hex.clone(),
        name: Some("branch-b-next".to_string()),
        description: None,
        commit: Some(fork_b_rev3.clone()),
    };

    let applied_conflict =
        apply_named_group_metadata_event(&member, conflict_event, authority_id, true, None).await;
    assert!(!applied_conflict.accepted);
    assert!(
        member
            .treekem_pending_events
            .read()
            .await
            .get(&key)
            .is_none_or(VecDeque::is_empty),
        "r+1 state-only commit with PrevHashMismatch must not queue in treekem_pending_events"
    );
    assert!(
        member.treekem_catchup_throttle.read().await.is_empty(),
        "r+1 state-only commit with PrevHashMismatch must not request catch-up"
    );

    let member_head = member
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("member group");
    assert_eq!(member_head.state_revision, base_rev + 1);
    let marker = member_head
        .fork_quarantine
        .as_ref()
        .expect("r+1 state-only PrevHashMismatch must record fork evidence");
    assert_eq!(marker.revision, base_rev + 2);
    assert_eq!(marker.state_hash, fork_b_rev3.state_hash);
    assert_eq!(marker.committed_by, authority_hex);
    assert_eq!(
        marker
            .snapshot
            .conflicting_commit
            .prev_state_hash
            .as_deref(),
        Some(fork_b_rev2.state_hash.as_str())
    );
    Ok(())
}

#[tokio::test]
async fn member_role_updated_before_member_added_parks_and_applies_via_gossip_without_catchup(
) -> anyhow::Result<()> {
    use base64::Engine as _;

    let (authority, _auth_dir) = secure_endpoint_test_state().await?;
    let (member, _mem_dir) = secure_endpoint_test_state().await?;
    let late_kp = AgentKeypair::generate()?;

    let authority_id = authority.agent.agent_id();
    let authority_hex = hex::encode(authority_id.as_bytes());
    let member_id = member.agent.agent_id();
    let member_hex = hex::encode(member_id.as_bytes());
    let late_id = late_kp.agent_id();
    let late_hex = hex::encode(late_id.as_bytes());

    let base = make_base_treekem_group(&authority, &[(&member_hex, GroupRole::Member)]).await?;
    let key = base.mls_group_id.clone();
    let group_bytes = hex::decode(&key)?;

    let auth_seed = agent_treekem_seed(&authority.agent, &group_bytes);
    let mut auth_tree =
        x0x::mls::TreeKemMlsGroup::create(group_bytes.clone(), authority_id, &auth_seed)?;
    let member_seed = agent_treekem_seed(&member.agent, &group_bytes);
    let member_prepared = x0x::mls::TreeKemMlsGroup::prepare_member(member_id, &member_seed)?;
    let member_add_out = auth_tree.add_member(member_id, member_prepared.key_package_bytes())?;
    let member_tree =
        x0x::mls::TreeKemMlsGroup::join_from_welcome(member_prepared, &member_add_out.welcome)?;
    assert_eq!(auth_tree.epoch(), 1);
    assert_eq!(member_tree.epoch(), 1);

    member
        .named_groups
        .write()
        .await
        .insert(key.clone(), base.clone());
    anyhow::ensure!(
        matches!(
            save_named_groups_checked(&member).await?,
            AtomicWriteOutcome::Durable
        ),
        "member group persisted durably"
    );
    member
        .treekem_groups
        .write()
        .await
        .insert(key.clone(), Arc::new(tokio::sync::Mutex::new(member_tree)));

    let owner = authority.agent.identity().agent_keypair();
    let late_prepared = x0x::mls::TreeKemMlsGroup::prepare_member(late_id, &[0x76; 32])?;
    let late_kp_b64 = BASE64.encode(late_prepared.key_package_bytes());
    let late_add_out = auth_tree.add_member(late_id, late_prepared.key_package_bytes())?;
    let epoch = auth_tree.epoch();

    let mut after_add = base.clone();
    after_add.roster_revision = after_add.roster_revision.saturating_add(1);
    let add_rev = after_add.roster_revision;
    after_add.add_member(
        late_hex.clone(),
        GroupRole::Member,
        Some(authority_hex.clone()),
        None,
    );
    after_add.set_member_treekem_key_package(&late_hex, late_kp_b64);
    after_add.secret_epoch = epoch;
    after_add.security_binding = Some(format!("treekem:epoch={epoch}"));
    let add_commit = after_add.seal_commit(owner, 2_000)?;
    let member_added = NamedGroupMetadataEvent::MemberAdded {
        roster_certificates_b64: Vec::new(),
        group_id: base.stable_group_id().to_string(),
        revision: add_rev,
        actor: authority_hex.clone(),
        agent_id: late_hex.clone(),
        display_name: None,
        treekem_commit_b64: Some(BASE64.encode(&late_add_out.commit)),
        treekem_welcome_b64: Some(BASE64.encode(&late_add_out.welcome)),
        welcome_ref: None,
        treekem_epoch: Some(epoch),
        treekem_key_package_hash: after_add
            .members_v2
            .get(&late_hex)
            .and_then(|m| m.treekem_key_package_hash.clone()),
        member_joined_recovery: None,
        member_recovery_history: Vec::new(),
        certificate_b64: None,
        owner_mandate: None,
        commit: Some(add_commit),
        reseat_mandate: None,
    };

    let mut after_role = after_add.clone();
    after_role.roster_revision = after_role.roster_revision.saturating_add(1);
    let role_rev = after_role.roster_revision;
    after_role.set_member_role(&late_hex, GroupRole::Admin);
    let role_commit = after_role.seal_commit(owner, 3_000)?;
    let role_update = NamedGroupMetadataEvent::MemberRoleUpdated {
        group_id: base.stable_group_id().to_string(),
        revision: role_rev,
        actor: authority_hex,
        agent_id: late_hex.clone(),
        role: GroupRole::Admin,
        commit: Some(role_commit),
        card_delegation: None,
    };

    let applied_role =
        apply_named_group_metadata_event(&member, role_update, authority_id, true, None).await;
    assert!(!applied_role.accepted);
    assert!(
        member
            .treekem_pending_events
            .read()
            .await
            .get(&key)
            .is_none_or(VecDeque::is_empty),
        "MemberRoleUpdated for unseated target must not queue in treekem_pending_events"
    );
    assert!(
        member.treekem_catchup_throttle.read().await.is_empty(),
        "MemberRoleUpdated for unseated target must not trigger catch-up"
    );
    {
        let parked = member
            .parked_role_updates
            .lock()
            .expect("parked_role_updates");
        assert_eq!(
            parked.get(&key).map(Vec::len),
            Some(1),
            "MemberRoleUpdated for unseated target must park under #876"
        );
    }

    let applied_add =
        apply_named_group_metadata_event(&member, member_added, authority_id, true, None).await;
    assert!(applied_add.accepted, "gossip MemberAdded must apply");

    let member_head = member
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("member group");
    assert_eq!(member_head.state_revision, after_role.state_revision);
    assert_eq!(member_head.state_hash, after_role.state_hash);
    assert_eq!(member_head.caller_role(&late_hex), Some(GroupRole::Admin));
    assert!(
        member
            .parked_role_updates
            .lock()
            .expect("parked_role_updates")
            .get(&key)
            .is_none_or(Vec::is_empty),
        "parked role updates must drain after MemberAdded applies"
    );
    assert!(
        member
            .treekem_pending_events
            .read()
            .await
            .get(&key)
            .is_none_or(VecDeque::is_empty),
        "treekem_pending_events must remain empty"
    );
    Ok(())
}

#[tokio::test]
async fn pre_welcome_non_member_does_not_queue_out_of_order_state_only_events_or_request_catchup(
) -> anyhow::Result<()> {
    let (authority, _auth_dir) = secure_endpoint_test_state().await?;
    let (joiner, _join_dir) = secure_endpoint_test_state().await?;
    authority
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let authority_id = authority.agent.agent_id();
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    let peer_member_hex = hex::encode(AgentKeypair::generate()?.agent_id().as_bytes());

    let base =
        make_base_treekem_group(&authority, &[(&peer_member_hex, GroupRole::Member)]).await?;
    assert!(!base.has_active_member(&joiner_hex));
    let base_rev = base.state_revision;
    let key = install_treekem_group_with_tree(&authority, base.clone()).await?;

    joiner
        .named_groups
        .write()
        .await
        .insert(key.clone(), base.clone());
    anyhow::ensure!(
        matches!(
            save_named_groups_checked(&joiner).await?,
            AtomicWriteOutcome::Durable
        ),
        "pre-Welcome stub persisted durably"
    );

    let rename_1 = apply_rename_on_authority(&authority, &key, "rename-1").await?;
    let rename_2 = apply_rename_on_authority(&authority, &key, "rename-2").await?;

    assert!(
        treekem_state_frontier_gap_reason(&base, &rename_2, &joiner_hex, None).is_none(),
        "pre-Welcome non-member must not report a queueable gap for state-only events (epoch None)"
    );
    assert!(
        treekem_state_frontier_gap_reason(&base, &rename_2, &joiner_hex, Some(1)).is_none(),
        "pre-Welcome non-member must not report a queueable gap for state-only events (epoch Some(1))"
    );

    let mut queue = VecDeque::new();
    assert!(
        admit_treekem_pending_event(
            &key,
            &base,
            &mut queue,
            &rename_2,
            authority_id,
            &joiner_hex
        )
        .is_none(),
        "admit_treekem_pending_event must reject state-only events on pre-Welcome non-members"
    );
    assert!(queue.is_empty());

    let applied_2 =
        apply_named_group_metadata_event(&joiner, rename_2, authority_id, true, None).await;
    assert!(!applied_2.accepted, "r+2 cannot apply before r+1");
    assert!(
        joiner
            .treekem_pending_events
            .read()
            .await
            .get(&key)
            .is_none_or(VecDeque::is_empty),
        "pre-Welcome joiner must not queue out-of-order gossip state-only events"
    );
    assert!(
        joiner.treekem_catchup_throttle.read().await.is_empty(),
        "pre-Welcome joiner must not request catch-up for out-of-order gossip state-only events"
    );

    let applied_1 =
        apply_named_group_metadata_event(&joiner, rename_1, authority_id, true, None).await;
    assert!(
        applied_1.accepted,
        "in-order r+1 state-only event must apply"
    );

    let joiner_head = joiner
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("joiner group");
    assert_eq!(
        joiner_head.state_revision,
        base_rev + 1,
        "joiner must advance only to r+1 and not replay buffered r+2"
    );
    assert_eq!(joiner_head.name, "rename-1");
    Ok(())
}

/// #2615 (rm3 shape): a member at r+3 misses the r+4 MemberAdded (the re-seat,
/// which has no resend schedule) and the r+5 rename, then receives only a later
/// rename at r+6. The r+6 state-only link must queue, request TreeKEM catch-up,
/// and the member must converge to the authority head through the missed
/// MemberAdded without any membership event being redelivered to it.
#[tokio::test]
async fn issue2615_missed_member_added_then_later_rename_queues_catches_up_and_converges(
) -> anyhow::Result<()> {
    use base64::Engine as _;

    let (authority, _auth_dir) = secure_endpoint_test_state().await?;
    let (member, _mem_dir) = secure_endpoint_test_state().await?;
    authority
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let late_kp = AgentKeypair::generate()?;

    let authority_id = authority.agent.agent_id();
    let authority_hex = hex::encode(authority_id.as_bytes());
    let member_id = member.agent.agent_id();
    let member_hex = hex::encode(member_id.as_bytes());
    let late_id = late_kp.agent_id();
    let late_hex = hex::encode(late_id.as_bytes());

    let base = make_base_treekem_group(&authority, &[(&member_hex, GroupRole::Member)]).await?;
    let base_rev = base.state_revision;
    let key = base.mls_group_id.clone();
    let group_bytes = hex::decode(&key)?;

    let auth_seed = agent_treekem_seed(&authority.agent, &group_bytes);
    let mut auth_tree =
        x0x::mls::TreeKemMlsGroup::create(group_bytes.clone(), authority_id, &auth_seed)?;
    let member_seed = agent_treekem_seed(&member.agent, &group_bytes);
    let member_prepared = x0x::mls::TreeKemMlsGroup::prepare_member(member_id, &member_seed)?;
    let member_add_out = auth_tree.add_member(member_id, member_prepared.key_package_bytes())?;
    let member_tree =
        x0x::mls::TreeKemMlsGroup::join_from_welcome(member_prepared, &member_add_out.welcome)?;

    authority
        .named_groups
        .write()
        .await
        .insert(key.clone(), base.clone());
    authority
        .treekem_groups
        .write()
        .await
        .insert(key.clone(), Arc::new(tokio::sync::Mutex::new(auth_tree)));
    member
        .named_groups
        .write()
        .await
        .insert(key.clone(), base.clone());
    anyhow::ensure!(
        matches!(
            save_named_groups_checked(&member).await?,
            AtomicWriteOutcome::Durable
        ),
        "member group persisted durably"
    );
    member
        .treekem_groups
        .write()
        .await
        .insert(key.clone(), Arc::new(tokio::sync::Mutex::new(member_tree)));

    // r+1 .. r+3: three renames that the member does receive, so it sits at r+3.
    for (i, name) in ["rm3-r1", "rm3-r2", "rm3-r3"].iter().enumerate() {
        let rename = apply_rename_on_authority(&authority, &key, name).await?;
        let applied =
            apply_named_group_metadata_event(&member, rename, authority_id, true, None).await;
        assert!(applied.accepted, "in-order rename {} must apply", i + 1);
    }
    let r3 = member
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("member group at r+3");
    assert_eq!(r3.state_revision, base_rev + 3, "member is at r+3");

    // r+4: MemberAdded on the authority only; the member never receives it.
    let late_prepared = x0x::mls::TreeKemMlsGroup::prepare_member(late_id, &[0x61; 32])?;
    let late_kp_b64 = BASE64.encode(late_prepared.key_package_bytes());
    let (late_add_out, epoch) = {
        let trees = authority.treekem_groups.read().await;
        let tree = trees.get(&key).expect("authority tree").clone();
        drop(trees);
        let mut tree = tree.lock().await;
        let out = tree.add_member(late_id, late_prepared.key_package_bytes())?;
        (out, tree.epoch())
    };
    let owner = authority.agent.identity().agent_keypair();
    let mut after_add = authority
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("authority group before add");
    after_add.roster_revision = after_add.roster_revision.saturating_add(1);
    let add_rev = after_add.roster_revision;
    after_add.add_member(
        late_hex.clone(),
        GroupRole::Member,
        Some(authority_hex.clone()),
        None,
    );
    after_add.set_member_treekem_key_package(&late_hex, late_kp_b64);
    after_add.secret_epoch = epoch;
    after_add.security_binding = Some(format!("treekem:epoch={epoch}"));
    let add_commit = after_add.seal_commit(owner, 4_000)?;
    assert_eq!(add_commit.revision, base_rev + 4, "MemberAdded is r+4");
    let member_added = NamedGroupMetadataEvent::MemberAdded {
        roster_certificates_b64: Vec::new(),
        group_id: base.stable_group_id().to_string(),
        revision: add_rev,
        actor: authority_hex.clone(),
        agent_id: late_hex.clone(),
        display_name: None,
        treekem_commit_b64: Some(BASE64.encode(&late_add_out.commit)),
        treekem_welcome_b64: Some(BASE64.encode(&late_add_out.welcome)),
        welcome_ref: None,
        treekem_epoch: Some(epoch),
        treekem_key_package_hash: after_add
            .members_v2
            .get(&late_hex)
            .and_then(|m| m.treekem_key_package_hash.clone()),
        member_joined_recovery: None,
        member_recovery_history: Vec::new(),
        certificate_b64: None,
        owner_mandate: None,
        commit: Some(add_commit),
        reseat_mandate: None,
    };
    // The authority is the signer, so it commits r+4 locally (as the add
    // route does) and logs the MemberAdded for catch-up.
    authority
        .named_groups
        .write()
        .await
        .insert(key.clone(), after_add.clone());
    anyhow::ensure!(
        matches!(
            save_named_groups_checked(&authority).await?,
            AtomicWriteOutcome::Durable
        ),
        "authority group persisted durably"
    );
    remember_treekem_membership_event(&authority, &member_added).await;

    // r+5: a rename the member also misses.
    let _rename_5 = apply_rename_on_authority(&authority, &key, "rm3-r5").await?;
    // r+6: the later rename that reaches the member.
    let rename_6 = apply_rename_on_authority(&authority, &key, "rm3-r6").await?;
    let rename_6_rev = named_group_metadata_event_commit(&rename_6)
        .map(|c| c.revision)
        .unwrap_or_default();
    assert_eq!(rename_6_rev, base_rev + 6, "later rename is r+6");

    let applied_6 =
        apply_named_group_metadata_event(&member, rename_6, authority_id, true, None).await;
    assert!(!applied_6.accepted, "r+6 cannot apply while r+4 is missing");
    {
        let pending = member.treekem_pending_events.read().await;
        let queued = pending.get(&key).map(VecDeque::len).unwrap_or(0);
        assert_eq!(
            queued, 1,
            "#2615: later rename r+6 at a member stuck at r+3 must queue"
        );
    }
    {
        let throttle = member.treekem_catchup_throttle.read().await;
        assert!(
            throttle
                .keys()
                .any(|k| k.starts_with(&format!("{key}:{authority_hex}:"))),
            "#2615: queued r+6 rename must request TreeKEM catch-up from the authority; got {:?}",
            throttle.keys().collect::<Vec<_>>()
        );
    }

    // Catch-up pages (one event each) carry r+4 MemberAdded, r+5 and r+6.
    let mut served = Vec::new();
    for _ in 0..6 {
        let page = serve_one_catchup_page(&authority, &member, &key).await?;
        served.extend(page.events.iter().map(|e| {
            named_group_metadata_event_commit(e)
                .map(|c| c.revision)
                .unwrap_or_default()
        }));
        let rev = member
            .named_groups
            .read()
            .await
            .get(&key)
            .map(|info| info.state_revision)
            .unwrap_or_default();
        if rev >= base_rev + 6 || page.events.is_empty() {
            break;
        }
    }
    assert!(
        matches!(served.first(), Some(rev) if *rev == base_rev + 4),
        "first catch-up page serves the missed r+4 MemberAdded; served {served:?}"
    );

    let authority_head = authority
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("authority head");
    let member_head = member
        .named_groups
        .read()
        .await
        .get(&key)
        .cloned()
        .expect("member head");
    assert_eq!(
        member_head.state_revision,
        base_rev + 6,
        "#2615: member must leave r+3 and converge through the missed MemberAdded; served {served:?}"
    );
    assert_eq!(member_head.state_hash, authority_head.state_hash);
    assert_eq!(member_head.name, "rm3-r6");
    assert!(member_head.has_active_member(&late_hex));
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
