//! #2415: SignedPublic members that fall more than one revision behind
//! queue ahead membership events and converge via commit-log catch-up pages,
//! while preserving fork detection and quarantine invariants.

use super::super::{
    apply_named_group_metadata_event, authorized_treekem_membership_event_for_queue,
    handle_treekem_catchup_response, now_millis_u64, remember_treekem_membership_event,
    request_signed_public_catchup_if_behind, treekem_state_frontier_gap_reason,
    NamedGroupMetadataEvent, TreeKemCatchupResponse,
};

fn signed_public_group(
    authority: &crate::identity::AgentKeypair,
    member_hex: &str,
) -> crate::groups::GroupInfo {
    let authority_hex = hex::encode(authority.agent_id().as_bytes());
    let mut group = crate::groups::GroupInfo::with_policy(
        "Public Catch-up".to_string(),
        String::new(),
        authority.agent_id(),
        "ef".repeat(32),
        crate::groups::GroupPolicyPreset::PublicOpen.to_policy(),
    );
    group.add_member(
        member_hex.to_string(),
        crate::groups::GroupRole::Member,
        Some(authority_hex),
        None,
    );
    group.roster_revision = 1;
    group
        .seal_commit(authority, now_millis_u64())
        .expect("initial seal");
    group
}

fn seal_member_added(
    group: &mut crate::groups::GroupInfo,
    authority: &crate::identity::AgentKeypair,
    newcomer_hex: &str,
    ts_offset: u64,
) -> NamedGroupMetadataEvent {
    let authority_hex = hex::encode(authority.agent_id().as_bytes());
    group.roster_revision = group.roster_revision.saturating_add(1);
    let revision = group.roster_revision;
    group.add_member(
        newcomer_hex.to_string(),
        crate::groups::GroupRole::Member,
        Some(authority_hex.clone()),
        None,
    );
    let commit = group
        .seal_commit(authority, now_millis_u64().saturating_add(ts_offset))
        .expect("seal add");
    NamedGroupMetadataEvent::MemberAdded {
        roster_certificates_b64: Vec::new(),
        group_id: group.stable_group_id().to_string(),
        revision,
        actor: authority_hex,
        agent_id: newcomer_hex.to_string(),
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
        commit: Some(commit),
        reseat_mandate: None,
    }
}

fn quarantine_marker(group: &crate::groups::GroupInfo) -> crate::groups::ForkQuarantine {
    let header = group.terminal_commit_header();
    crate::groups::ForkQuarantine {
        revision: group.state_revision,
        state_hash: group.state_hash.clone(),
        committed_by: "9e".repeat(32),
        observed_at_ms: 1_726_000_000_000,
        snapshot: crate::groups::ForkSnapshot {
            terminal_commit: header.clone(),
            conflicting_commit: header,
            classification: None,
        },
        no_anchor: true,
    }
}

#[test]
fn signed_public_multi_revision_gap_queues_and_preserves_fork_and_quarantine_guards() {
    let authority = crate::identity::AgentKeypair::generate().expect("authority");
    let authority_hex = hex::encode(authority.agent_id().as_bytes());
    let member = crate::identity::AgentKeypair::generate().expect("member");
    let member_hex = hex::encode(member.agent_id().as_bytes());
    let outsider_hex = "44".repeat(32);

    let local = signed_public_group(&authority, &member_hex);
    let mut ahead = local.clone();
    let ev2 = seal_member_added(&mut ahead, &authority, &"11".repeat(32), 1);
    let _ev3 = seal_member_added(&mut ahead, &authority, &"22".repeat(32), 2);
    let ev4 = seal_member_added(&mut ahead, &authority, &"33".repeat(32), 3);

    assert!(authorized_treekem_membership_event_for_queue(
        &local,
        &ev4,
        &authority_hex
    ));
    assert!(!authorized_treekem_membership_event_for_queue(
        &local,
        &ev4,
        &member_hex
    ));
    assert_eq!(
        treekem_state_frontier_gap_reason(&local, &ev4, &member_hex, None).as_deref(),
        Some("revision_gap"),
        "multi-revision gap on SignedPublic must trigger revision_gap queueing"
    );

    // Bogus TreeKEM fields on a SignedPublic event must be rejected from the queue.
    let mut bogus = ev4.clone();
    if let NamedGroupMetadataEvent::MemberAdded {
        treekem_commit_b64,
        treekem_epoch,
        ..
    } = &mut bogus
    {
        *treekem_commit_b64 = Some("Yw==".to_string());
        *treekem_epoch = Some(2);
    }
    assert!(!authorized_treekem_membership_event_for_queue(
        &local,
        &bogus,
        &authority_hex
    ));

    // Adjacent-revision mismatch is a fork, not a gap: must stay on normal apply.
    let mut fork_ev2 = ev2;
    if let NamedGroupMetadataEvent::MemberAdded {
        commit: Some(c), ..
    } = &mut fork_ev2
    {
        c.prev_state_hash = Some("00".repeat(32));
    }
    assert_eq!(
        treekem_state_frontier_gap_reason(&local, &fork_ev2, &member_hex, None),
        None,
        "adjacent-revision prev_state_hash mismatch must not be queued as a gap"
    );

    // Pending/non-active local agent must not enter active-member catch-up.
    assert_eq!(
        treekem_state_frontier_gap_reason(&local, &ev4, &outsider_hex, None),
        None
    );

    // Fork-quarantined and withdrawn groups must never queue.
    let mut quarantined = local.clone();
    quarantined.fork_quarantine = Some(quarantine_marker(&quarantined));
    assert_eq!(
        treekem_state_frontier_gap_reason(&quarantined, &ev4, &member_hex, None),
        None
    );

    let mut withdrawn = local;
    withdrawn.withdrawn = true;
    assert_eq!(
        treekem_state_frontier_gap_reason(&withdrawn, &ev4, &member_hex, None),
        None
    );
    assert!(!authorized_treekem_membership_event_for_queue(
        &withdrawn,
        &ev4,
        &authority_hex
    ));
}

#[test]
fn signed_public_multi_revision_lag_converges_via_catchup_pages_and_replays_pending() {
    // Debug builds of apply_named_group_metadata_event + handle_treekem_catchup_response
    // exceed the 2 MiB default test thread stack; run the async body on a 16 MiB thread.
    std::thread::Builder::new()
        .name("issue2415-catchup-test".to_string())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime")
                .block_on(signed_public_multi_revision_lag_converges_inner());
        })
        .expect("spawn test thread")
        .join()
        .expect("test thread panicked");
}

async fn signed_public_multi_revision_lag_converges_inner() {
    let (member_state, _dir) = super::secure_endpoint_test_state().await.expect("state");
    let member_hex = hex::encode(member_state.agent.agent_id().as_bytes());
    let authority = crate::identity::AgentKeypair::generate().expect("authority");
    let authority_id = authority.agent_id();
    let authority_machine = crate::identity::MachineId([0x55; 32]);

    let local = signed_public_group(&authority, &member_hex);
    let group_id = local.stable_group_id().to_string();
    member_state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), local.clone());

    let mut ahead = local;
    let n2 = "12".repeat(32);
    let n3 = "13".repeat(32);
    let n4 = "14".repeat(32);
    let n5 = "15".repeat(32);
    let ev2 = seal_member_added(&mut ahead, &authority, &n2, 1);
    let ev3 = seal_member_added(&mut ahead, &authority, &n3, 2);
    let ev4 = seal_member_added(&mut ahead, &authority, &n4, 3);
    let ev5 = seal_member_added(&mut ahead, &authority, &n5, 4);

    // Member at rev 1 receives rev 5 out of order: must queue rev 5, not drop it.
    Box::pin(apply_named_group_metadata_event(
        &member_state,
        ev5,
        authority_id,
        true,
        None,
    ))
    .await;
    {
        let pending = member_state.treekem_pending_events.read().await;
        assert_eq!(
            pending.get(&group_id).map(std::collections::VecDeque::len),
            Some(1),
            "rev 5 must be queued while member is at rev 1"
        );
        let groups = member_state.named_groups.read().await;
        assert_eq!(groups.get(&group_id).expect("group").state_revision, 1);
    }

    // Deliver catch-up pages 2, 3, 4; page 4 must trigger replay of queued rev 5.
    for (ev, truncated) in [(ev2, true), (ev3, true), (ev4, false)] {
        let response = TreeKemCatchupResponse {
            message_type: "treekem_catchup_response".to_string(),
            group_id: group_id.clone(),
            events: vec![ev],
            truncated,
            responder_state_hash: Some(ahead.state_hash.clone()),
            responder_state_revision: Some(ahead.state_revision),
            rejoin_answer: None,
        };
        Box::pin(handle_treekem_catchup_response(
            &member_state,
            &authority_id,
            &authority_machine,
            true,
            response,
        ))
        .await;
    }

    let groups = member_state.named_groups.read().await;
    let converged = groups.get(&group_id).expect("converged group");
    assert_eq!(converged.state_revision, ahead.state_revision);
    assert_eq!(converged.state_hash, ahead.state_hash);
    for newcomer in [&n2, &n3, &n4, &n5] {
        assert!(
            converged.has_active_member(newcomer),
            "newcomer {newcomer} must be active after catch-up"
        );
    }
    let pending = member_state.treekem_pending_events.read().await;
    assert!(
        pending
            .get(&group_id)
            .is_none_or(std::collections::VecDeque::is_empty),
        "pending queue must drain once rev 5 replays"
    );
}

#[tokio::test]
async fn signed_public_behind_helper_throttles_and_skips_quarantined_or_current() {
    let (state, _dir) = super::secure_endpoint_test_state().await.expect("state");
    state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let member_hex = hex::encode(state.agent.agent_id().as_bytes());
    let authority = crate::identity::AgentKeypair::generate().expect("authority");
    let authority_id = authority.agent_id();

    let local = signed_public_group(&authority, &member_hex);
    let group_id = local.stable_group_id().to_string();
    state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), local.clone());

    // Observed revision <= local does not request.
    assert!(!request_signed_public_catchup_if_behind(&state, &group_id, authority_id, 1).await);
    assert!(state
        .named_group_test_recorders
        .catchup_page_sends
        .lock()
        .unwrap()
        .is_empty());

    // Observed revision > local sends once, then throttles.
    assert!(request_signed_public_catchup_if_behind(&state, &group_id, authority_id, 5).await);
    assert!(!request_signed_public_catchup_if_behind(&state, &group_id, authority_id, 6).await);
    assert_eq!(
        state
            .named_group_test_recorders
            .catchup_page_sends
            .lock()
            .unwrap()
            .len(),
        1
    );

    // Quarantined group does not request even with a different peer/revision.
    let mut quarantined = local;
    quarantined.state_revision = 2;
    quarantined.fork_quarantine = Some(quarantine_marker(&quarantined));
    state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), quarantined);
    assert!(!request_signed_public_catchup_if_behind(&state, &group_id, authority_id, 10).await);
    assert_eq!(
        state
            .named_group_test_recorders
            .catchup_page_sends
            .lock()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn signed_public_remember_event_logs_commits_for_catchup_serving() {
    let (authority_state, _dir) = super::secure_endpoint_test_state().await.expect("state");
    let authority = crate::identity::AgentKeypair::generate().expect("authority");
    let member_hex = "aa".repeat(32);

    let mut group = signed_public_group(&authority, &member_hex);
    let group_id = group.stable_group_id().to_string();
    authority_state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), group.clone());

    let ev2 = seal_member_added(&mut group, &authority, &"bb".repeat(32), 1);
    let ev3 = seal_member_added(&mut group, &authority, &"cc".repeat(32), 2);
    remember_treekem_membership_event(&authority_state, &ev2).await;
    remember_treekem_membership_event(&authority_state, &ev3).await;

    let logs = authority_state.treekem_event_log.read().await;
    let logged = logs.get(&group_id).expect("logged group events");
    assert_eq!(logged.len(), 2, "both SignedPublic commits must be logged");
}

fn seal_member_removed(
    group: &mut crate::groups::GroupInfo,
    authority: &crate::identity::AgentKeypair,
    target_hex: &str,
    ts_offset: u64,
) -> NamedGroupMetadataEvent {
    let authority_hex = hex::encode(authority.agent_id().as_bytes());
    group.roster_revision = group.roster_revision.saturating_add(1);
    let revision = group.roster_revision;
    group.remove_member(target_hex, Some(authority_hex.clone()));
    let commit = group
        .seal_commit(authority, now_millis_u64().saturating_add(ts_offset))
        .expect("seal remove");
    NamedGroupMetadataEvent::MemberRemoved {
        group_id: group.stable_group_id().to_string(),
        revision,
        actor: authority_hex,
        agent_id: target_hex.to_string(),
        treekem_commit_b64: None,
        treekem_epoch: None,
        secret_epoch: None,
        commit: Some(commit),
        target_key_package_b64: None,
    }
}

#[test]
fn signed_public_catchup_applies_revocation_and_logs_on_non_originator_receiver() {
    std::thread::Builder::new()
        .name("issue2415-revocation-test".to_string())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime")
                .block_on(signed_public_catchup_revocation_and_relay_inner());
        })
        .expect("spawn test thread")
        .join()
        .expect("test thread panicked");
}

async fn signed_public_catchup_revocation_and_relay_inner() {
    let (relay_state, _dir1) = super::secure_endpoint_test_state().await.expect("relay");
    let (lagging_state, _dir2) = super::secure_endpoint_test_state().await.expect("lagging");
    let relay_id = relay_state.agent.agent_id();
    let relay_hex = hex::encode(relay_id.as_bytes());
    let relay_machine = crate::identity::MachineId([0x66; 32]);
    let lagging_hex = hex::encode(lagging_state.agent.agent_id().as_bytes());

    let authority = crate::identity::AgentKeypair::generate().expect("authority");
    let authority_id = authority.agent_id();

    let mut base = signed_public_group(&authority, &relay_hex);
    base.add_member(
        lagging_hex.clone(),
        crate::groups::GroupRole::Member,
        Some(hex::encode(authority_id.as_bytes())),
        None,
    );
    base.roster_revision = 1;
    base.seal_commit(&authority, now_millis_u64())
        .expect("reseal base");
    let group_id = base.stable_group_id().to_string();

    relay_state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), base.clone());
    lagging_state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), base.clone());

    let mut ahead = base;
    let transient = "77".repeat(32);
    let survivor = "88".repeat(32);
    let ev2 = seal_member_added(&mut ahead, &authority, &transient, 1);
    let ev3 = seal_member_removed(&mut ahead, &authority, &transient, 2);
    let ev4 = seal_member_added(&mut ahead, &authority, &survivor, 3);

    // A non-originator relay applies revs 2..4 in order and must log all three.
    for ev in [ev2, ev3, ev4] {
        Box::pin(apply_named_group_metadata_event(
            &relay_state,
            ev,
            authority_id,
            true,
            None,
        ))
        .await;
    }
    {
        let groups = relay_state.named_groups.read().await;
        assert_eq!(
            groups.get(&group_id).expect("relay group").state_revision,
            ahead.state_revision,
            "relay must apply revs 2..4 in order"
        );
    }
    let served_events: Vec<NamedGroupMetadataEvent> = {
        let logs = relay_state.treekem_event_log.read().await;
        logs.get(&group_id)
            .map(|log| log.iter().cloned().collect())
            .unwrap_or_default()
    };
    assert_eq!(
        served_events.len(),
        3,
        "non-originator receiver must log applied SignedPublic commits"
    );

    // Lagging member catches up from the non-originator relay's logged events.
    let response = TreeKemCatchupResponse {
        message_type: "treekem_catchup_response".to_string(),
        group_id: group_id.clone(),
        events: served_events,
        truncated: false,
        responder_state_hash: Some(ahead.state_hash.clone()),
        responder_state_revision: Some(ahead.state_revision),
        rejoin_answer: None,
    };
    Box::pin(handle_treekem_catchup_response(
        &lagging_state,
        &relay_id,
        &relay_machine,
        true,
        response,
    ))
    .await;

    let groups = lagging_state.named_groups.read().await;
    let converged = groups.get(&group_id).expect("converged group");
    assert_eq!(converged.state_revision, ahead.state_revision);
    assert_eq!(converged.state_hash, ahead.state_hash);
    assert!(
        !converged.has_active_member(&transient),
        "removed member must not remain active after catch-up"
    );
    assert!(
        converged.has_active_member(&survivor),
        "member added after removal must be active after catch-up"
    );
}

/// A relayed JoinRequestRejected must never be promoted to its signer: the
/// join-request records are outside state_hash, so a relaying member could
/// otherwise redirect an unbound rejection to another pending request.
#[test]
fn signed_public_catchup_relay_author_never_promotes_join_request_rejected() {
    let authority = crate::identity::AgentKeypair::generate().expect("authority");
    let authority_hex = hex::encode(authority.agent_id().as_bytes());
    let member_hex = "55".repeat(32);
    let mut group = signed_public_group(&authority, &member_hex);

    // Control: a relayed MemberAdded signed by the authority is promoted.
    let added = seal_member_added(&mut group, &authority, &"66".repeat(32), 1);
    assert_eq!(
        super::super::signed_public_catchup_relay_author(&group, &added),
        Some(authority.agent_id()),
        "relayed authority-signed MemberAdded must apply as its signer"
    );

    // The rejection reuses that same authority-signed commit, so only the
    // event kind decides whether it is promoted.
    let commit = match &added {
        NamedGroupMetadataEvent::MemberAdded { commit, .. } => commit.clone(),
        other => panic!("expected MemberAdded, got {other:?}"),
    };
    assert!(commit.is_some(), "sealed MemberAdded carries a commit");
    let rejected = NamedGroupMetadataEvent::JoinRequestRejected {
        group_id: group.stable_group_id().to_string(),
        request_id: "11".repeat(16),
        actor: authority_hex,
        requester_agent_id: "77".repeat(32),
        commit,
        request_binding: None,
    };
    assert_eq!(
        super::super::signed_public_catchup_relay_author(&group, &rejected),
        None,
        "relayed JoinRequestRejected must keep the transport sender"
    );
}
