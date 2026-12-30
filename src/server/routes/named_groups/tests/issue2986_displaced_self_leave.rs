//! Regression tests for #2986: displaced self-leave committed by a remaining admin
//! and bounded resend with stop-on-rejoin for self-leave.

use super::*;
use crate::groups::displaced_self_leave::{
    DISPLACED_SELF_LEAVE_MAX_AGE_MS, DISPLACED_SELF_LEAVE_MAX_FUTURE_SKEW_MS,
};
use crate::identity::{AgentCertificate, AgentKeypair, UserKeypair};

async fn make_node_state() -> Result<(Arc<AppState>, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path();
    let agent = Arc::new(
        Agent::builder()
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key(AgentKeypair::generate()?)
            .with_peer_cache_disabled()
            .with_contact_store_path(data_dir.join("contacts.json"))
            .build()
            .await?,
    );
    let state = secure_endpoint_test_state_at(data_dir, agent).await?;
    Ok((state, dir))
}

async fn make_owner_certified_node_state(
    owner_seed: [u8; 32],
) -> Result<(Arc<AppState>, tempfile::TempDir, UserKeypair)> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path();
    let user_kp = UserKeypair::from_seed(&owner_seed)?;
    let agent = Arc::new(
        Agent::builder()
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key(AgentKeypair::generate()?)
            .with_agent_cert_path(data_dir.join("agent.cert"))
            .with_user_key(UserKeypair::from_seed(&owner_seed)?)
            .with_peer_cache_disabled()
            .with_contact_store_path(data_dir.join("contacts.json"))
            .build()
            .await?,
    );
    let state = secure_endpoint_test_state_at(data_dir, agent).await?;
    Ok((state, dir, user_kp))
}

async fn seed_cert_in_discovery_cache(state: &AppState, cert: AgentCertificate) {
    let agent_id = cert.agent_id().expect("cert agent id");
    state.agent.identity_discovery_cache().write().await.insert(
        agent_id,
        x0x::DiscoveredAgent {
            agent_id,
            machine_id: x0x::identity::MachineId([0u8; 32]),
            user_id: cert.user_id().ok(),
            self_name: None,
            addresses: Vec::new(),
            announced_at: 0,
            last_seen: 0,
            machine_public_key: Vec::new(),
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            cert_not_after: cert.not_after(),
            agent_certificate: Some(cert),
            agent_public_key: Vec::new(),
            cert_digest: None,
        },
    );
}

fn hex_of_kp(kp: &AgentKeypair) -> String {
    hex::encode(kp.agent_id().as_bytes())
}

fn hex_of_state(state: &AppState) -> String {
    hex::encode(state.agent.agent_id().as_bytes())
}

async fn sign_self_leave(
    state: &AppState,
    parent: &x0x::groups::GroupInfo,
    leaver: &AgentKeypair,
    committed_at: u64,
) -> Result<NamedGroupMetadataEvent> {
    let leaver_hex = hex_of_kp(leaver);
    let mut committed = parent.clone();
    committed.roster_revision = committed.roster_revision.saturating_add(1);
    let revision = committed.roster_revision;
    committed.remove_member(&leaver_hex, Some(leaver_hex.clone()));
    let commit = seal_commit_owner_certified(state, &mut committed, leaver, committed_at).await?;
    Ok(NamedGroupMetadataEvent::MemberRemoved {
        target_key_package_b64: None,
        group_id: parent.stable_group_id().to_string(),
        revision,
        actor: leaver_hex.clone(),
        agent_id: leaver_hex,
        treekem_commit_b64: None,
        treekem_epoch: None,
        secret_epoch: None,
        commit: Some(commit),
    })
}

async fn persist_group_on(
    state: &Arc<AppState>,
    group_id: &str,
    info: x0x::groups::GroupInfo,
) -> Result<()> {
    let key = group_id.to_string();
    let persisted = persist_named_groups_mutation(state, |groups| {
        groups.insert(key, info);
        true
    })
    .await;
    assert!(
        matches!(persisted, Ok(AtomicWriteOutcome::Durable)),
        "group persist must be durable, got {persisted:?}"
    );
    Ok(())
}

async fn setup_public_open_group(
    owner_state: &Arc<AppState>,
    group_id: &str,
    members: &[(&AgentKeypair, x0x::groups::GroupRole)],
) -> Result<x0x::groups::GroupInfo> {
    let owner_kp = owner_state.agent.identity().agent_keypair();
    let owner_hex = hex_of_kp(owner_kp);
    let now_ms = now_millis_u64();

    let mut info = x0x::groups::GroupInfo::with_policy(
        "soak-main".to_string(),
        String::new(),
        owner_kp.agent_id(),
        group_id.to_string(),
        x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
    );
    info.roster_revision = 1;
    for (kp, role) in members {
        info.add_member(hex_of_kp(kp), *role, Some(owner_hex.clone()), None);
    }
    info.seal_commit(owner_kp, now_ms)?;
    persist_group_on(owner_state, group_id, info.clone()).await?;
    Ok(info)
}

async fn setup_owner_certified_group(
    owner_state: &Arc<AppState>,
    owner_user: &UserKeypair,
    group_id: &str,
    members: &[(&AgentKeypair, x0x::groups::GroupRole)],
    with_invite_lineage: bool,
) -> Result<x0x::groups::GroupInfo> {
    let owner_kp = owner_state.agent.identity().agent_keypair();
    let owner_hex = hex_of_kp(owner_kp);
    let now_ms = now_millis_u64();

    let owner_cert = AgentCertificate::issue(owner_user, owner_kp)?;
    seed_cert_in_discovery_cache(owner_state, owner_cert.clone()).await;

    let policy = x0x::groups::policy::GroupPolicy {
        discoverability: x0x::groups::GroupDiscoverability::Hidden,
        admission: x0x::groups::policy::GroupAdmission::OwnerCertified(owner_user.user_id()),
        confidentiality: x0x::groups::GroupConfidentiality::SignedPublic,
        read_access: x0x::groups::GroupReadAccess::MembersOnly,
        write_access: x0x::groups::GroupWriteAccess::MembersOnly,
    };

    let mut info = x0x::groups::GroupInfo::with_policy(
        "owner-certified-space".to_string(),
        String::new(),
        owner_kp.agent_id(),
        group_id.to_string(),
        policy,
    );
    info.roster_revision = 1;
    info.members_v2
        .get_mut(&owner_hex)
        .context("owner member row")?
        .certificate = Some(owner_cert);
    for (kp, role) in members {
        let member_hex = hex_of_kp(kp);
        let cert = AgentCertificate::issue(owner_user, kp)?;
        seed_cert_in_discovery_cache(owner_state, cert.clone()).await;
        info.add_member(member_hex.clone(), *role, Some(owner_hex.clone()), None);
        info.members_v2
            .get_mut(&member_hex)
            .context("member row")?
            .certificate = Some(cert);
    }
    seal_commit_owner_certified(owner_state, &mut info, owner_kp, now_ms).await?;
    if with_invite_lineage {
        let base_roster = x0x::groups::roster_projection(&info.members_v2);
        let base_roster_root = x0x::groups::roster_root_of_projection(&base_roster);
        info.invite_lineage = Some(x0x::groups::InviteLineage {
            base_revision: info.state_revision,
            base_hash: info.state_hash.clone(),
            base_roster_root,
            base_roster,
            seated_at_revision: Some(info.state_revision),
            corroborated: true,
            fork_evidence: None,
            anchored_gap_refusal: None,
        });
    }
    persist_group_on(owner_state, group_id, info.clone()).await?;
    Ok(info)
}

async fn remove_member_via_route(
    state: &Arc<AppState>,
    group_id: &str,
    target_hex: &str,
) -> StatusCode {
    remove_named_group_member(
        State(Arc::clone(state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path((group_id.to_string(), target_hex.to_string())),
    )
    .await
    .into_response()
    .status()
}

fn published_member_removed_events(state: &AppState) -> Vec<NamedGroupMetadataEvent> {
    state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter_map(|(_, bytes)| serde_json::from_slice::<NamedGroupMetadataEvent>(bytes).ok())
        .filter(|ev| matches!(ev, NamedGroupMetadataEvent::MemberRemoved { .. }))
        .collect()
}

/// Apply test 1 (reported #2986 bug): owner removes C, then receives admin B's
/// self-leave sealed on the parent state before C's removal. B ends up removed
/// by the owner, the head moves by +1, and no fork quarantine or evidence is set.
#[tokio::test]
async fn issue2986_reported_bug_displaced_admin_self_leave_is_committed_without_quarantine(
) -> Result<()> {
    let (owner_state, _dir) = make_node_state().await?;
    let owner_hex = hex_of_state(&owner_state);
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "2986".repeat(16);

    let parent = setup_public_open_group(
        &owner_state,
        &group_id,
        &[
            (&b_kp, x0x::groups::GroupRole::Admin),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
    )
    .await?;

    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );
    let rev_after_c_removal = owner_state
        .named_groups
        .read()
        .await
        .get(&group_id)
        .context("group after C removal")?
        .state_revision;
    assert_eq!(rev_after_c_removal, parent.state_revision + 1);

    owner_state
        .named_group_test_recorders
        .direct_deliveries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();

    let leave_event = sign_self_leave(&owner_state, &parent, &b_kp, now_millis_u64()).await?;
    let _ =
        apply_named_group_metadata_event(&owner_state, leave_event, b_kp.agent_id(), true, None)
            .await;

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained on owner")?;
    assert!(!live.has_active_member(&b_hex));
    assert!(!live.has_active_member(&c_hex));
    assert_eq!(live.state_revision, rev_after_c_removal + 1);
    assert!(!live.is_fork_quarantined());
    assert!(!fork_evidence_already_recorded(live));
    let b_row = live.members_v2.get(&b_hex).context("B member row")?;
    assert_eq!(b_row.state, x0x::groups::GroupMemberState::Removed);
    assert_eq!(b_row.removed_by.as_deref(), Some(owner_hex.as_str()));

    // Follow-up removal must NOT be sent directly to the leaver B.
    let direct_to_leaver = owner_state
        .named_group_test_recorders
        .direct_deliveries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .any(|(recipient, _, kind, _)| {
            recipient.eq_ignore_ascii_case(&b_hex) && *kind == "member_removed"
        });
    assert!(
        !direct_to_leaver,
        "follow-up removal must not be addressed to the leaver (who already left)"
    );
    Ok(())
}

/// Apply test 2: same race with B as a plain member.
#[tokio::test]
async fn issue2986_displaced_plain_member_self_leave_is_committed() -> Result<()> {
    let (owner_state, _dir) = make_node_state().await?;
    let owner_hex = hex_of_state(&owner_state);
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "2987".repeat(16);

    let parent = setup_public_open_group(
        &owner_state,
        &group_id,
        &[
            (&b_kp, x0x::groups::GroupRole::Member),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
    )
    .await?;

    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );
    owner_state
        .named_group_test_recorders
        .direct_deliveries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();

    let leave_event = sign_self_leave(&owner_state, &parent, &b_kp, now_millis_u64()).await?;
    let _ =
        apply_named_group_metadata_event(&owner_state, leave_event, b_kp.agent_id(), true, None)
            .await;

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(!live.has_active_member(&b_hex));
    assert_eq!(live.state_revision, parent.state_revision + 2);
    assert!(!live.is_fork_quarantined());
    assert!(!fork_evidence_already_recorded(live));
    assert_eq!(
        live.members_v2
            .get(&b_hex)
            .and_then(|m| m.removed_by.as_deref()),
        Some(owner_hex.as_str())
    );
    Ok(())
}

/// Fable condition 1: owner-certified group with invite lineage — plain member
/// displaced self-leave must NOT record `unauthorized_signer` fork evidence or
/// quarantine, and must be committed by the owner.
#[tokio::test]
async fn issue2986_owner_certified_plain_member_displaced_self_leave_no_quarantine() -> Result<()> {
    let (owner_state, _dir, owner_user) = make_owner_certified_node_state([0x91u8; 32]).await?;
    let owner_hex = hex_of_state(&owner_state);
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "2988".repeat(16);

    let parent = setup_owner_certified_group(
        &owner_state,
        &owner_user,
        &group_id,
        &[
            (&b_kp, x0x::groups::GroupRole::Member),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
        true,
    )
    .await?;

    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );
    owner_state
        .named_group_test_recorders
        .direct_deliveries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();

    let leave_event = sign_self_leave(&owner_state, &parent, &b_kp, now_millis_u64()).await?;
    let _ =
        apply_named_group_metadata_event(&owner_state, leave_event, b_kp.agent_id(), true, None)
            .await;

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(!live.has_active_member(&b_hex));
    assert_eq!(live.state_revision, parent.state_revision + 2);
    assert!(!live.is_fork_quarantined());
    assert!(!fork_evidence_already_recorded(live));
    assert_eq!(
        live.members_v2
            .get(&b_hex)
            .and_then(|m| m.removed_by.as_deref()),
        Some(owner_hex.as_str())
    );
    Ok(())
}

/// Fable condition 1: owner-certified group with invite lineage — admin
/// displaced self-leave must NOT quarantine or record fork evidence, and must
/// be committed by the remaining admin.
#[tokio::test]
async fn issue2986_owner_certified_admin_displaced_self_leave_no_quarantine() -> Result<()> {
    let (owner_state, _dir, owner_user) = make_owner_certified_node_state([0x92u8; 32]).await?;
    let owner_hex = hex_of_state(&owner_state);
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "2989".repeat(16);

    let parent = setup_owner_certified_group(
        &owner_state,
        &owner_user,
        &group_id,
        &[
            (&b_kp, x0x::groups::GroupRole::Admin),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
        true,
    )
    .await?;

    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );
    owner_state
        .named_group_test_recorders
        .direct_deliveries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();

    let leave_event = sign_self_leave(&owner_state, &parent, &b_kp, now_millis_u64()).await?;
    let _ =
        apply_named_group_metadata_event(&owner_state, leave_event, b_kp.agent_id(), true, None)
            .await;

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(!live.has_active_member(&b_hex));
    assert_eq!(live.state_revision, parent.state_revision + 2);
    assert!(!live.is_fork_quarantined());
    assert!(!fork_evidence_already_recorded(live));
    assert_eq!(
        live.members_v2
            .get(&b_hex)
            .and_then(|m| m.removed_by.as_deref()),
        Some(owner_hex.as_str())
    );
    Ok(())
}

/// Apply test 3: delivering the same displaced self-leave three times produces
/// exactly one removal commit.
#[tokio::test]
async fn issue2986_duplicate_displaced_leave_commits_at_most_once() -> Result<()> {
    let (owner_state, _dir) = make_node_state().await?;
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "2990".repeat(16);

    let parent = setup_public_open_group(
        &owner_state,
        &group_id,
        &[
            (&b_kp, x0x::groups::GroupRole::Admin),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
    )
    .await?;

    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );
    owner_state
        .named_group_test_recorders
        .direct_deliveries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();

    let leave_event = sign_self_leave(&owner_state, &parent, &b_kp, now_millis_u64()).await?;

    for _ in 0..3 {
        let _ = apply_named_group_metadata_event(
            &owner_state,
            leave_event.clone(),
            b_kp.agent_id(),
            true,
            None,
        )
        .await;
    }

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(!live.has_active_member(&b_hex));
    assert_eq!(
        live.state_revision,
        parent.state_revision + 2,
        "three deliveries of the same displaced leave must produce exactly one follow-up commit"
    );
    assert!(!live.is_fork_quarantined());
    assert!(!fork_evidence_already_recorded(live));
    Ok(())
}

/// Apply test 4: two admins remain; only the chosen one (signer of displacing
/// commit) signs, and the other accepts its follow-up commit without quarantining.
#[tokio::test]
async fn issue2986_two_remaining_admins_only_chosen_admin_signs_and_other_converges() -> Result<()>
{
    let (admin1_state, _dir1) = make_node_state().await?;
    let (admin2_state, _dir2) = make_node_state().await?;
    let admin1_kp = admin1_state.agent.identity().agent_keypair();
    let admin2_kp = admin2_state.agent.identity().agent_keypair();
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "2991".repeat(16);

    let parent = setup_public_open_group(
        &admin1_state,
        &group_id,
        &[
            (admin2_kp, x0x::groups::GroupRole::Admin),
            (&b_kp, x0x::groups::GroupRole::Admin),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
    )
    .await?;
    persist_group_on(&admin2_state, &group_id, parent.clone()).await?;

    // Admin 1 removes C -> displacing commit is signed by Admin 1.
    assert_eq!(
        remove_member_via_route(&admin1_state, &group_id, &c_hex).await,
        StatusCode::OK
    );
    let c_removal = published_member_removed_events(&admin1_state)
        .pop()
        .context("C removal event")?;
    let applied_c = apply_named_group_metadata_event(
        &admin2_state,
        c_removal,
        admin1_kp.agent_id(),
        true,
        None,
    )
    .await;
    assert!(applied_c.accepted);

    let leave_event = sign_self_leave(&admin1_state, &parent, &b_kp, now_millis_u64()).await?;

    // Admin 2 receives the displaced leave first: must NOT sign and must NOT quarantine.
    let _ = apply_named_group_metadata_event(
        &admin2_state,
        leave_event.clone(),
        b_kp.agent_id(),
        true,
        None,
    )
    .await;
    {
        let groups = admin2_state.named_groups.read().await;
        let a2 = groups.get(&group_id).context("admin2 group")?;
        assert_eq!(a2.state_revision, parent.state_revision + 1);
        assert!(a2.has_active_member(&b_hex));
        assert!(!a2.is_fork_quarantined());
        assert!(!fork_evidence_already_recorded(a2));
    }

    // Admin 1 (chosen actor) receives the displaced leave and commits B's removal.
    let _ =
        apply_named_group_metadata_event(&admin1_state, leave_event, b_kp.agent_id(), true, None)
            .await;
    let followup = published_member_removed_events(&admin1_state)
        .into_iter()
        .find(|ev| matches!(ev, NamedGroupMetadataEvent::MemberRemoved { agent_id, .. } if agent_id == &b_hex))
        .context("follow-up removal published by admin1")?;

    // Admin 2 applies Admin 1's follow-up removal and converges.
    let applied_followup =
        apply_named_group_metadata_event(&admin2_state, followup, admin1_kp.agent_id(), true, None)
            .await;
    assert!(applied_followup.accepted);

    let a1_head = admin1_state
        .named_groups
        .read()
        .await
        .get(&group_id)
        .context("a1")?
        .state_hash
        .clone();
    let a2_groups = admin2_state.named_groups.read().await;
    let a2 = a2_groups.get(&group_id).context("a2")?;
    assert_eq!(a2.state_hash, a1_head);
    assert!(!a2.has_active_member(&b_hex));
    assert!(!a2.is_fork_quarantined());
    Ok(())
}

/// Apply test 5: when the displacing signer is gone, the lowest active admin
/// (excluding the leaver) signs and the other remaining admin waits and accepts.
#[tokio::test]
async fn issue2986_displacing_signer_gone_falls_back_to_lowest_active_admin() -> Result<()> {
    let (s1, _d1) = make_node_state().await?;
    let (s2, _d2) = make_node_state().await?;
    let (low_state, high_state) = if s1.agent.agent_id().as_bytes() < s2.agent.agent_id().as_bytes()
    {
        (s1, s2)
    } else {
        (s2, s1)
    };
    let low_kp = low_state.agent.identity().agent_keypair();
    let high_kp = high_state.agent.identity().agent_keypair();
    let displacing_admin_kp = AgentKeypair::generate()?;
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let group_id = "2992".repeat(16);

    let mut info = setup_public_open_group(
        &low_state,
        &group_id,
        &[
            (high_kp, x0x::groups::GroupRole::Admin),
            (&displacing_admin_kp, x0x::groups::GroupRole::Admin),
            (&b_kp, x0x::groups::GroupRole::Admin),
        ],
    )
    .await?;
    let parent = info.clone();

    // Displacing admin seals rev 2 (metadata rename), then leaves/is removed at rev 3.
    let now_ms = now_millis_u64();
    info.name = "renamed-by-displacing-admin".to_string();
    info.seal_commit(&displacing_admin_kp, now_ms)?;
    info.remove_member(&hex_of_kp(&displacing_admin_kp), Some(hex_of_kp(low_kp)));
    info.seal_commit(low_kp, now_ms + 10)?;

    persist_group_on(&low_state, &group_id, info.clone()).await?;
    persist_group_on(&high_state, &group_id, info).await?;

    let leave_event = sign_self_leave(&low_state, &parent, &b_kp, now_ms + 20).await?;

    // Higher active admin must NOT sign and must NOT quarantine.
    let _ = apply_named_group_metadata_event(
        &high_state,
        leave_event.clone(),
        b_kp.agent_id(),
        true,
        None,
    )
    .await;
    {
        let groups = high_state.named_groups.read().await;
        let high = groups.get(&group_id).context("high")?;
        assert_eq!(high.state_revision, parent.state_revision + 2);
        assert!(high.has_active_member(&b_hex));
        assert!(!high.is_fork_quarantined());
        assert!(!fork_evidence_already_recorded(high));
    }

    // Lowest active admin MUST sign the follow-up removal.
    let _ = apply_named_group_metadata_event(&low_state, leave_event, b_kp.agent_id(), true, None)
        .await;
    let followup = published_member_removed_events(&low_state)
        .into_iter()
        .find(|ev| matches!(ev, NamedGroupMetadataEvent::MemberRemoved { agent_id, .. } if agent_id == &b_hex))
        .context("follow-up removal from lowest admin")?;

    let applied =
        apply_named_group_metadata_event(&high_state, followup, low_kp.agent_id(), true, None)
            .await;
    assert!(applied.accepted);
    assert!(!high_state
        .named_groups
        .read()
        .await
        .get(&group_id)
        .context("high after followup")?
        .has_active_member(&b_hex));
    Ok(())
}

/// Fable condition 3: when the leaver itself signed the displacing commit,
/// Rule 1 excludes the leaver and Rule 2 picks the lowest remaining admin.
#[tokio::test]
async fn issue2986_leaver_signed_displacing_commit_is_excluded_from_writer_rule() -> Result<()> {
    let (owner_state, _dir) = make_node_state().await?;
    let owner_hex = hex_of_state(&owner_state);
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let group_id = "2993".repeat(16);

    let mut info = setup_public_open_group(
        &owner_state,
        &group_id,
        &[(&b_kp, x0x::groups::GroupRole::Admin)],
    )
    .await?;
    let parent = info.clone();
    let now_ms = now_millis_u64();

    // B (the leaver) signed the displacing commit at rev 2.
    info.name = "renamed-by-b".to_string();
    info.seal_commit(&b_kp, now_ms)?;
    persist_group_on(&owner_state, &group_id, info).await?;

    let leave_event = sign_self_leave(&owner_state, &parent, &b_kp, now_ms + 10).await?;
    let _ =
        apply_named_group_metadata_event(&owner_state, leave_event, b_kp.agent_id(), true, None)
            .await;

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(!live.has_active_member(&b_hex));
    assert_eq!(live.state_revision, parent.state_revision + 2);
    assert!(!live.is_fork_quarantined());
    assert!(!fork_evidence_already_recorded(live));
    assert_eq!(
        live.members_v2
            .get(&b_hex)
            .and_then(|m| m.removed_by.as_deref()),
        Some(owner_hex.as_str())
    );
    Ok(())
}

/// Apply test 6: a plain member receiving the losing leave makes no commit,
/// does not quarantine, and accepts the admin's follow-up removal.
#[tokio::test]
async fn issue2986_plain_member_ignores_displaced_leave_without_quarantine_and_accepts_followup(
) -> Result<()> {
    let (owner_state, _dir_o) = make_node_state().await?;
    let (member_state, _dir_m) = make_node_state().await?;
    let owner_kp = owner_state.agent.identity().agent_keypair();
    let member_kp = member_state.agent.identity().agent_keypair();
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "2994".repeat(16);

    let parent = setup_public_open_group(
        &owner_state,
        &group_id,
        &[
            (member_kp, x0x::groups::GroupRole::Member),
            (&b_kp, x0x::groups::GroupRole::Admin),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
    )
    .await?;
    persist_group_on(&member_state, &group_id, parent.clone()).await?;

    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );
    let c_removal = published_member_removed_events(&owner_state)
        .pop()
        .context("C removal")?;
    assert!(
        apply_named_group_metadata_event(
            &member_state,
            c_removal,
            owner_kp.agent_id(),
            true,
            None,
        )
        .await
        .accepted
    );

    owner_state
        .named_group_test_recorders
        .direct_deliveries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();

    let leave_event = sign_self_leave(&owner_state, &parent, &b_kp, now_millis_u64()).await?;

    // Plain member sees the displaced leave: no commit, no quarantine.
    let _ = apply_named_group_metadata_event(
        &member_state,
        leave_event.clone(),
        b_kp.agent_id(),
        true,
        None,
    )
    .await;
    {
        let groups = member_state.named_groups.read().await;
        let m = groups.get(&group_id).context("member group")?;
        assert_eq!(m.state_revision, parent.state_revision + 1);
        assert!(m.has_active_member(&b_hex));
        assert!(!m.is_fork_quarantined());
        assert!(!fork_evidence_already_recorded(m));
    }

    // Owner commits the follow-up removal; plain member applies it cleanly.
    let _ =
        apply_named_group_metadata_event(&owner_state, leave_event, b_kp.agent_id(), true, None)
            .await;
    let followup = published_member_removed_events(&owner_state)
        .into_iter()
        .find(|ev| matches!(ev, NamedGroupMetadataEvent::MemberRemoved { agent_id, .. } if agent_id == &b_hex))
        .context("follow-up removal")?;
    assert!(
        apply_named_group_metadata_event(&member_state, followup, owner_kp.agent_id(), true, None)
            .await
            .accepted
    );
    let m_groups = member_state.named_groups.read().await;
    let m = m_groups.get(&group_id).context("member after followup")?;
    assert!(!m.has_active_member(&b_hex));
    assert!(!m.is_fork_quarantined());
    Ok(())
}

/// Apply test 7: two members leave from the same parent; both end up removed.
#[tokio::test]
async fn issue2986_two_displaced_leaves_from_same_parent_both_removed() -> Result<()> {
    let (owner_state, _dir) = make_node_state().await?;
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let d_kp = AgentKeypair::generate()?;
    let d_hex = hex_of_kp(&d_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "2995".repeat(16);

    let parent = setup_public_open_group(
        &owner_state,
        &group_id,
        &[
            (&b_kp, x0x::groups::GroupRole::Admin),
            (&d_kp, x0x::groups::GroupRole::Member),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
    )
    .await?;

    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );
    let now_ms = now_millis_u64();
    let leave_b = sign_self_leave(&owner_state, &parent, &b_kp, now_ms).await?;
    let leave_d = sign_self_leave(&owner_state, &parent, &d_kp, now_ms + 1).await?;

    let _ =
        apply_named_group_metadata_event(&owner_state, leave_b, b_kp.agent_id(), true, None).await;
    let _ =
        apply_named_group_metadata_event(&owner_state, leave_d, d_kp.agent_id(), true, None).await;

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(!live.has_active_member(&b_hex));
    assert!(!live.has_active_member(&d_hex));
    assert!(!live.has_active_member(&c_hex));
    assert_eq!(live.state_revision, parent.state_revision + 3);
    assert!(!live.is_fork_quarantined());
    assert!(!fork_evidence_already_recorded(live));
    Ok(())
}

/// Apply test 8: when the leaver is the only admin left after the race, no
/// commit is made and the last-admin rule holds.
#[tokio::test]
async fn issue2986_leaver_is_sole_remaining_admin_keeps_last_admin_invariant() -> Result<()> {
    let (member_state, _dir) = make_node_state().await?;
    let member_kp = member_state.agent.identity().agent_keypair();
    let a_kp = AgentKeypair::generate()?;
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let group_id = "2996".repeat(16);

    let now_ms = now_millis_u64();
    let mut info = x0x::groups::GroupInfo::with_policy(
        "last-admin-race".to_string(),
        String::new(),
        a_kp.agent_id(),
        group_id.clone(),
        x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
    );
    info.roster_revision = 1;
    info.add_member(
        b_hex.clone(),
        x0x::groups::GroupRole::Admin,
        Some(hex_of_kp(&a_kp)),
        None,
    );
    info.add_member(
        hex_of_kp(member_kp),
        x0x::groups::GroupRole::Member,
        Some(hex_of_kp(&a_kp)),
        None,
    );
    info.seal_commit(&a_kp, now_ms)?;
    let parent = info.clone();

    // Displacing commit: A leaves, so B is now the sole active admin at rev 2.
    info.remove_member(&hex_of_kp(&a_kp), Some(hex_of_kp(&a_kp)));
    info.seal_commit(&a_kp, now_ms + 10)?;
    persist_group_on(&member_state, &group_id, info).await?;

    // B's displaced self-leave (signed on parent rev 1) arrives.
    let leave_b = sign_self_leave(&member_state, &parent, &b_kp, now_ms + 20).await?;
    let _ =
        apply_named_group_metadata_event(&member_state, leave_b, b_kp.agent_id(), true, None).await;

    let groups = member_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(
        live.has_active_member(&b_hex),
        "sole remaining admin must remain active"
    );
    assert_eq!(live.state_revision, parent.state_revision + 1);
    assert!(!live.is_fork_quarantined());
    assert!(!fork_evidence_already_recorded(live));
    Ok(())
}

/// Apply test 9: GSS group follow-up removal rotates the shared secret and
/// delivers the new secret envelope to remaining members.
#[tokio::test]
async fn issue2986_gss_displaced_self_leave_rotates_secret_for_survivors() -> Result<()> {
    let (owner_state, _dir_o) = make_node_state().await?;
    let (survivor_state, _dir_s) = make_node_state().await?;
    let owner_kp = owner_state.agent.identity().agent_keypair();
    let owner_hex = hex_of_kp(owner_kp);
    let survivor_kp = survivor_state.agent.identity().agent_keypair();
    let survivor_hex = hex_of_kp(survivor_kp);
    let survivor_kem_b64 = BASE64.encode(&survivor_state.agent_kem_keypair.public_bytes);
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "2997".repeat(16);

    let now_ms = now_millis_u64();
    let mut info = x0x::groups::GroupInfo::with_policy(
        "gss-space".to_string(),
        String::new(),
        owner_kp.agent_id(),
        group_id.clone(),
        x0x::groups::GroupPolicyPreset::PrivateSecure.to_policy(),
    );
    assert_eq!(info.secure_plane, x0x::mls::SecureGroupPlane::Gss);
    info.roster_revision = 1;
    info.add_member(
        survivor_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(owner_hex.clone()),
        None,
    );
    info.set_member_kem_public_key(&survivor_hex, survivor_kem_b64);
    info.add_member(
        b_hex.clone(),
        x0x::groups::GroupRole::Admin,
        Some(owner_hex.clone()),
        None,
    );
    let b_kem_b64 =
        BASE64.encode(&x0x::groups::kem_envelope::AgentKemKeypair::generate()?.public_bytes);
    info.set_member_kem_public_key(&b_hex, b_kem_b64);
    info.add_member(
        c_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(owner_hex),
        None,
    );
    info.seal_commit(owner_kp, now_ms)?;
    let parent = info.clone();
    persist_group_on(&owner_state, &group_id, info).await?;

    // Owner removes C -> secret_epoch 0 -> 1.
    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );
    let epoch_after_c = owner_state
        .named_groups
        .read()
        .await
        .get(&group_id)
        .context("after C removal")?
        .secret_epoch;
    assert_eq!(epoch_after_c, 1);

    // Clear recorded shares before testing the displaced self-leave follow-up.
    owner_state
        .named_group_test_recorders
        .secure_share_scheduled
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();

    let leave_b = sign_self_leave(&owner_state, &parent, &b_kp, now_ms + 50).await?;
    let _ =
        apply_named_group_metadata_event(&owner_state, leave_b, b_kp.agent_id(), true, None).await;

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(!live.has_active_member(&b_hex));
    assert_eq!(
        live.secret_epoch, 2,
        "GSS follow-up removal must rotate secret_epoch"
    );
    assert!(!live.is_fork_quarantined());

    let shares = owner_state
        .named_group_test_recorders
        .secure_share_scheduled
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert!(
        shares
            .iter()
            .any(|(gid, recipient, _)| gid == live.stable_group_id() && recipient == &survivor_hex),
        "remaining survivor must receive the rotated GSS share envelope"
    );
    assert!(
        !shares.iter().any(|(_, recipient, _)| recipient == &b_hex),
        "leaver B must not receive the rotated GSS share"
    );
    Ok(())
}

/// Fable condition 4: an old displaced self-leave (past the age bound) is NOT
/// acted on, and is still NOT treated as fork evidence.
#[tokio::test]
async fn issue2986_old_displaced_self_leave_is_not_acted_on_and_not_fork_evidence() -> Result<()> {
    let (owner_state, _dir) = make_node_state().await?;
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "2998".repeat(16);

    let parent = setup_public_open_group(
        &owner_state,
        &group_id,
        &[
            (&b_kp, x0x::groups::GroupRole::Admin),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
    )
    .await?;

    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );

    let stale_ts = now_millis_u64().saturating_sub(DISPLACED_SELF_LEAVE_MAX_AGE_MS + 60_000);
    let old_leave = sign_self_leave(&owner_state, &parent, &b_kp, stale_ts).await?;
    let _ = apply_named_group_metadata_event(&owner_state, old_leave, b_kp.agent_id(), true, None)
        .await;

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(
        live.has_active_member(&b_hex),
        "old displaced self-leave must not trigger automatic removal"
    );
    assert_eq!(live.state_revision, parent.state_revision + 1);
    assert!(
        !live.is_fork_quarantined(),
        "old displaced self-leave must still not quarantine"
    );
    assert!(
        !fork_evidence_already_recorded(live),
        "old displaced self-leave must still not record fork evidence"
    );
    Ok(())
}

/// Invariant 7 / Fable condition 2: an already quarantined group is not changed
/// by a displaced self-leave.
#[tokio::test]
async fn issue2986_already_quarantined_group_ignores_displaced_self_leave() -> Result<()> {
    let (owner_state, _dir) = make_node_state().await?;
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "2999".repeat(16);

    let parent = setup_public_open_group(
        &owner_state,
        &group_id,
        &[
            (&b_kp, x0x::groups::GroupRole::Admin),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
    )
    .await?;

    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );

    // Pre-quarantine the group on owner.
    {
        let mut info = owner_state
            .named_groups
            .read()
            .await
            .get(&group_id)
            .cloned()
            .context("group")?;
        let head_commit = info
            .commit_log
            .last()
            .context("head commit")?
            .commit
            .clone();
        info.fork_quarantine = Some(x0x::groups::ForkQuarantine {
            revision: info.state_revision,
            state_hash: "aa".repeat(32),
            committed_by: b_hex.clone(),
            observed_at_ms: now_millis_u64(),
            snapshot: x0x::groups::ForkSnapshot {
                terminal_commit: head_commit.clone(),
                conflicting_commit: head_commit,
                classification: None,
            },
            no_anchor: true,
        });
        persist_group_on(&owner_state, &group_id, info).await?;
    }

    owner_state
        .named_group_test_recorders
        .direct_deliveries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();

    let leave_event = sign_self_leave(&owner_state, &parent, &b_kp, now_millis_u64()).await?;
    let _ =
        apply_named_group_metadata_event(&owner_state, leave_event, b_kp.agent_id(), true, None)
            .await;

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(live.has_active_member(&b_hex));
    assert_eq!(live.state_revision, parent.state_revision + 1);
    assert!(live.is_fork_quarantined());
    Ok(())
}

/// Invariant 6: a conflicting admin commit that changes anything besides its
/// signer's own seat (e.g., also renames the group) still records fork evidence
/// and quarantines the group.
#[tokio::test]
async fn issue2986_real_fork_with_extra_change_still_quarantines() -> Result<()> {
    let (owner_state, _dir) = make_node_state().await?;
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "29a0".repeat(16);

    let parent = setup_public_open_group(
        &owner_state,
        &group_id,
        &[
            (&b_kp, x0x::groups::GroupRole::Admin),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
    )
    .await?;

    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );

    // B crafts a self-leave commit that ALSO mutates metadata (name).
    let mut forged = parent.clone();
    forged.roster_revision = forged.roster_revision.saturating_add(1);
    forged.name = "forked-name".to_string();
    forged.remove_member(&b_hex, Some(b_hex.clone()));
    let commit =
        seal_commit_owner_certified(&owner_state, &mut forged, &b_kp, now_millis_u64()).await?;
    let forged_event = NamedGroupMetadataEvent::MemberRemoved {
        target_key_package_b64: None,
        group_id: parent.stable_group_id().to_string(),
        revision: forged.roster_revision,
        actor: b_hex.clone(),
        agent_id: b_hex.clone(),
        treekem_commit_b64: None,
        treekem_epoch: None,
        secret_epoch: None,
        commit: Some(commit),
    };

    let _ =
        apply_named_group_metadata_event(&owner_state, forged_event, b_kp.agent_id(), true, None)
            .await;

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(
        live.is_fork_quarantined(),
        "a conflicting commit with extra changes must still trigger fork quarantine"
    );
    assert!(live.has_active_member(&b_hex));
    assert_eq!(live.state_revision, parent.state_revision + 1);
    Ok(())
}

/// Scope check: TreeKEM groups remain out of scope for Parts 1 & 2 and keep
/// today's behaviour (no follow-up removal, fork quarantine set on admin conflict).
#[tokio::test]
async fn issue2986_treekem_group_keeps_existing_behaviour() -> Result<()> {
    let (owner_state, _dir) = make_node_state().await?;
    let owner_kp = owner_state.agent.identity().agent_keypair();
    let owner_hex = hex_of_kp(owner_kp);
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "29a1".repeat(16);

    let now_ms = now_millis_u64();
    let mut info = x0x::groups::GroupInfo::with_policy(
        "treekem-space".to_string(),
        String::new(),
        owner_kp.agent_id(),
        group_id.clone(),
        x0x::groups::GroupPolicyPreset::PrivateSecure.to_policy(),
    );
    info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    info.roster_revision = 1;
    info.add_member(
        b_hex.clone(),
        x0x::groups::GroupRole::Admin,
        Some(owner_hex.clone()),
        None,
    );
    info.add_member(
        c_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(owner_hex),
        None,
    );
    info.seal_commit(owner_kp, now_ms)?;
    let parent = info.clone();

    info.remove_member(&c_hex, Some(hex_of_kp(owner_kp)));
    info.seal_commit(owner_kp, now_ms + 10)?;
    persist_group_on(&owner_state, &group_id, info).await?;

    let leave_event = sign_self_leave(&owner_state, &parent, &b_kp, now_ms + 20).await?;
    let _ =
        apply_named_group_metadata_event(&owner_state, leave_event, b_kp.agent_id(), true, None)
            .await;

    let groups = owner_state.named_groups.read().await;
    let live = groups.get(&group_id).context("group retained")?;
    assert!(
        live.has_active_member(&b_hex),
        "TreeKEM displaced self-leave must not run the non-TreeKEM follow-up"
    );
    assert!(
        live.is_fork_quarantined(),
        "TreeKEM admin conflict keeps today's fork quarantine behaviour"
    );
    Ok(())
}

/// Part 3 resend test: schedule on sends all attempts; empty schedule sends none;
/// rejoining (group re-installed, pending invite join, or pending open-join)
/// stops all further attempts; shutdown stops all further attempts.
#[tokio::test(start_paused = true)]
async fn issue2986_self_leave_redelivery_fires_on_schedule_and_stops_on_rejoin_or_shutdown(
) -> Result<()> {
    let (leaver_state, _dir) = make_node_state().await?;
    let leaver_kp = leaver_state.agent.identity().agent_keypair();
    let leaver_hex = hex_of_kp(leaver_kp);
    let peer_kp = AgentKeypair::generate()?;
    let peer_hex = hex_of_kp(&peer_kp);
    let group_id = "29a2".repeat(16);

    let mut delivery_roster = x0x::groups::GroupInfo::with_policy(
        "resend-space".to_string(),
        String::new(),
        peer_kp.agent_id(),
        group_id.clone(),
        x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
    );
    delivery_roster.roster_revision = 1;
    delivery_roster.add_member(
        leaver_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(peer_hex.clone()),
        None,
    );
    delivery_roster.seal_commit(&peer_kp, now_millis_u64())?;
    let leave_event =
        sign_self_leave(&leaver_state, &delivery_roster, leaver_kp, now_millis_u64()).await?;

    // 1. Empty schedule (schedule off): zero resends fire.
    spawn_group_control_event_redelivery_with_schedule(
        &leaver_state,
        &delivery_roster.metadata_topic,
        &delivery_roster,
        &leave_event,
        &[],
        Vec::new(),
    );
    tokio::time::advance(Duration::from_secs(65)).await;
    tokio::task::yield_now().await;
    assert_eq!(published_member_removed_events(&leaver_state).len(), 0);

    // 2. Active schedule without rejoin: all 3 attempts fire.
    spawn_group_control_event_redelivery_with_schedule(
        &leaver_state,
        &delivery_roster.metadata_topic,
        &delivery_roster,
        &leave_event,
        &[],
        vec![
            Duration::from_secs(6),
            Duration::from_secs(15),
            Duration::from_secs(30),
        ],
    );
    // Let the spawned task capture `start` and park on its first sleep before
    // advancing virtual time.
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    for step in [6, 9, 15] {
        tokio::time::advance(Duration::from_secs(step)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(
        published_member_removed_events(&leaver_state).len(),
        3,
        "all scheduled resend attempts must fire while group remains left"
    );

    // 3. Rejoin (group re-appears in named_groups) before second attempt: stops schedule.
    leaver_state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
    spawn_group_control_event_redelivery_with_schedule(
        &leaver_state,
        &delivery_roster.metadata_topic,
        &delivery_roster,
        &leave_event,
        &[],
        vec![
            Duration::from_secs(6),
            Duration::from_secs(15),
            Duration::from_secs(30),
        ],
    );
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(6)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(published_member_removed_events(&leaver_state).len(), 1);

    // Rejoin by restoring the group record locally.
    leaver_state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), delivery_roster.clone());
    tokio::time::advance(Duration::from_secs(60)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        published_member_removed_events(&leaver_state).len(),
        1,
        "rejoining must stop all subsequent self-leave resends"
    );
    leaver_state.named_groups.write().await.remove(&group_id);

    // 4. Pending open-join also stops subsequent resends.
    leaver_state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
    assert!(record_pending_open_join(
        &leaver_state,
        delivery_roster.stable_group_id(),
        peer_kp.agent_id(),
    ));
    spawn_group_control_event_redelivery_with_schedule(
        &leaver_state,
        &delivery_roster.metadata_topic,
        &delivery_roster,
        &leave_event,
        &[],
        vec![Duration::from_secs(6), Duration::from_secs(15)],
    );
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    for step in [6, 9] {
        tokio::time::advance(Duration::from_secs(step)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(
        published_member_removed_events(&leaver_state).len(),
        0,
        "a pending open-join must suppress further self-leave resends"
    );
    clear_pending_open_join(
        &leaver_state,
        delivery_roster.stable_group_id(),
        peer_kp.agent_id(),
    );

    // 5. Pending invite join (`pending_join_attempts`) also stops subsequent resends.
    leaver_state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
    let attempt_key = join_result_key(delivery_roster.stable_group_id(), &leaver_hex);
    leaver_state
        .pending_join_attempts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(
            attempt_key.clone(),
            PendingJoinAttempt {
                attempt_id: "attempt-2986".to_string(),
                local_group_key: group_id.clone(),
                invite_fingerprint: "fp-2986".to_string(),
                invite_group_id: delivery_roster.stable_group_id().to_string(),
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
    spawn_group_control_event_redelivery_with_schedule(
        &leaver_state,
        &delivery_roster.metadata_topic,
        &delivery_roster,
        &leave_event,
        &[],
        vec![Duration::from_secs(6), Duration::from_secs(15)],
    );
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    for step in [6, 9] {
        tokio::time::advance(Duration::from_secs(step)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(
        published_member_removed_events(&leaver_state).len(),
        0,
        "a pending invite join must suppress further self-leave resends"
    );
    leaver_state
        .pending_join_attempts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&attempt_key);

    // 6. Shutdown cancels the schedule while parked before any attempt fires.
    leaver_state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
    spawn_group_control_event_redelivery_with_schedule(
        &leaver_state,
        &delivery_roster.metadata_topic,
        &delivery_roster,
        &leave_event,
        &[],
        vec![Duration::from_secs(6), Duration::from_secs(15)],
    );
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    leaver_state.shutdown_started.cancel();
    for step in [6, 9] {
        tokio::time::advance(Duration::from_secs(step)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(
        published_member_removed_events(&leaver_state).len(),
        0,
        "shutdown must terminate the self-leave resend schedule"
    );
    Ok(())
}

/// Fable blocking 1: both the HTTP `DELETE /groups/:id/members/:agent_id` route
/// and the displaced self-leave follow-up path must hold the group membership
/// lock through `remint_surviving_admins_after_admin_loss`, serializing any
/// concurrent group-membership operation until survivor re-minting finishes.
#[tokio::test]
async fn issue2986_membership_lock_held_through_admin_remint_on_http_and_followup_removal(
) -> Result<()> {
    async fn assert_remint_serialized_with_lock(
        state: &Arc<AppState>,
        group_id: &str,
        surviving_admin_kp: &AgentKeypair,
        expected_removal_rev: u64,
        trigger: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<()> {
        let surviving_admin_hex = hex_of_kp(surviving_admin_kp);
        let membership_lock = group_membership_lock(state, group_id).await;
        state
            .named_group_test_recorders
            .publish_bytes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();

        let trigger_handle = tokio::spawn(trigger);

        // Wait until the removal commit has been persisted and published
        // (i.e. strictly past `commit_non_treekem_member_removal_locked`,
        // inside `deliver_non_treekem_member_removal_locked`).
        let mut saw_locked_before_remint_complete = false;
        let observer = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let published_removal = !published_member_removed_events(state).is_empty();
                let current_rev = state
                    .named_groups
                    .read()
                    .await
                    .get(group_id)
                    .map(|g| g.state_revision)
                    .unwrap_or(0);
                if published_removal && current_rev == expected_removal_rev {
                    assert!(
                        membership_lock.try_lock().is_err(),
                        "membership lock must stay held after removal commit through remint_surviving_admins_after_admin_loss"
                    );
                    saw_locked_before_remint_complete = true;
                    break;
                }
                if current_rev > expected_removal_rev {
                    break;
                }
                tokio::task::yield_now().await;
            }
            // Wait for the membership lock just as a concurrent apply would.
            let _guard = membership_lock.lock().await;
            let groups = state.named_groups.read().await;
            let live = groups.get(group_id).context("group after lock acquire")?;
            assert_eq!(
                live.state_revision,
                expected_removal_rev + 1,
                "remint must complete and persist before the membership lock is released"
            );
            assert_eq!(live.delegation_floor, Some(expected_removal_rev));
            let reminted = live
                .minted_delegations
                .get(&surviving_admin_hex.to_ascii_lowercase())
                .context("surviving admin delegation must be re-minted before unlock")?;
            assert_eq!(reminted.granted_at_revision, expected_removal_rev);
            assert!(!live.is_fork_quarantined());
            assert!(!fork_evidence_already_recorded(live));
            Ok::<_, anyhow::Error>(())
        })
        .await;
        observer.context("observer timed out")??;
        trigger_handle.await.context("trigger task panicked")?;
        assert!(
            saw_locked_before_remint_complete,
            "observer must enter the post-removal / pre-remint window"
        );

        // A subsequent apply by the surviving admin on the post-remint head
        // succeeds cleanly without colliding with the re-mint commit.
        let mut renamed = state
            .named_groups
            .read()
            .await
            .get(group_id)
            .cloned()
            .context("post-remint group")?;
        renamed.name = "after-remint".to_string();
        let rename_commit = seal_commit_owner_certified(
            state,
            &mut renamed,
            surviving_admin_kp,
            now_millis_u64() + 100,
        )
        .await?;
        let rename_event = NamedGroupMetadataEvent::GroupMetadataUpdated {
            group_id: renamed.stable_group_id().to_string(),
            revision: renamed.roster_revision,
            actor: surviving_admin_hex,
            name: Some(renamed.name.clone()),
            description: Some(renamed.description.clone()),
            commit: Some(rename_commit),
        };
        let applied = apply_named_group_metadata_event(
            state,
            rename_event,
            surviving_admin_kp.agent_id(),
            true,
            None,
        )
        .await;
        assert!(applied.accepted);
        let groups = state.named_groups.read().await;
        let live = groups.get(group_id).context("post-rename group")?;
        assert_eq!(live.state_revision, expected_removal_rev + 2);
        assert!(!live.is_fork_quarantined());
        Ok(())
    }

    // Sub-case 1: existing HTTP removal route removing an admin while another
    // non-owner admin survives and requires delegation re-minting.
    {
        let (owner_state, _dir) = make_node_state().await?;
        let owner_kp = owner_state.agent.identity().agent_keypair();
        let b_kp = AgentKeypair::generate()?;
        let b_hex = hex_of_kp(&b_kp);
        let c_kp = AgentKeypair::generate()?;
        let c_hex = hex_of_kp(&c_kp);
        let group_id = "29a3".repeat(16);

        let now_ms = now_millis_u64();
        let mut info = setup_public_open_group(
            &owner_state,
            &group_id,
            &[
                (&b_kp, x0x::groups::GroupRole::Admin),
                (&c_kp, x0x::groups::GroupRole::Admin),
            ],
        )
        .await?;
        let initial_del = x0x::groups::CardDelegation::mint(
            owner_kp,
            info.stable_group_id(),
            &b_hex,
            info.state_revision,
            now_ms,
            x0x::groups::DEFAULT_DELEGATION_VALIDITY_MS,
        )?;
        info.max_minted_delegation_expires_at = Some(initial_del.expires_at);
        info.minted_delegations
            .insert(b_hex.to_ascii_lowercase(), initial_del);
        let base_rev = info.state_revision;
        persist_group_on(&owner_state, &group_id, info).await?;

        let trigger_state = Arc::clone(&owner_state);
        let trigger_gid = group_id.clone();
        let trigger_b = b_hex.clone();
        assert_remint_serialized_with_lock(
            &owner_state,
            &group_id,
            &c_kp,
            base_rev + 1,
            async move {
                assert_eq!(
                    remove_member_via_route(&trigger_state, &trigger_gid, &trigger_b).await,
                    StatusCode::OK
                );
            },
        )
        .await?;
        assert!(owner_state
            .named_groups
            .read()
            .await
            .get(&group_id)
            .context("http group")?
            .has_active_member(&c_hex));
    }

    // Sub-case 2: displaced self-leave follow-up path removing an admin while
    // another non-owner admin survives and requires delegation re-minting.
    {
        let (owner_state, _dir) = make_node_state().await?;
        let owner_kp = owner_state.agent.identity().agent_keypair();
        let b_kp = AgentKeypair::generate()?;
        let b_hex = hex_of_kp(&b_kp);
        let c_kp = AgentKeypair::generate()?;
        let d_kp = AgentKeypair::generate()?;
        let d_hex = hex_of_kp(&d_kp);
        let group_id = "29a4".repeat(16);

        let now_ms = now_millis_u64();
        let mut parent = setup_public_open_group(
            &owner_state,
            &group_id,
            &[
                (&b_kp, x0x::groups::GroupRole::Admin),
                (&c_kp, x0x::groups::GroupRole::Admin),
                (&d_kp, x0x::groups::GroupRole::Member),
            ],
        )
        .await?;
        let initial_del = x0x::groups::CardDelegation::mint(
            owner_kp,
            parent.stable_group_id(),
            &b_hex,
            parent.state_revision,
            now_ms,
            x0x::groups::DEFAULT_DELEGATION_VALIDITY_MS,
        )?;
        parent.max_minted_delegation_expires_at = Some(initial_del.expires_at);
        parent
            .minted_delegations
            .insert(b_hex.to_ascii_lowercase(), initial_del);
        persist_group_on(&owner_state, &group_id, parent.clone()).await?;

        // Owner removes plain member D (displacing commit at parent + 1).
        assert_eq!(
            remove_member_via_route(&owner_state, &group_id, &d_hex).await,
            StatusCode::OK
        );

        let leave_b = sign_self_leave(&owner_state, &parent, &b_kp, now_ms + 50).await?;
        let b_id = b_kp.agent_id();
        let trigger_state = Arc::clone(&owner_state);
        assert_remint_serialized_with_lock(
            &owner_state,
            &group_id,
            &c_kp,
            parent.state_revision + 2,
            async move {
                let _ = apply_named_group_metadata_event(&trigger_state, leave_b, b_id, true, None)
                    .await;
            },
        )
        .await?;
    }

    Ok(())
}

/// Helium blocking 1 / Neon blocking 1: a crafted self-leave carrying
/// `secret_epoch` or `target_key_package_b64` must never trigger the displaced
/// self-leave follow-up removal. Also pins fork-evidence outcomes:
/// - `secret_epoch` is rejected before commit apply, so neither a member nor an
///   admin signer records fork evidence.
/// - `target_key_package_b64` bypasses the displaced self-leave exemption and
///   falls through to commit apply: a plain member is not fork-authenticated
///   (no fork evidence), while a conflicting admin-signed commit records fork
///   evidence and quarantines the group without triggering a follow-up removal.
#[tokio::test]
async fn issue2986_crafted_self_leave_with_secret_epoch_or_key_package_does_not_trigger_followup(
) -> Result<()> {
    let (owner_state, _dir) = make_node_state().await?;
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let d_kp = AgentKeypair::generate()?;
    let d_hex = hex_of_kp(&d_kp);
    let group_id = "29a5".repeat(16);

    let parent = setup_public_open_group(
        &owner_state,
        &group_id,
        &[
            (&b_kp, x0x::groups::GroupRole::Member),
            (&c_kp, x0x::groups::GroupRole::Member),
            (&d_kp, x0x::groups::GroupRole::Admin),
        ],
    )
    .await?;
    assert_eq!(
        remove_member_via_route(&owner_state, &group_id, &c_hex).await,
        StatusCode::OK
    );

    // 1. Plain member crafted self-leave with `secret_epoch`: rejected before
    // commit apply, no removal and no fork evidence.
    let mut with_secret_epoch =
        sign_self_leave(&owner_state, &parent, &b_kp, now_millis_u64()).await?;
    if let NamedGroupMetadataEvent::MemberRemoved { secret_epoch, .. } = &mut with_secret_epoch {
        *secret_epoch = Some(1);
    }
    let _ = apply_named_group_metadata_event(
        &owner_state,
        with_secret_epoch,
        b_kp.agent_id(),
        true,
        None,
    )
    .await;
    {
        let groups = owner_state.named_groups.read().await;
        let live = groups.get(&group_id).context("group after secret_epoch")?;
        assert!(live.has_active_member(&b_hex));
        assert_eq!(live.state_revision, parent.state_revision + 1);
        assert!(!live.is_fork_quarantined());
        assert!(!fork_evidence_already_recorded(live));
    }

    // 2. Plain member crafted self-leave with `target_key_package_b64`: skips
    // displaced self-leave, falls through to commit apply where non-admin
    // signers do not authenticate fork evidence.
    let mut with_kp = sign_self_leave(&owner_state, &parent, &b_kp, now_millis_u64() + 1).await?;
    if let NamedGroupMetadataEvent::MemberRemoved {
        target_key_package_b64,
        ..
    } = &mut with_kp
    {
        *target_key_package_b64 = Some("AAAA".to_string());
    }
    let _ =
        apply_named_group_metadata_event(&owner_state, with_kp, b_kp.agent_id(), true, None).await;
    {
        let groups = owner_state.named_groups.read().await;
        let live = groups.get(&group_id).context("group after key_package")?;
        assert!(live.has_active_member(&b_hex));
        assert_eq!(live.state_revision, parent.state_revision + 1);
        assert!(!live.is_fork_quarantined());
        assert!(!fork_evidence_already_recorded(live));
    }

    // 3. Admin crafted self-leave with `secret_epoch`: still rejected before
    // commit apply, so no removal and no fork evidence.
    let mut admin_with_secret_epoch =
        sign_self_leave(&owner_state, &parent, &d_kp, now_millis_u64() + 2).await?;
    if let NamedGroupMetadataEvent::MemberRemoved { secret_epoch, .. } =
        &mut admin_with_secret_epoch
    {
        *secret_epoch = Some(1);
    }
    let _ = apply_named_group_metadata_event(
        &owner_state,
        admin_with_secret_epoch,
        d_kp.agent_id(),
        true,
        None,
    )
    .await;
    {
        let groups = owner_state.named_groups.read().await;
        let live = groups
            .get(&group_id)
            .context("group after admin secret_epoch")?;
        assert!(live.has_active_member(&d_hex));
        assert_eq!(live.state_revision, parent.state_revision + 1);
        assert!(!live.is_fork_quarantined());
        assert!(!fork_evidence_already_recorded(live));
    }

    // 4. Admin crafted self-leave with `target_key_package_b64`: skips the
    // displaced self-leave exemption and reaches normal commit apply, which
    // records authenticated fork evidence and quarantines the group without
    // triggering a follow-up removal.
    let mut admin_with_kp =
        sign_self_leave(&owner_state, &parent, &d_kp, now_millis_u64() + 3).await?;
    if let NamedGroupMetadataEvent::MemberRemoved {
        target_key_package_b64,
        ..
    } = &mut admin_with_kp
    {
        *target_key_package_b64 = Some("AAAA".to_string());
    }
    let _ =
        apply_named_group_metadata_event(&owner_state, admin_with_kp, d_kp.agent_id(), true, None)
            .await;
    {
        let groups = owner_state.named_groups.read().await;
        let live = groups
            .get(&group_id)
            .context("group after admin key_package")?;
        assert!(live.has_active_member(&d_hex));
        assert_eq!(live.state_revision, parent.state_revision + 1);
        assert!(
            live.is_fork_quarantined(),
            "admin-signed crafted self-leave carrying target_key_package_b64 must fall through to fork quarantine"
        );
        assert!(
            fork_evidence_already_recorded(live),
            "admin-signed crafted self-leave carrying target_key_package_b64 must record fork evidence"
        );
    }
    Ok(())
}

/// Route-level coverage for replay-after-remove-and-readd (continuous-active
/// guard) and future-skew age rejection: neither acts and neither records fork
/// evidence.
#[tokio::test]
async fn issue2986_replay_after_remove_and_readd_and_future_skew_do_not_act_or_quarantine(
) -> Result<()> {
    let (owner_state, _dir) = make_node_state().await?;
    let owner_kp = owner_state.agent.identity().agent_keypair();
    let owner_hex = hex_of_kp(owner_kp);
    let b_kp = AgentKeypair::generate()?;
    let b_hex = hex_of_kp(&b_kp);
    let c_kp = AgentKeypair::generate()?;
    let c_hex = hex_of_kp(&c_kp);
    let group_id = "29a6".repeat(16);

    let now_ms = now_millis_u64();
    let parent = setup_public_open_group(
        &owner_state,
        &group_id,
        &[
            (&b_kp, x0x::groups::GroupRole::Member),
            (&c_kp, x0x::groups::GroupRole::Member),
        ],
    )
    .await?;

    // Part A: B leaves from parent, but on owner B was removed at rev 2 and re-added at rev 3.
    let stale_leave = sign_self_leave(&owner_state, &parent, &b_kp, now_ms + 50).await?;
    let mut advanced = parent.clone();
    advanced.remove_member(&b_hex, Some(owner_hex.clone()));
    advanced.seal_commit(owner_kp, now_ms + 10)?;
    advanced.add_member(
        b_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(owner_hex),
        None,
    );
    advanced.seal_commit(owner_kp, now_ms + 20)?;
    persist_group_on(&owner_state, &group_id, advanced).await?;

    let _ =
        apply_named_group_metadata_event(&owner_state, stale_leave, b_kp.agent_id(), true, None)
            .await;
    {
        let groups = owner_state.named_groups.read().await;
        let live = groups.get(&group_id).context("group after readd")?;
        assert!(
            live.has_active_member(&b_hex),
            "re-added member must not be removed by stale displaced self-leave"
        );
        assert_eq!(live.state_revision, parent.state_revision + 2);
        assert!(!live.is_fork_quarantined());
        assert!(!fork_evidence_already_recorded(live));
    }

    // Part B: future-skewed displaced self-leave for C (continuously active)
    // is refused without fork evidence.
    let future_ts =
        now_millis_u64().saturating_add(DISPLACED_SELF_LEAVE_MAX_FUTURE_SKEW_MS + 60_000);
    let future_leave = sign_self_leave(&owner_state, &parent, &c_kp, future_ts).await?;
    let _ =
        apply_named_group_metadata_event(&owner_state, future_leave, c_kp.agent_id(), true, None)
            .await;
    {
        let groups = owner_state.named_groups.read().await;
        let live = groups.get(&group_id).context("group after future skew")?;
        assert!(live.has_active_member(&c_hex));
        assert_eq!(live.state_revision, parent.state_revision + 2);
        assert!(!live.is_fork_quarantined());
        assert!(!fork_evidence_already_recorded(live));
    }
    Ok(())
}
