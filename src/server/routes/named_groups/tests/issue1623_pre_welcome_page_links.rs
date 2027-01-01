//! #1623 (ADR 0109 §2 rule (b), §7 (b), D82): a pre-Welcome joiner applies
//! each link of an armed attested sequence state-only, for every link kind.
//! Before the fix only `MemberAdded` had a pre-Welcome state-only apply. A
//! link that carries a TreeKEM commit (`MemberRemoved`, `MemberBanned`,
//! `JoinRequestApproved`) was refused, because the joiner has no TreeKEM
//! group yet. The negative cases pin each guard of
//! `admit_pre_welcome_state_only_link`. Inert: no daemon, no network.

use super::*;
use x0x::groups::GroupInfo;
use x0x::identity::AgentKeypair;

const TREEKEM_EPOCH: u64 = 1;
const ADMIN: &str = "51";
const PROMOTED: &str = "52";
const REMOVED: &str = "53";
const BANNED: &str = "54";
const REQUESTER: &str = "55";
const REQUEST_ID: &str = "issue1623-request";
const KEY_PACKAGE_HASH: &str = "issue1623-key-package-hash";

fn agent(byte: &str) -> String {
    byte.repeat(32)
}

/// A TreeKEM group at revision 1 with a pending join request from
/// `REQUESTER`. This node is seated only when `local_seat` is set.
fn base_group(owner: &AgentKeypair, local_seat: Option<&str>) -> anyhow::Result<GroupInfo> {
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let mut base = GroupInfo::new(
        "issue1623-pre-welcome-page".to_string(),
        String::new(),
        owner.agent_id(),
        "1623".repeat(16),
    );
    base.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    let mut seats = vec![
        (agent(ADMIN), x0x::groups::GroupRole::Admin),
        (agent(PROMOTED), x0x::groups::GroupRole::Member),
        (agent(REMOVED), x0x::groups::GroupRole::Member),
        (agent(BANNED), x0x::groups::GroupRole::Member),
    ];
    if let Some(local) = local_seat {
        seats.push((local.to_string(), x0x::groups::GroupRole::Member));
    }
    for (member, role) in seats {
        base.add_member(member, role, Some(owner_hex.clone()), None);
    }
    let mut request = x0x::groups::JoinRequest::new(
        base.stable_group_id().to_string(),
        agent(REQUESTER),
        None,
        500,
    );
    request.request_id = REQUEST_ID.to_string();
    set_join_request_created(&mut base, request, None);
    // A TreeKEM group has a TreeKEM binding from creation
    // (`create_named_group`), not `GroupInfo::new`'s `gss:epoch=0`.
    base.security_binding = Some("treekem:epoch=0".to_string());
    base.seal_commit(owner, 1_000)?;
    Ok(base)
}

/// Seal one owner link on `info` after `mutate`.
fn seal_link(
    info: &mut GroupInfo,
    owner: &AgentKeypair,
    at_ms: u64,
    mutate: impl FnOnce(&mut GroupInfo),
) -> anyhow::Result<x0x::groups::GroupStateCommit> {
    mutate(info);
    Ok(info.seal_commit(owner, at_ms)?)
}

/// The receiver's TreeKEM epoch fields for a link with a TreeKEM commit.
fn take_treekem_epoch(info: &mut GroupInfo) {
    info.secret_epoch = TREEKEM_EPOCH;
    info.security_binding = Some(format!("treekem:epoch={TREEKEM_EPOCH}"));
}

fn treekem_commit_b64() -> Option<String> {
    Some(BASE64.encode(b"issue1623-treekem-commit"))
}

fn removal_event(
    info: &GroupInfo,
    owner_hex: &str,
    commit: &x0x::groups::GroupStateCommit,
) -> NamedGroupMetadataEvent {
    NamedGroupMetadataEvent::MemberRemoved {
        target_key_package_b64: None,
        group_id: info.stable_group_id().to_string(),
        revision: commit.revision,
        actor: owner_hex.to_string(),
        agent_id: agent(REMOVED),
        treekem_commit_b64: treekem_commit_b64(),
        treekem_epoch: Some(TREEKEM_EPOCH),
        secret_epoch: None,
        commit: Some(commit.clone()),
    }
}

/// One removal link after `base`, with its event.
fn removal_link(
    base: &GroupInfo,
    owner: &AgentKeypair,
    mutate_policy: bool,
) -> anyhow::Result<(x0x::groups::GroupStateCommit, NamedGroupMetadataEvent)> {
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let mut ahead = base.clone();
    let commit = seal_link(&mut ahead, owner, 2_000, |next| {
        if mutate_policy {
            next.policy.discoverability = x0x::groups::GroupDiscoverability::PublicDirectory;
        }
        next.remove_member(&agent(REMOVED), Some(owner_hex.clone()));
        take_treekem_epoch(next);
    })?;
    let event = removal_event(base, &owner_hex, &commit);
    Ok((commit, event))
}

/// The owner-armed record (#846): `sequence`, then the joiner's terminal.
fn arm(stub: &mut GroupInfo, sequence: Vec<String>, owner: &AgentKeypair) {
    let terminal_revision = stub.state_revision + sequence.len() as u64 + 1;
    let terminal_state_hash = "7e".repeat(32);
    let mut attested_chain_hashes = sequence;
    attested_chain_hashes.push(terminal_state_hash.clone());
    stub.invite_lineage = Some(x0x::groups::InviteLineage {
        base_revision: stub.state_revision,
        base_hash: stub.state_hash.clone(),
        anchored_gap_refusal: Some(x0x::groups::AnchoredGapRefusal {
            reason: "owner_attested_stale_base_gap".to_string(),
            head_revision: stub.state_revision,
            head_state_hash: stub.state_hash.clone(),
            terminal_revision,
            terminal_state_hash,
            committed_by: hex::encode(owner.agent_id().as_bytes()),
            occurrences: 1,
            first_observed_at_ms: 0,
            last_observed_at_ms: 0,
            attested_chain_hashes,
            by_reason: Default::default(),
        }),
        ..Default::default()
    });
}

async fn install_stub(state: &AppState, stub: GroupInfo) -> anyhow::Result<String> {
    let key = stub.mls_group_id.clone();
    state.named_groups.write().await.insert(key.clone(), stub);
    anyhow::ensure!(
        matches!(
            save_named_groups_checked(state).await?,
            AtomicWriteOutcome::Durable
        ),
        "the stub is durable"
    );
    Ok(key)
}

/// Source: a catch-up page whose responder is the link's signer.
async fn deliver_page(
    state: &Arc<AppState>,
    key: &str,
    sender: &AgentKeypair,
    events: Vec<NamedGroupMetadataEvent>,
) {
    handle_treekem_catchup_response(
        state,
        &sender.agent_id(),
        &x0x::identity::MachineId([0x23; 32]),
        true,
        TreeKemCatchupResponse {
            message_type: "treekem_catchup_response".to_string(),
            group_id: key.to_string(),
            events,
            truncated: false,
            responder_state_hash: None,
            responder_state_revision: None,
            rejoin_answer: None,
        },
    )
    .await;
}

/// Source: a DM or gossip delivery from the signer, then the TreeKEM
/// replay that drains the queue (`treekem_not_ready` queues it first).
async fn deliver_direct(
    state: &Arc<AppState>,
    key: &str,
    sender: &AgentKeypair,
    event: NamedGroupMetadataEvent,
) {
    let _ = apply_named_group_metadata_event(state, event, sender.agent_id(), true, None).await;
    replay_pending_treekem_events(state, key, None).await;
}

async fn head_of(state: &AppState, key: &str) -> anyhow::Result<GroupInfo> {
    state
        .named_groups
        .read()
        .await
        .get(key)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("stub"))
}

async fn assert_no_tree(state: &AppState, key: &str) {
    assert!(
        !state.treekem_groups.read().await.contains_key(key),
        "no tree is taken from the chain"
    );
}

/// ADR 0109 §2: no epoch is taken from the chain; the signed binding stays.
fn assert_epoch_kept(head: &GroupInfo, base: &GroupInfo) {
    assert_ne!(
        base.secret_epoch, TREEKEM_EPOCH,
        "the link names another epoch"
    );
    assert_eq!(
        head.secret_epoch, base.secret_epoch,
        "no epoch from the chain"
    );
    let binding = format!("treekem:epoch={TREEKEM_EPOCH}");
    assert_eq!(head.security_binding.as_deref(), Some(binding.as_str()));
}

/// `deliver_direct`, with the `treekem.trace` text it produced. The test
/// runtime is current-thread, so only this delivery's events land here.
async fn refusal_trace(
    state: &Arc<AppState>,
    key: &str,
    sender: &AgentKeypair,
    event: NamedGroupMetadataEvent,
) -> String {
    #[derive(Clone, Default)]
    struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let sink = Sink::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    deliver_direct(state, key, sender, event).await;
    drop(guard);
    let bytes = sink.0.lock().expect("sink").clone();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Inside an armed attested sequence, every page link applies state-only on
/// the pre-Welcome joiner: the role change, the rename and the removal
/// that carries a TreeKEM commit.
#[tokio::test]
async fn pre_welcome_page_applies_role_rename_and_removal_state_only() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let local = hex::encode(state.agent.agent_id().as_bytes());
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(&owner, None)?;
    let stable = base.stable_group_id().to_string();
    let mut ahead = base.clone();
    let role = seal_link(&mut ahead, &owner, 2_000, |next| {
        next.set_member_role(&agent(PROMOTED), x0x::groups::GroupRole::Admin);
    })?;
    let rename = seal_link(&mut ahead, &owner, 3_000, |next| {
        next.name = "renamed".to_string();
    })?;
    let removal = seal_link(&mut ahead, &owner, 4_000, |next| {
        next.remove_member(&agent(REMOVED), Some(owner_hex.clone()));
        take_treekem_epoch(next);
    })?;
    let events = vec![
        NamedGroupMetadataEvent::MemberRoleUpdated {
            group_id: stable.clone(),
            revision: role.revision,
            actor: owner_hex.clone(),
            agent_id: agent(PROMOTED),
            role: x0x::groups::GroupRole::Admin,
            commit: Some(role.clone()),
            card_delegation: None,
        },
        NamedGroupMetadataEvent::GroupMetadataUpdated {
            group_id: stable,
            revision: rename.revision,
            actor: owner_hex.clone(),
            name: Some("renamed".to_string()),
            description: None,
            commit: Some(rename.clone()),
        },
        removal_event(&base, &owner_hex, &removal),
    ];
    let mut stub = base.clone();
    let sequence = [&role, &rename, &removal]
        .iter()
        .map(|link| link.state_hash.clone())
        .collect();
    arm(&mut stub, sequence, &owner);
    let key = install_stub(&state, stub).await?;

    deliver_page(&state, &key, &owner, events).await;

    let head = head_of(&state, &key).await?;
    assert_eq!(
        head.state_hash, removal.state_hash,
        "every page link applied: head at revision {} (base {}, role {}, rename {}, removal {})",
        head.state_revision, base.state_revision, role.revision, rename.revision, removal.revision
    );
    assert_eq!(head.name, "renamed", "the rename applied");
    assert_eq!(
        head.caller_role(&agent(PROMOTED)),
        Some(x0x::groups::GroupRole::Admin)
    );
    assert!(!head.has_active_member(&agent(REMOVED)));
    assert!(!head.has_active_member(&local), "still pre-Welcome");
    assert_epoch_kept(&head, &base);
    assert_no_tree(&state, &key).await;
    Ok(())
}

/// `MemberBanned`, from a catch-up page whose responder is the signer.
#[tokio::test]
async fn pre_welcome_page_applies_ban_state_only() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(&owner, None)?;
    let mut ahead = base.clone();
    let ban = seal_link(&mut ahead, &owner, 2_000, |next| {
        next.ban_member(&agent(BANNED), Some(owner_hex.clone()));
        take_treekem_epoch(next);
    })?;
    let event = NamedGroupMetadataEvent::MemberBanned {
        group_id: base.stable_group_id().to_string(),
        revision: ban.revision,
        actor: owner_hex,
        agent_id: agent(BANNED),
        secret_epoch: None,
        treekem_commit_b64: treekem_commit_b64(),
        treekem_epoch: Some(TREEKEM_EPOCH),
        commit: Some(ban.clone()),
        target_key_package_b64: None,
    };
    let mut stub = base.clone();
    arm(&mut stub, vec![ban.state_hash.clone()], &owner);
    let key = install_stub(&state, stub).await?;

    deliver_page(&state, &key, &owner, vec![event]).await;

    let head = head_of(&state, &key).await?;
    assert_eq!(
        head.state_hash, ban.state_hash,
        "the ban applied state-only"
    );
    assert!(head.is_banned(&agent(BANNED)));
    assert_epoch_kept(&head, &base);
    assert_no_tree(&state, &key).await;
    Ok(())
}

/// `JoinRequestApproved` for another requester, from a DM or gossip
/// delivery by the signer (then the TreeKEM queue replay).
#[tokio::test]
async fn pre_welcome_direct_applies_other_approval_state_only() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(&owner, None)?;
    let mut ahead = base.clone();
    let revision = base.state_revision + 1;
    let approval = seal_link(&mut ahead, &owner, 2_000, |next| {
        set_join_request_approved(
            next,
            REQUEST_ID,
            &owner_hex,
            &agent(REQUESTER),
            revision,
            2_000,
        );
        next.set_member_treekem_key_package_hash(&agent(REQUESTER), KEY_PACKAGE_HASH.to_string());
        take_treekem_epoch(next);
    })?;
    let event = NamedGroupMetadataEvent::JoinRequestApproved {
        group_id: base.stable_group_id().to_string(),
        request_id: REQUEST_ID.to_string(),
        revision: approval.revision,
        actor: owner_hex,
        requester_agent_id: agent(REQUESTER),
        treekem_commit_b64: treekem_commit_b64(),
        treekem_welcome_b64: Some(BASE64.encode(b"issue1623-welcome-for-requester")),
        welcome_ref: None,
        treekem_epoch: Some(TREEKEM_EPOCH),
        treekem_key_package_hash: Some(KEY_PACKAGE_HASH.to_string()),
        commit: Some(approval.clone()),
    };
    let mut stub = base.clone();
    arm(&mut stub, vec![approval.state_hash.clone()], &owner);
    let key = install_stub(&state, stub).await?;

    deliver_direct(&state, &key, &owner, event).await;

    let head = head_of(&state, &key).await?;
    assert_eq!(
        head.state_hash, approval.state_hash,
        "the approval applied state-only"
    );
    assert!(head.has_active_member(&agent(REQUESTER)));
    assert_epoch_kept(&head, &base);
    assert_no_tree(&state, &key).await;
    Ok(())
}

/// `JoinRequestApproved` for another requester, from a catch-up page
/// whose responder is the signer (the real catch-up response handler).
#[tokio::test]
async fn pre_welcome_page_applies_other_approval_state_only() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(&owner, None)?;
    let mut ahead = base.clone();
    let revision = base.state_revision + 1;
    let approval = seal_link(&mut ahead, &owner, 2_000, |next| {
        set_join_request_approved(
            next,
            REQUEST_ID,
            &owner_hex,
            &agent(REQUESTER),
            revision,
            2_000,
        );
        next.set_member_treekem_key_package_hash(&agent(REQUESTER), KEY_PACKAGE_HASH.to_string());
        take_treekem_epoch(next);
    })?;
    let event = NamedGroupMetadataEvent::JoinRequestApproved {
        group_id: base.stable_group_id().to_string(),
        request_id: REQUEST_ID.to_string(),
        revision: approval.revision,
        actor: owner_hex,
        requester_agent_id: agent(REQUESTER),
        treekem_commit_b64: treekem_commit_b64(),
        treekem_welcome_b64: Some(BASE64.encode(b"issue1623-welcome-for-requester")),
        welcome_ref: None,
        treekem_epoch: Some(TREEKEM_EPOCH),
        treekem_key_package_hash: Some(KEY_PACKAGE_HASH.to_string()),
        commit: Some(approval.clone()),
    };
    let mut stub = base.clone();
    arm(&mut stub, vec![approval.state_hash.clone()], &owner);
    let key = install_stub(&state, stub).await?;

    deliver_page(&state, &key, &owner, vec![event]).await;

    let head = head_of(&state, &key).await?;
    assert_eq!(
        head.state_hash, approval.state_hash,
        "the approval applied state-only"
    );
    assert!(head.has_active_member(&agent(REQUESTER)));
    assert_epoch_kept(&head, &base);
    assert_no_tree(&state, &key).await;
    Ok(())
}

/// Control: with no armed attested sequence the removal is refused.
#[tokio::test]
async fn pre_welcome_removal_without_armed_sequence_is_refused() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let base = base_group(&owner, None)?;
    let (_, event) = removal_link(&base, &owner, false)?;
    let key = install_stub(&state, base.clone()).await?;
    let trace = refusal_trace(&state, &key, &owner, event).await;
    assert!(trace.contains("pre_welcome_no_armed_sequence"), "{trace}");
    assert_eq!(head_of(&state, &key).await?.state_hash, base.state_hash);
    Ok(())
}

/// A ban with no armed sequence on a node with no Welcome is refused
/// with the rule (b) reason, not `treekem_group_missing`.
#[tokio::test]
async fn pre_welcome_ban_without_armed_sequence_is_refused() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(&owner, None)?;
    let ban = seal_link(&mut base.clone(), &owner, 2_000, |next| {
        next.ban_member(&agent(BANNED), Some(owner_hex.clone()));
        take_treekem_epoch(next);
    })?;
    let event = NamedGroupMetadataEvent::MemberBanned {
        group_id: base.stable_group_id().to_string(),
        revision: ban.revision,
        actor: owner_hex,
        agent_id: agent(BANNED),
        secret_epoch: None,
        treekem_commit_b64: treekem_commit_b64(),
        treekem_epoch: Some(TREEKEM_EPOCH),
        commit: Some(ban),
        target_key_package_b64: None,
    };
    let key = install_stub(&state, base.clone()).await?;
    let trace = refusal_trace(&state, &key, &owner, event).await;
    assert!(trace.contains("pre_welcome_no_armed_sequence"), "{trace}");
    assert!(trace.contains("pre_welcome_link_not_admitted"), "{trace}");
    assert_eq!(head_of(&state, &key).await?.state_hash, base.state_hash);
    Ok(())
}

/// Guard (a): a node that is Active on its roster but has no tree is not
/// pre-Welcome. The armed sequence does not let it skip the TreeKEM commit.
#[tokio::test]
async fn seated_node_without_tree_refuses_removal() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let local = hex::encode(state.agent.agent_id().as_bytes());
    let owner = AgentKeypair::generate()?;
    let base = base_group(&owner, Some(&local))?;
    assert!(base.has_active_member(&local));
    let (removal, event) = removal_link(&base, &owner, false)?;
    let mut stub = base.clone();
    arm(&mut stub, vec![removal.state_hash.clone()], &owner);
    let key = install_stub(&state, stub).await?;
    let trace = refusal_trace(&state, &key, &owner, event).await;
    assert!(trace.contains("pre_welcome_local_seat_active"), "{trace}");
    assert_eq!(head_of(&state, &key).await?.state_hash, base.state_hash);
    assert_no_tree(&state, &key).await;
    Ok(())
}

/// Guard (b): a link that changes the policy hash is refused, even when
/// the armed sequence names it.
#[tokio::test]
async fn pre_welcome_removal_that_changes_policy_is_refused() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let base = base_group(&owner, None)?;
    let (removal, event) = removal_link(&base, &owner, true)?;
    assert_ne!(
        removal.policy_hash,
        x0x::groups::compute_policy_hash(&base.policy)
    );
    let mut stub = base.clone();
    arm(&mut stub, vec![removal.state_hash.clone()], &owner);
    let key = install_stub(&state, stub).await?;
    // The ordinary apply refuses it first (the state hash is recomputed
    // from the local policy), so the guard's own reason is read directly.
    let stub = head_of(&state, &key).await?;
    let local = hex::encode(state.agent.agent_id().as_bytes());
    let verdict =
        admit_pre_welcome_state_only_link(&state, &stub, &mut stub.clone(), &event, &local).await;
    assert_eq!(verdict, Err("pre_welcome_policy_change"));
    deliver_direct(&state, &key, &owner, event).await;
    assert_eq!(head_of(&state, &key).await?.state_hash, base.state_hash);
    Ok(())
}

/// Guard (b): a link that sets a GSS binding is refused, even when the
/// armed sequence names it. The ordinary `JoinRequestApproved` apply
/// copies the signed binding, so only the guard refuses it.
#[tokio::test]
async fn pre_welcome_approval_that_sets_a_gss_binding_is_refused() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(&owner, None)?;
    let revision = base.state_revision + 1;
    let approval = seal_link(&mut base.clone(), &owner, 2_000, |next| {
        set_join_request_approved(
            next,
            REQUEST_ID,
            &owner_hex,
            &agent(REQUESTER),
            revision,
            2_000,
        );
        next.set_member_treekem_key_package_hash(&agent(REQUESTER), KEY_PACKAGE_HASH.to_string());
        next.secret_epoch = TREEKEM_EPOCH;
        next.security_binding = Some("gss:epoch=9".to_string());
    })?;
    let event = NamedGroupMetadataEvent::JoinRequestApproved {
        group_id: base.stable_group_id().to_string(),
        request_id: REQUEST_ID.to_string(),
        revision: approval.revision,
        actor: owner_hex,
        requester_agent_id: agent(REQUESTER),
        treekem_commit_b64: treekem_commit_b64(),
        treekem_welcome_b64: Some(BASE64.encode(b"issue1623-welcome-for-requester")),
        welcome_ref: None,
        treekem_epoch: Some(TREEKEM_EPOCH),
        treekem_key_package_hash: Some(KEY_PACKAGE_HASH.to_string()),
        commit: Some(approval.clone()),
    };
    let mut stub = base.clone();
    arm(&mut stub, vec![approval.state_hash.clone()], &owner);
    let key = install_stub(&state, stub).await?;
    let trace = refusal_trace(&state, &key, &owner, event).await;
    let head = head_of(&state, &key).await?;
    assert_eq!(
        head.state_hash, base.state_hash,
        "the GSS-binding approval is refused: head binding {:?}",
        head.security_binding
    );
    assert!(trace.contains("pre_welcome_gss_binding_change"), "{trace}");
    assert_no_tree(&state, &key).await;
    Ok(())
}

/// Guard (b): a link that moves the head off a GSS binding is refused. The
/// ordinary removal apply takes the link's TreeKEM binding, so only the
/// guard refuses it.
#[tokio::test]
async fn pre_welcome_removal_from_a_gss_head_is_refused() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let mut base = base_group(&owner, None)?;
    seal_link(&mut base, &owner, 1_500, |next| {
        next.security_binding = Some("gss:epoch=3".to_string());
    })?;
    let (removal, event) = removal_link(&base, &owner, false)?;
    assert_eq!(
        removal.security_binding.as_deref(),
        Some(format!("treekem:epoch={TREEKEM_EPOCH}").as_str())
    );
    let mut stub = base.clone();
    arm(&mut stub, vec![removal.state_hash.clone()], &owner);
    let key = install_stub(&state, stub).await?;
    let trace = refusal_trace(&state, &key, &owner, event).await;
    let head = head_of(&state, &key).await?;
    assert_eq!(
        head.state_hash, base.state_hash,
        "the removal off the GSS head is refused: head binding {:?}",
        head.security_binding
    );
    assert!(trace.contains("pre_welcome_gss_binding_change"), "{trace}");
    Ok(())
}

/// Control for guard (b): a TreeKEM-to-TreeKEM binding move is not a GSS
/// binding change, so the guard admits it.
#[tokio::test]
async fn pre_welcome_treekem_binding_move_is_not_a_gss_change() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let base = base_group(&owner, None)?;
    let (removal, event) = removal_link(&base, &owner, false)?;
    assert_ne!(removal.security_binding, base.security_binding);
    let mut stub = base.clone();
    arm(&mut stub, vec![removal.state_hash.clone()], &owner);
    let key = install_stub(&state, stub).await?;
    let stub = head_of(&state, &key).await?;
    let local = hex::encode(state.agent.agent_id().as_bytes());
    let verdict =
        admit_pre_welcome_state_only_link(&state, &stub, &mut stub.clone(), &event, &local).await;
    assert_eq!(verdict, Ok(()));
    Ok(())
}

/// Guard (c): with the sequence ARMED, a link that is not its next hash is
/// refused. Delivered directly, so the page gate does not see it first.
#[tokio::test]
async fn pre_welcome_removal_outside_armed_sequence_is_refused() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let base = base_group(&owner, None)?;
    let (_, event) = removal_link(&base, &owner, false)?;
    let mut stub = base.clone();
    arm(&mut stub, vec!["5e".repeat(32)], &owner);
    let key = install_stub(&state, stub).await?;
    assert!(
        catchup_846_gate_armed(&head_of(&state, &key).await?),
        "armed"
    );
    let trace = refusal_trace(&state, &key, &owner, event).await;
    assert!(
        trace.contains("pre_welcome_outside_armed_sequence"),
        "{trace}"
    );
    assert_eq!(head_of(&state, &key).await?.state_hash, base.state_hash);
    Ok(())
}

/// Round 4: a real responder pages two links, one event per page, to a
/// pre-Welcome joiner. The joiner keeps its local epoch (ADR 0109 §2), so
/// its request names the head epoch from the signed binding; with the
/// local epoch the responder serves the applied link again and the joiner
/// stalls after the first link.
#[tokio::test]
async fn pre_welcome_joiner_pages_two_links_from_a_real_responder() -> anyhow::Result<()> {
    let (joiner, _joiner_dir) = secure_endpoint_test_state().await?;
    let (responder, _responder_dir) = secure_endpoint_test_state().await?;
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(&owner, None)?;
    let mut ahead = base.clone();
    let mut links = Vec::new();
    for (epoch, member, at_ms) in [(1_u64, REMOVED, 2_000), (2, BANNED, 3_000)] {
        let commit = seal_link(&mut ahead, &owner, at_ms, |next| {
            next.remove_member(&agent(member), Some(owner_hex.clone()));
            next.secret_epoch = epoch;
            next.security_binding = Some(format!("treekem:epoch={epoch}"));
        })?;
        let mut event = removal_event(&base, &owner_hex, &commit);
        if let NamedGroupMetadataEvent::MemberRemoved {
            agent_id,
            treekem_epoch,
            ..
        } = &mut event
        {
            *agent_id = agent(member);
            *treekem_epoch = Some(epoch);
        }
        links.push((commit, event));
    }
    let mut stub = base.clone();
    let sequence = links.iter().map(|(c, _)| c.state_hash.clone()).collect();
    arm(&mut stub, sequence, &owner);
    let key = install_stub(&joiner, stub).await?;
    // The responder seats the joiner (so it serves it) and logs both links.
    let mut served = ahead.clone();
    served.add_member(
        joiner_hex.clone(),
        x0x::groups::GroupRole::Member,
        None,
        None,
    );
    install_stub(&responder, served).await?;
    let events = links.iter().map(|(_, e)| e.clone()).collect();
    responder
        .treekem_event_log
        .write()
        .await
        .insert(key.clone(), events);

    let terminal = links.last().map(|(c, _)| c.state_hash.clone());
    for _ in 0..4 {
        let head = head_of(&joiner, &key).await?;
        if Some(&head.state_hash) == terminal.as_ref() {
            break;
        }
        let cursor = (head.secret_epoch, head.security_binding.clone());
        let request = TreeKemCatchupRequest {
            message_type: "treekem_catchup_request".to_string(),
            group_id: key.clone(),
            requester_agent_id: joiner_hex.clone(),
            from_revision: head.state_revision,
            from_treekem_epoch: treekem_catchup_cursor_epoch(
                &joiner,
                std::slice::from_ref(&key),
                cursor,
            )
            .await,
            current_state_hash: head.state_hash.clone(),
            missing_prev_state_hash: None,
            target_member_id: None,
            limit: TREEKEM_CATCHUP_RESPONSE_EVENT_CAP,
            rejoin_query: None,
        };
        let machine = x0x::identity::MachineId([0x24; 32]);
        let recorder = &responder.named_group_test_recorders.catchup_responses;
        recorder.lock().expect("recorder").clear();
        handle_treekem_catchup_request(
            &responder,
            &joiner.agent.agent_id(),
            &machine,
            true,
            request,
        )
        .await;
        let payload = recorder.lock().expect("recorder").pop();
        let page: TreeKemCatchupResponse = serde_json::from_slice(&payload.unwrap_or_default())?;
        assert_eq!(page.events.len(), 1, "one event per page");
        deliver_page(&joiner, &key, &owner, page.events).await;
    }
    let head = head_of(&joiner, &key).await?;
    assert_eq!(
        Some(head.state_hash),
        terminal,
        "the joiner reached the final head"
    );
    assert_eq!(
        head.secret_epoch, base.secret_epoch,
        "no epoch from the chain"
    );
    assert_eq!(
        head.security_binding.as_deref(),
        Some("treekem:epoch=2"),
        "the joiner carries the last link's binding"
    );
    assert_no_tree(&joiner, &key).await;
    Ok(())
}

/// Round 5: the page stop decision maps the cursor epoch as the ask does.
/// The joiner's head binding names epoch 1 and its local epoch stays 0.
/// The real page ask records the mapped cursor; a truncated page then
/// serves a removal the joiner refuses (no armed sequence). Nothing moved,
/// so the #1685 NO_PROGRESS stop fires. With the raw epoch on the stop
/// side the ask row never matches and the page loop asks again for ever.
#[tokio::test]
async fn pre_welcome_page_that_applies_nothing_stops_the_page_loop() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let mut base = base_group(&owner, None)?;
    let commit = seal_link(&mut base, &owner, 1_500, take_treekem_epoch)?;
    base.secret_epoch = 0;
    assert_ne!(treekem_epoch_of_binding(&base), Some(base.secret_epoch));
    let (_, event) = removal_link(&base, &owner, false)?;
    let key = install_stub(&state, base.clone()).await?;
    let recorders = &state.named_group_test_recorders;
    recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(request_treekem_catchup_page(&state, &key, &owner.agent_id()).await);
    let trace_event = event.clone();
    let response = TreeKemCatchupResponse {
        message_type: "treekem_catchup_response".to_string(),
        group_id: key.clone(),
        events: vec![event],
        truncated: true,
        responder_state_hash: None,
        responder_state_revision: None,
        rejoin_answer: None,
    };
    handle_treekem_catchup_response(
        &state,
        &owner.agent_id(),
        &x0x::identity::MachineId([0x23; 32]),
        true,
        response,
    )
    .await;
    let head = head_of(&state, &key).await?;
    assert_eq!(
        head.state_hash, commit.state_hash,
        "the page applied nothing"
    );
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let stops = recorders.catchup_page_stops.lock().expect("stops").clone();
    assert!(
        stops.contains(&(
            key.clone(),
            owner_hex,
            TREEKEM_CATCHUP_PAGE_STOP_NO_PROGRESS
        )),
        "NO_PROGRESS stop recorded: {stops:?}"
    );
    // The refusal is rule (b)'s, and the no-commit guard has its own reason.
    let local = hex::encode(state.agent.agent_id().as_bytes());
    let mut no_commit = trace_event;
    if let NamedGroupMetadataEvent::MemberRemoved { commit, .. } = &mut no_commit {
        *commit = None;
    }
    let verdict =
        admit_pre_welcome_state_only_link(&state, &head, &mut head.clone(), &no_commit, &local)
            .await;
    assert_eq!(verdict, Err("pre_welcome_no_commit"));
    Ok(())
}

/// The TreeKEM epoch a head's binding names. Like production, it reads
/// only the leading digits, so a suffixed binding
/// (`treekem:epoch=5;member-recovery=…`) still names epoch 5.
fn treekem_epoch_of_binding(info: &GroupInfo) -> Option<u64> {
    let rest = info
        .security_binding
        .as_deref()?
        .strip_prefix("treekem:epoch=")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// The catch-up cursor epoch: a node with a local tree asks from its own
/// secret epoch. A node without a tree asks from the larger of its secret
/// epoch and the epoch its head's TreeKEM binding names (leading digits
/// only, so suffixed bindings count). Any other binding, or a value that
/// is not a u64, falls back to the secret epoch.
#[test]
fn treekem_catchup_cursor_epoch_maps_the_head_binding() {
    let recovery = format!(
        "treekem:epoch=5;{MEMBER_JOINED_RECOVERY_BINDING_PREFIX}{}",
        blake3::hash(b"member record").to_hex()
    );
    let cases: [(u64, Option<&str>, bool, u64, &str); 10] = [
        (
            0,
            Some("treekem:epoch=9"),
            true,
            0,
            "local tree keeps secret epoch",
        ),
        (
            3,
            Some(&recovery),
            true,
            3,
            "local tree ignores a suffixed binding",
        ),
        (4, None, false, 4, "no binding"),
        (4, Some("other:x"), false, 4, "non-TreeKEM binding"),
        (4, Some("gss:epoch=9"), false, 4, "GSS binding"),
        (
            7,
            Some("treekem:epoch=5"),
            false,
            7,
            "secret epoch above binding",
        ),
        (0, Some("treekem:epoch=5"), false, 5, "plain binding"),
        (0, Some(&recovery), false, 5, "member-recovery suffix"),
        (
            0,
            Some("treekem:epoch=7:commit=ab"),
            false,
            7,
            "commit suffix",
        ),
        (
            2,
            Some("treekem:epoch=99999999999999999999999"),
            false,
            2,
            "epoch overflows u64",
        ),
    ];
    for (secret_epoch, binding, has_local_tree, expected, why) in cases {
        assert_eq!(
            treekem_catchup_cursor_epoch_of(secret_epoch, binding, has_local_tree),
            expected,
            "{why}: secret {secret_epoch}, binding {binding:?}, tree {has_local_tree}"
        );
    }
}

// #1623 responder slice: the catch-up log keeps and serves the state-only
// links (rename, role change, unban, join-request rejection) that this
// node signed, next to the membership links. Before it kept only the membership links, so a
// pre-Welcome joiner was never served a rename or a role change in its gap.

/// The cursor the joiner's last page ask to `peer` left from, as the
/// production page loop recorded it at ask initiation.
fn recorded_page_ask_cursor(state: &AppState, key: &str, peer: &str) -> Option<(u64, u64, String)> {
    let guard = state
        .treekem_page_bookkeeping
        .ask_cursors
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .get(key)
        .and_then(|peers| peers.get(peer))
        .map(|(revision, epoch, hash, _)| (*revision, *epoch, hash.clone()))
}

/// Pages `joiner` from the real `responder` through the joiner's own
/// page loop, with the responder as the page sender. The helper sends
/// only the first ask. Each page goes to the joiner unchanged, so a
/// truncated page must make the joiner ask for the next page itself,
/// from its moved cursor; the helper then forwards that ask (with the
/// cursor the joiner recorded) to the responder. The last page is not
/// truncated and the joiner asks no more. Returns the kinds served, in
/// order.
async fn page_from_responder(
    joiner: &Arc<AppState>,
    responder: &Arc<AppState>,
    key: &str,
) -> anyhow::Result<Vec<&'static str>> {
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    let responder_hex = hex::encode(responder.agent.agent_id().as_bytes());
    let joiner_recorders = &joiner.named_group_test_recorders;
    // The joiner's page ask counts as sent and is recorded, not put on
    // the wire (the test agent has no gossip runtime).
    joiner_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    joiner_recorders
        .catchup_responses
        .lock()
        .expect("asks")
        .clear();
    let head = head_of(joiner, key).await?;
    let first_epoch = treekem_catchup_cursor_epoch(
        joiner,
        &[key.to_string()],
        (head.secret_epoch, head.security_binding.clone()),
    )
    .await;
    let mut cursor = (head.state_revision, first_epoch, head.state_hash);
    let mut served = Vec::new();
    for _ in 0..8 {
        let request = TreeKemCatchupRequest {
            message_type: "treekem_catchup_request".to_string(),
            group_id: key.to_string(),
            requester_agent_id: joiner_hex.clone(),
            from_revision: cursor.0,
            from_treekem_epoch: cursor.1,
            current_state_hash: cursor.2.clone(),
            missing_prev_state_hash: None,
            target_member_id: None,
            limit: TREEKEM_CATCHUP_RESPONSE_EVENT_CAP,
            rejoin_query: None,
        };
        let recorder = &responder.named_group_test_recorders.catchup_responses;
        recorder.lock().expect("recorder").clear();
        handle_treekem_catchup_request(
            responder,
            &joiner.agent.agent_id(),
            &x0x::identity::MachineId([0x25; 32]),
            true,
            request,
        )
        .await;
        let payload = recorder
            .lock()
            .expect("recorder")
            .pop()
            .expect("responder sent a catch-up response");
        let page: TreeKemCatchupResponse = serde_json::from_slice(&payload)?;
        let truncated = page.truncated;
        served.extend(page.events.iter().map(named_group_metadata_event_kind));
        handle_treekem_catchup_response(
            joiner,
            &responder.agent.agent_id(),
            &x0x::identity::MachineId([0x26; 32]),
            true,
            page,
        )
        .await;
        let asks = std::mem::take(&mut *joiner_recorders.catchup_responses.lock().expect("asks"));
        if !truncated {
            assert!(asks.is_empty(), "the last page asks for no next page");
            return Ok(served);
        }
        assert_eq!(
            asks,
            vec![key.as_bytes().to_vec()],
            "a truncated page makes the joiner ask for the next page"
        );
        let stops = joiner_recorders
            .catchup_page_stops
            .lock()
            .expect("stops")
            .clone();
        assert!(stops.is_empty(), "the page loop did not stop: {stops:?}");
        let head = head_of(joiner, key).await?;
        let asked = recorded_page_ask_cursor(joiner, key, &responder_hex)
            .expect("the joiner recorded its next-page ask cursor");
        assert_eq!(
            (asked.0, &asked.2),
            (head.state_revision, &head.state_hash),
            "the next page is asked from the joiner's moved head"
        );
        assert_ne!(asked, cursor, "the ask cursor moved");
        cursor = asked;
    }
    anyhow::bail!("the page loop did not reach a last page: {served:?}")
}

/// The responder seats the joiner (the terminal add, not on any page), so
/// it authorizes the joiner's ask. Not sealed: the served links stay as
/// they were signed.
async fn seat_joiner_on_responder(responder: &AppState, key: &str, joiner_hex: &str) {
    if let Some(info) = responder.named_groups.write().await.get_mut(key) {
        info.add_member(
            joiner_hex.to_string(),
            x0x::groups::GroupRole::Member,
            None,
            None,
        );
    }
}

/// RED on main: the responder's REST rename and role change were never
/// logged, so the page was empty and the joiner stayed at its base.
#[tokio::test]
async fn responder_serves_its_role_change_and_rename_to_a_pre_welcome_joiner() -> anyhow::Result<()>
{
    let (joiner, _joiner_dir) = secure_endpoint_test_state().await?;
    let (responder, _responder_dir) = secure_endpoint_test_state().await?;
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    let owner = responder.agent.identity().agent_keypair();
    let base = base_group(owner, None)?;
    let key = install_stub(&responder, base.clone()).await?;
    let owner_ctx = || {
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true })
    };
    let response = update_member_role(
        State(Arc::clone(&responder)),
        owner_ctx(),
        Path((key.clone(), agent(PROMOTED))),
        Json(UpdateMemberRoleRequest {
            role: "admin".to_string(),
        }),
    )
    .await
    .into_response();
    assert_eq!(response.status(), StatusCode::OK, "the owner promotes");
    let role_hash = head_of(&responder, &key).await?.state_hash;
    let response = update_named_group(
        State(Arc::clone(&responder)),
        owner_ctx(),
        Path(key.clone()),
        Json(UpdateGroupRequest {
            name: Some("renamed in the gap".to_string()),
            description: None,
        }),
    )
    .await
    .into_response();
    assert_eq!(response.status(), StatusCode::OK, "the owner renames");
    let terminal = head_of(&responder, &key).await?;
    // Rule (b): the joiner applies page links inside an armed sequence.
    let mut stub = base.clone();
    arm(
        &mut stub,
        vec![role_hash, terminal.state_hash.clone()],
        owner,
    );
    install_stub(&joiner, stub).await?;
    seat_joiner_on_responder(&responder, &key, &joiner_hex).await;

    let served = page_from_responder(&joiner, &responder, &key).await?;

    assert_eq!(
        served,
        ["member_role_updated", "group_metadata_updated"],
        "both state-only links are served, in chain order"
    );
    let head = head_of(&joiner, &key).await?;
    assert_eq!(
        head.state_hash, terminal.state_hash,
        "the joiner is at the head"
    );
    assert_eq!(head.name, "renamed in the gap", "the rename applied");
    assert_eq!(
        head.caller_role(&agent(PROMOTED)),
        Some(x0x::groups::GroupRole::Admin),
        "the role change applied"
    );
    assert!(!head.has_active_member(&joiner_hex), "still pre-Welcome");
    assert_eq!(
        head.secret_epoch, base.secret_epoch,
        "no epoch from the chain"
    );
    assert_no_tree(&joiner, &key).await;
    Ok(())
}

/// Membership catch-up still pages when the log also holds state-only
/// links: role change, removal (a TreeKEM commit, applied state-only inside
/// the armed sequence), then rename. RED on main: the responder served the
/// removal first, which does not link to the joiner's base.
#[tokio::test]
async fn membership_catch_up_pages_through_logged_state_only_links() -> anyhow::Result<()> {
    page_role_removal_rename(&[0, 1, 2]).await
}

/// The same chain, logged removal first (a membership link can reach the
/// log before the state-only link it follows). The responder serves in
/// chain order, not log order.
#[tokio::test]
async fn catch_up_serves_chain_order_when_the_removal_is_logged_first() -> anyhow::Result<()> {
    page_role_removal_rename(&[1, 0, 2]).await
}

/// Role change, removal, rename on a real responder that logs them in
/// `log_order` (indexes into the chain); the joiner pages to the head.
async fn page_role_removal_rename(log_order: &[usize]) -> anyhow::Result<()> {
    let (joiner, _joiner_dir) = secure_endpoint_test_state().await?;
    let (responder, _responder_dir) = secure_endpoint_test_state().await?;
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    let owner = responder.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(owner, None)?;
    let stable = base.stable_group_id().to_string();
    let mut ahead = base.clone();
    let role = seal_link(&mut ahead, owner, 2_000, |next| {
        next.set_member_role(&agent(PROMOTED), x0x::groups::GroupRole::Admin);
    })?;
    let removal = seal_link(&mut ahead, owner, 3_000, |next| {
        next.remove_member(&agent(REMOVED), Some(owner_hex.clone()));
        take_treekem_epoch(next);
    })?;
    let rename = seal_link(&mut ahead, owner, 4_000, |next| {
        next.name = "renamed after the removal".to_string();
    })?;
    let events = [
        NamedGroupMetadataEvent::MemberRoleUpdated {
            group_id: stable.clone(),
            revision: role.revision,
            actor: owner_hex.clone(),
            agent_id: agent(PROMOTED),
            role: x0x::groups::GroupRole::Admin,
            commit: Some(role.clone()),
            card_delegation: None,
        },
        removal_event(&base, &owner_hex, &removal),
        NamedGroupMetadataEvent::GroupMetadataUpdated {
            group_id: stable,
            revision: rename.revision,
            actor: owner_hex.clone(),
            name: Some("renamed after the removal".to_string()),
            description: None,
            commit: Some(rename.clone()),
        },
    ];
    let mut stub = base.clone();
    let sequence = [&role, &removal, &rename]
        .iter()
        .map(|link| link.state_hash.clone())
        .collect();
    arm(&mut stub, sequence, owner);
    let key = install_stub(&joiner, stub).await?;
    install_stub(&responder, ahead).await?;
    seat_joiner_on_responder(&responder, &key, &joiner_hex).await;
    // The production log path, in `log_order`.
    for index in log_order {
        remember_treekem_membership_event(&responder, &events[*index]).await;
    }

    let served = page_from_responder(&joiner, &responder, &key).await?;

    assert_eq!(
        served,
        [
            "member_role_updated",
            "member_removed",
            "group_metadata_updated"
        ]
    );
    let head = head_of(&joiner, &key).await?;
    assert_eq!(
        head.state_hash, rename.state_hash,
        "the joiner is at the head"
    );
    assert!(
        !head.has_active_member(&agent(REMOVED)),
        "the removal applied"
    );
    assert_eq!(head.name, "renamed after the removal");
    assert_eq!(
        head.caller_role(&agent(PROMOTED)),
        Some(x0x::groups::GroupRole::Admin)
    );
    assert_epoch_kept(&head, &base);
    assert_no_tree(&joiner, &key).await;
    Ok(())
}

/// The log keeps state-only links under their own cap, so they never evict
/// a membership link. It keeps a state-only link only when its actor signed
/// its commit (#2003: also when another node did; it serves such a link
/// only to a joiner it attested), and a repeat of one link once.
#[tokio::test]
async fn state_only_links_keep_their_own_log_cap() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = state.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let mut ahead = base_group(owner, None)?;
    let stable = ahead.stable_group_id().to_string();
    let base = ahead.clone();
    let removal = seal_link(&mut ahead, owner, 2_000, |next| {
        next.remove_member(&agent(REMOVED), Some(owner_hex.clone()));
        take_treekem_epoch(next);
    })?;
    let removal = removal_event(&base, &owner_hex, &removal);
    remember_treekem_membership_event(&state, &removal).await;
    let rename = |info: &mut GroupInfo, signer: &AgentKeypair, n: u64| {
        let name = format!("rename {n}");
        let commit = seal_link(info, signer, 3_000 + n, |next| next.name = name.clone())?;
        anyhow::Ok(NamedGroupMetadataEvent::GroupMetadataUpdated {
            group_id: stable.clone(),
            revision: commit.revision,
            actor: hex::encode(signer.agent_id().as_bytes()),
            name: Some(name),
            description: None,
            commit: Some(commit),
        })
    };
    let extra = 5;
    for n in 0..(TREEKEM_EVENT_LOG_PER_GROUP_CAP as u64 + extra) {
        let event = rename(&mut ahead, owner, n)?;
        remember_treekem_membership_event(&state, &event).await;
        remember_treekem_membership_event(&state, &event).await;
    }
    // A link whose actor did not sign its commit: another actor, or
    // another commit signer. Each half of the check refuses one case.
    // #2003: a link that another node both authored and signed is kept,
    // so this node can relay it to a joiner it attested.
    let other = AgentKeypair::generate()?;
    let other_hex = hex::encode(other.agent_id().as_bytes());
    let mut foreign_actor = rename(&mut ahead.clone(), owner, 997)?;
    if let NamedGroupMetadataEvent::GroupMetadataUpdated { actor, .. } = &mut foreign_actor {
        *actor = other_hex;
    }
    let mut foreign_signer = rename(&mut ahead.clone(), &other, 998)?;
    if let NamedGroupMetadataEvent::GroupMetadataUpdated { actor, .. } = &mut foreign_signer {
        *actor = owner_hex.clone();
    }
    let foreign_both = rename(&mut ahead.clone(), &other, 999)?;
    for foreign in [&foreign_actor, &foreign_signer, &foreign_both] {
        remember_treekem_membership_event(&state, foreign).await;
    }

    let logs = state.treekem_event_log.read().await;
    let log = logs.get(&stable).expect("the log holds the group");
    let renames: Vec<_> = log
        .iter()
        .filter_map(|event| match event {
            NamedGroupMetadataEvent::GroupMetadataUpdated { name, .. } => name.clone(),
            _ => None,
        })
        .collect();
    assert_eq!(
        renames.len(),
        TREEKEM_EVENT_LOG_PER_GROUP_CAP,
        "state-only links are capped, each kept once"
    );
    assert_eq!(
        renames.first().map(String::as_str),
        Some(format!("rename {}", extra + 1).as_str()),
        "the oldest state-only links go first"
    );
    for foreign in ["rename 997", "rename 998"] {
        assert!(
            !renames.iter().any(|name| name == foreign),
            "a link whose actor did not sign it is not kept: {foreign}"
        );
    }
    assert_eq!(
        renames.last().map(String::as_str),
        Some("rename 999"),
        "#2003: another node's own signed link is kept"
    );
    assert!(
        log.iter()
            .any(|event| matches!(event, NamedGroupMetadataEvent::MemberRemoved { .. })),
        "the membership link is not evicted"
    );
    drop(logs);
    // The other way: more membership links than the cap evict only
    // membership links, never a state-only link.
    for step in 1..=(TREEKEM_EVENT_LOG_PER_GROUP_CAP as u64 + extra) {
        let mut membership = removal.clone();
        if let NamedGroupMetadataEvent::MemberRemoved { revision, .. } = &mut membership {
            *revision += step;
        }
        remember_treekem_membership_event(&state, &membership).await;
    }
    let logs = state.treekem_event_log.read().await;
    let log = logs.get(&stable).expect("the log holds the group");
    let count = |state_only: bool| {
        log.iter()
            .filter(|event| treekem_state_only_link(event).is_some() == state_only)
            .count()
    };
    assert_eq!(
        count(false),
        TREEKEM_EVENT_LOG_PER_GROUP_CAP,
        "membership links are capped"
    );
    assert_eq!(
        count(true),
        TREEKEM_EVENT_LOG_PER_GROUP_CAP,
        "no state-only link is evicted by membership links"
    );
    Ok(())
}

/// The membership filter reads the event's roster revision, which can lag
/// the state chain. After the joiner applied a served rename, its state
/// revision equals the next membership link's roster revision, and that
/// link has no new TreeKEM epoch (a roster-only leave shape). The responder
/// still serves it, by its commit revision, and does not serve the rename
/// again. RED before: the page was empty.
#[tokio::test]
async fn membership_link_behind_the_roster_clock_is_still_served() -> anyhow::Result<()> {
    let (responder, _responder_dir) = secure_endpoint_test_state().await?;
    let owner = responder.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let joiner = AgentKeypair::generate()?;
    let joiner_hex = hex::encode(joiner.agent_id().as_bytes());
    let base = base_group(owner, None)?;
    let stable = base.stable_group_id().to_string();
    let mut ahead = base.clone();
    let rename = seal_link(&mut ahead, owner, 2_000, |next| {
        next.name = "renamed before the leave".to_string();
    })?;
    let leave = seal_link(&mut ahead, owner, 3_000, |next| {
        next.remove_member(&agent(REMOVED), Some(agent(REMOVED)));
    })?;
    let key = install_stub(&responder, ahead).await?;
    seat_joiner_on_responder(&responder, &key, &joiner_hex).await;
    let rename_event = NamedGroupMetadataEvent::GroupMetadataUpdated {
        group_id: stable.clone(),
        revision: rename.revision,
        actor: owner_hex,
        name: Some("renamed before the leave".to_string()),
        description: None,
        commit: Some(rename.clone()),
    };
    let leave_event = NamedGroupMetadataEvent::MemberRemoved {
        target_key_package_b64: None,
        group_id: stable,
        // The roster clock lags the state chain by one.
        revision: rename.revision,
        actor: agent(REMOVED),
        agent_id: agent(REMOVED),
        treekem_commit_b64: None,
        treekem_epoch: None,
        secret_epoch: None,
        commit: Some(leave.clone()),
    };
    for event in [&rename_event, &leave_event] {
        remember_treekem_membership_event(&responder, event).await;
    }
    let recorder = &responder.named_group_test_recorders.catchup_responses;
    recorder.lock().expect("recorder").clear();
    handle_treekem_catchup_request(
        &responder,
        &joiner.agent_id(),
        &x0x::identity::MachineId([0x27; 32]),
        true,
        TreeKemCatchupRequest {
            message_type: "treekem_catchup_request".to_string(),
            group_id: key.clone(),
            requester_agent_id: joiner_hex,
            // The joiner applied the rename.
            from_revision: rename.revision,
            from_treekem_epoch: 0,
            current_state_hash: rename.state_hash.clone(),
            missing_prev_state_hash: None,
            target_member_id: None,
            limit: TREEKEM_CATCHUP_RESPONSE_EVENT_CAP,
            rejoin_query: None,
        },
    )
    .await;
    let payload = recorder
        .lock()
        .expect("recorder")
        .pop()
        .expect("responder sent a catch-up response");
    let page: TreeKemCatchupResponse = serde_json::from_slice(&payload)?;
    let served: Vec<_> = page
        .events
        .iter()
        .map(named_group_metadata_event_kind)
        .collect();
    assert_eq!(
        served,
        ["member_removed"],
        "the leave is served, the rename is not"
    );
    assert_eq!(
        page.events
            .first()
            .and_then(named_group_metadata_event_commit)
            .map(|commit| commit.state_hash.clone()),
        Some(leave.state_hash)
    );
    Ok(())
}

/// A current receiver counts a state-only link in the #1685 no-progress
/// stop. A truncated page with one refused rename (its actor is not the
/// page sender) stops the page loop. RED on main: the stop counted only
/// membership links, so the joiner asked for the same page again.
#[tokio::test]
async fn refused_state_only_page_stops_the_page_loop() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(&owner, None)?;
    let mut ahead = base.clone();
    let rename = seal_link(&mut ahead, &owner, 2_000, |next| {
        next.name = "refused".to_string();
    })?;
    let key = install_stub(&state, base.clone()).await?;
    let recorders = &state.named_group_test_recorders;
    recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(request_treekem_catchup_page(&state, &key, &owner.agent_id()).await);
    let response = TreeKemCatchupResponse {
        message_type: "treekem_catchup_response".to_string(),
        group_id: key.clone(),
        events: vec![NamedGroupMetadataEvent::GroupMetadataUpdated {
            group_id: base.stable_group_id().to_string(),
            revision: rename.revision,
            actor: agent(ADMIN),
            name: Some("refused".to_string()),
            description: None,
            commit: Some(rename),
        }],
        truncated: true,
        responder_state_hash: None,
        responder_state_revision: None,
        rejoin_answer: None,
    };
    handle_treekem_catchup_response(
        &state,
        &owner.agent_id(),
        &x0x::identity::MachineId([0x23; 32]),
        true,
        response,
    )
    .await;
    assert_eq!(
        head_of(&state, &key).await?.state_hash,
        base.state_hash,
        "the page applied nothing"
    );
    let stops = recorders.catchup_page_stops.lock().expect("stops").clone();
    assert!(
        stops.contains(&(key, owner_hex, TREEKEM_CATCHUP_PAGE_STOP_NO_PROGRESS)),
        "NO_PROGRESS stop recorded: {stops:?}"
    );
    Ok(())
}

/// A responder's REST unban is logged and served; the pre-Welcome joiner
/// applies it (on a TreeKEM group the unbanned seat becomes Removed).
#[tokio::test]
async fn responder_serves_its_unban_to_a_pre_welcome_joiner() -> anyhow::Result<()> {
    let (joiner, _joiner_dir) = secure_endpoint_test_state().await?;
    let (responder, _responder_dir) = secure_endpoint_test_state().await?;
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    let owner = responder.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let mut base = base_group(owner, None)?;
    seal_link(&mut base, owner, 1_500, |next| {
        next.ban_member(&agent(BANNED), Some(owner_hex.clone()));
    })?;
    let key = install_stub(&responder, base.clone()).await?;
    let response = unban_group_member(
        State(Arc::clone(&responder)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path((key.clone(), agent(BANNED))),
    )
    .await
    .into_response();
    assert_eq!(response.status(), StatusCode::OK, "the owner unbans");
    let terminal = head_of(&responder, &key).await?;
    let mut stub = base;
    arm(&mut stub, vec![terminal.state_hash.clone()], owner);
    install_stub(&joiner, stub).await?;
    seat_joiner_on_responder(&responder, &key, &joiner_hex).await;

    let served = page_from_responder(&joiner, &responder, &key).await?;

    assert_eq!(served, ["member_unbanned"], "the unban is served");
    let head = head_of(&joiner, &key).await?;
    assert_eq!(
        head.state_hash, terminal.state_hash,
        "the joiner is at the head"
    );
    assert!(!head.is_banned(&agent(BANNED)), "the unban applied");
    assert!(!head.has_active_member(&joiner_hex), "still pre-Welcome");
    assert_no_tree(&joiner, &key).await;
    Ok(())
}

/// ADR 0109 §2 rule (b): a pre-Welcome node refuses a link that changes
/// the policy hash, and the `PolicyUpdated` apply has no pre-Welcome
/// check. So the responder neither logs nor serves a policy link, from
/// the REST path or from `remember_treekem_membership_event`.
#[tokio::test]
async fn policy_links_are_not_logged_or_served() -> anyhow::Result<()> {
    let (joiner, _joiner_dir) = secure_endpoint_test_state().await?;
    let (responder, _responder_dir) = secure_endpoint_test_state().await?;
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    let owner = responder.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(owner, None)?;
    let key = install_stub(&joiner, base.clone()).await?;
    install_stub(&responder, base.clone()).await?;
    let req: UpdateGroupPolicyRequest = serde_json::from_value(serde_json::json!({
        "discoverability": "public_directory"
    }))?;
    let response = update_group_policy(
        State(Arc::clone(&responder)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(key.clone()),
        Json(req),
    )
    .await
    .into_response();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the owner updates the policy"
    );
    let mut ahead = base.clone();
    let commit = seal_link(&mut ahead, owner, 2_000, |next| {
        next.policy.discoverability = x0x::groups::GroupDiscoverability::PublicDirectory;
    })?;
    let policy = ahead.policy.clone();
    remember_treekem_membership_event(
        &responder,
        &NamedGroupMetadataEvent::PolicyUpdated {
            group_id: base.stable_group_id().to_string(),
            revision: commit.revision,
            actor: owner_hex,
            policy,
            commit: Some(commit),
        },
    )
    .await;
    let logged = responder
        .treekem_event_log
        .read()
        .await
        .values()
        .any(|log| {
            log.iter()
                .any(|event| matches!(event, NamedGroupMetadataEvent::PolicyUpdated { .. }))
        });
    assert!(!logged, "no policy link is logged");
    seat_joiner_on_responder(&responder, &key, &joiner_hex).await;

    let served = page_from_responder(&joiner, &responder, &key).await?;

    assert!(served.is_empty(), "no policy link is served: {served:?}");
    assert_eq!(head_of(&joiner, &key).await?.policy, base.policy);
    Ok(())
}

/// One state-only link: the record before it, its commit and its event.
type Link = (
    GroupInfo,
    x0x::groups::GroupStateCommit,
    NamedGroupMetadataEvent,
);

/// The three state-only links on one owner chain after `base`: role change,
/// rename and unban (the unbanned seat was banned in `base`).
fn state_only_links(base: &GroupInfo, owner: &AgentKeypair) -> anyhow::Result<Vec<Link>> {
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let stable = base.stable_group_id().to_string();
    let mut ahead = base.clone();
    let mut links = Vec::new();
    let before = ahead.clone();
    let role = seal_link(&mut ahead, owner, 2_000, |next| {
        next.set_member_role(&agent(PROMOTED), x0x::groups::GroupRole::Admin);
    })?;
    let event = NamedGroupMetadataEvent::MemberRoleUpdated {
        group_id: stable.clone(),
        revision: role.revision,
        actor: owner_hex.clone(),
        agent_id: agent(PROMOTED),
        role: x0x::groups::GroupRole::Admin,
        commit: Some(role.clone()),
        card_delegation: None,
    };
    links.push((before, role, event));
    let before = ahead.clone();
    let rename = seal_link(&mut ahead, owner, 3_000, |next| {
        next.name = "renamed on a page".to_string();
    })?;
    let event = NamedGroupMetadataEvent::GroupMetadataUpdated {
        group_id: stable.clone(),
        revision: rename.revision,
        actor: owner_hex.clone(),
        name: Some("renamed on a page".to_string()),
        description: None,
        commit: Some(rename.clone()),
    };
    links.push((before, rename, event));
    let before = ahead.clone();
    let unban = seal_link(&mut ahead, owner, 4_000, |next| {
        if let Some(member) = next.members_v2.get_mut(&agent(BANNED)) {
            member.state = x0x::groups::GroupMemberState::Removed;
            member.updated_at = 4_000;
            member.removed_by = None;
        }
    })?;
    let event = NamedGroupMetadataEvent::MemberUnbanned {
        group_id: stable,
        revision: unban.revision,
        actor: owner_hex,
        agent_id: agent(BANNED),
        commit: Some(unban.clone()),
    };
    links.push((before, unban, event));
    Ok(links)
}

/// A TreeKEM base with `BANNED` banned, signed by `owner`.
fn base_with_ban(owner: &AgentKeypair) -> anyhow::Result<GroupInfo> {
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let mut base = base_group(owner, None)?;
    seal_link(&mut base, owner, 1_500, |next| {
        next.ban_member(&agent(BANNED), Some(owner_hex));
    })?;
    Ok(base)
}

/// `deliver_page`, with the `treekem.trace` text it produced.
async fn page_trace(
    state: &Arc<AppState>,
    key: &str,
    sender: &AgentKeypair,
    events: Vec<NamedGroupMetadataEvent>,
) -> String {
    #[derive(Clone, Default)]
    struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let sink = Sink::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    deliver_page(state, key, sender, events).await;
    drop(guard);
    let bytes = sink.0.lock().expect("sink").clone();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// ADR 0109 rule (b) on a page: an unarmed pre-Welcome joiner refuses a
/// page-served role change, rename and unban, each with the rule (b)
/// label. RED before: the ordinary apply took them with no armed sequence.
#[tokio::test]
async fn unarmed_pre_welcome_joiner_refuses_page_state_only_links() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    let base = base_with_ban(&owner)?;
    for (stub, _, event) in state_only_links(&base, &owner)? {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let key = install_stub(&state, stub.clone()).await?;
        let kind = named_group_metadata_event_kind(&event);
        let trace = page_trace(&state, &key, &owner, vec![event]).await;
        let head = head_of(&state, &key).await?;
        assert_eq!(head.state_hash, stub.state_hash, "{kind}: nothing applied");
        assert!(
            trace.contains("pre_welcome_no_armed_sequence"),
            "{kind}: the rule (b) label is logged: {trace}"
        );
    }
    Ok(())
}

/// Control: rule (b) gates page links only. The same rename by gossip or
/// direct message (the ordinary apply, no page) still applies on an
/// unarmed pre-Welcome joiner, as before.
#[tokio::test]
async fn unarmed_pre_welcome_joiner_still_applies_a_gossip_rename() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let base = base_with_ban(&owner)?;
    let (stub, rename, event) = state_only_links(&base, &owner)?.swap_remove(1);
    let key = install_stub(&state, stub).await?;

    let _ = apply_named_group_metadata_event(&state, event, owner.agent_id(), true, None).await;

    let head = head_of(&state, &key).await?;
    assert_eq!(
        head.state_hash, rename.state_hash,
        "the gossip rename applied"
    );
    assert_eq!(head.name, "renamed on a page");
    let local = hex::encode(state.agent.agent_id().as_bytes());
    assert!(!head.has_active_member(&local), "still pre-Welcome");
    Ok(())
}

/// The dedupe key names the signed state hash: two different state-only
/// links at one revision (two branches of the chain) are both kept.
#[tokio::test]
async fn two_state_only_links_at_one_revision_are_both_kept() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = state.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(owner, None)?;
    let stable = base.stable_group_id().to_string();
    let mut revisions = Vec::new();
    for name in ["branch one", "branch two"] {
        let mut branch = base.clone();
        let commit = seal_link(&mut branch, owner, 2_000, |next| {
            next.name = name.to_string()
        })?;
        revisions.push(commit.revision);
        let event = NamedGroupMetadataEvent::GroupMetadataUpdated {
            group_id: stable.clone(),
            revision: commit.revision,
            actor: owner_hex.clone(),
            name: Some(name.to_string()),
            description: None,
            commit: Some(commit),
        };
        remember_treekem_membership_event(&state, &event).await;
    }
    assert_eq!(revisions[0], revisions[1], "one revision");
    let logs = state.treekem_event_log.read().await;
    let log = logs.get(&stable).expect("the log holds the group");
    assert_eq!(log.len(), 2, "both links are kept");
    Ok(())
}

/// Review round 3, regression guard: a gossip role update parked for a
/// member who is not seated yet (#876) still applies once a page approval
/// seats that member. On a pre-Welcome TreeKEM node the page approval is
/// queued (`treekem_not_ready`) and applied by the TreeKEM replay after
/// the page loop, so this path passed before the fix too.
/// `apply_nested_in_a_page_scope_is_not_a_page_link` pins the scoping.
#[tokio::test]
async fn parked_gossip_role_update_replayed_by_a_page_link_still_applies() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = base_group(&owner, None)?;
    let stable = base.stable_group_id().to_string();
    let mut ahead = base.clone();
    let revision = base.state_revision + 1;
    let approval = seal_link(&mut ahead, &owner, 2_000, |next| {
        set_join_request_approved(
            next,
            REQUEST_ID,
            &owner_hex,
            &agent(REQUESTER),
            revision,
            2_000,
        );
        next.set_member_treekem_key_package_hash(&agent(REQUESTER), KEY_PACKAGE_HASH.to_string());
        take_treekem_epoch(next);
    })?;
    let role = seal_link(&mut ahead, &owner, 3_000, |next| {
        next.set_member_role(&agent(REQUESTER), x0x::groups::GroupRole::Admin);
    })?;
    let approval_event = NamedGroupMetadataEvent::JoinRequestApproved {
        group_id: stable.clone(),
        request_id: REQUEST_ID.to_string(),
        revision: approval.revision,
        actor: owner_hex.clone(),
        requester_agent_id: agent(REQUESTER),
        treekem_commit_b64: treekem_commit_b64(),
        treekem_welcome_b64: Some(BASE64.encode(b"issue1623-welcome-for-requester")),
        welcome_ref: None,
        treekem_epoch: Some(TREEKEM_EPOCH),
        treekem_key_package_hash: Some(KEY_PACKAGE_HASH.to_string()),
        commit: Some(approval.clone()),
    };
    let role_event = NamedGroupMetadataEvent::MemberRoleUpdated {
        group_id: stable,
        revision: role.revision,
        actor: owner_hex,
        agent_id: agent(REQUESTER),
        role: x0x::groups::GroupRole::Admin,
        commit: Some(role.clone()),
        card_delegation: None,
    };
    // The armed sequence holds the approval only, so rule (b) would refuse
    // the role update as a page link.
    let mut stub = base.clone();
    arm(&mut stub, vec![approval.state_hash.clone()], &owner);
    let key = install_stub(&state, stub).await?;

    // Gossip first: the requester is not seated, so the update is parked.
    let _ =
        apply_named_group_metadata_event(&state, role_event, owner.agent_id(), true, None).await;
    assert_eq!(
        head_of(&state, &key).await?.state_hash,
        base.state_hash,
        "parked"
    );
    // The page approval seats the requester and replays the parked update.
    deliver_page(&state, &key, &owner, vec![approval_event]).await;

    let head = head_of(&state, &key).await?;
    assert_eq!(
        head.state_hash, role.state_hash,
        "the replayed gossip role update applied after the page approval"
    );
    assert_eq!(
        head.caller_role(&agent(REQUESTER)),
        Some(x0x::groups::GroupRole::Admin)
    );
    let local = hex::encode(state.agent.agent_id().as_bytes());
    assert!(!head.has_active_member(&local), "still pre-Welcome");
    Ok(())
}

/// The rule (b) page gate skips a node that is not pre-Welcome: an Active
/// node, and a node that holds a local TreeKEM group. Each applies an
/// unarmed page rename by the ordinary path.
#[tokio::test]
async fn page_gate_skips_active_and_tree_holding_nodes() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    for case in ["active seat", "local tree"] {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let local = hex::encode(state.agent.agent_id().as_bytes());
        let seat = (case == "active seat").then_some(local.as_str());
        let base = base_group(&owner, seat)?;
        let (stub, rename, event) = state_only_links(&base, &owner)?
            .into_iter()
            .find(|(_, _, event)| {
                matches!(event, NamedGroupMetadataEvent::GroupMetadataUpdated { .. })
            })
            .ok_or_else(|| anyhow::anyhow!("rename link"))?;
        let key = install_stub(&state, stub).await?;
        if case == "local tree" {
            let group_bytes = hex::decode(&key)?;
            let seed = agent_treekem_seed(&state.agent, &group_bytes);
            let tree =
                x0x::mls::TreeKemMlsGroup::create(group_bytes, state.agent.agent_id(), &seed)?;
            state
                .treekem_groups
                .write()
                .await
                .insert(key.clone(), Arc::new(tokio::sync::Mutex::new(tree)));
        }

        deliver_page(&state, &key, &owner, vec![event]).await;

        let head = head_of(&state, &key).await?;
        assert_eq!(
            head.state_hash, rename.state_hash,
            "{case}: the page rename applied"
        );
    }
    Ok(())
}

/// Review round 3: the page flag names the one page link. Any other apply
/// that runs inside that page link's apply (a replay of a parked or held
/// gossip copy) keeps the ordinary apply. Here an unarmed pre-Welcome
/// joiner applies a gossip rename inside the page scope of another link,
/// and the rename applies. With a flag that covers the whole page apply
/// (the round 2 shape), rule (b) refuses it.
#[tokio::test]
async fn apply_nested_in_a_page_scope_is_not_a_page_link() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let base = base_with_ban(&owner)?;
    let (stub, rename, event) = state_only_links(&base, &owner)?.swap_remove(1);
    let key = install_stub(&state, stub).await?;
    let other_page_link = "a1".repeat(32);

    let _ = TREEKEM_CATCHUP_PAGE_LINK
        .scope(
            other_page_link,
            apply_named_group_metadata_event(&state, event, owner.agent_id(), true, None),
        )
        .await;

    let head = head_of(&state, &key).await?;
    assert_eq!(
        head.state_hash, rename.state_hash,
        "the nested gossip rename keeps the ordinary apply"
    );
    Ok(())
}

// ─── #1623: the `JoinRequestRejected` link ─────────────────────────────────
// A reject is an admin-signed chain link (`reject_join_request` seals a
// commit). The state hash does not cover join requests, and an invite stub
// holds none, so a pre-Welcome joiner cannot check "the request is pending".

/// The joiner's record as an invite builds it: no join request records.
fn invite_stub(base: &GroupInfo) -> GroupInfo {
    let mut stub = base.clone();
    stub.join_requests.clear();
    stub
}

/// The owner's reject of `REQUEST_ID` after `base`: its commit and event.
fn reject_link(
    base: &GroupInfo,
    owner: &AgentKeypair,
) -> anyhow::Result<(x0x::groups::GroupStateCommit, NamedGroupMetadataEvent)> {
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let mut ahead = base.clone();
    let commit = seal_link(&mut ahead, owner, 2_000, |next| {
        set_join_request_rejected(next, REQUEST_ID, &owner_hex, 2_000);
    })?;
    let event = NamedGroupMetadataEvent::JoinRequestRejected {
        group_id: base.stable_group_id().to_string(),
        request_id: REQUEST_ID.to_string(),
        actor: owner_hex,
        requester_agent_id: agent(REQUESTER),
        commit: Some(commit.clone()),
        request_binding: None,
    };
    Ok((commit, event))
}

/// RED on main: the responder's REST reject was never logged, so the page
/// served only the rename after it, which does not link to the joiner's
/// base. The joiner's stub holds no join request, as an invite stub does.
#[tokio::test]
async fn responder_serves_its_join_request_reject_to_a_pre_welcome_joiner() -> anyhow::Result<()> {
    let (joiner, _joiner_dir) = secure_endpoint_test_state().await?;
    let (responder, _responder_dir) = secure_endpoint_test_state().await?;
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    let owner = responder.agent.identity().agent_keypair();
    let base = base_group(owner, None)?;
    let key = install_stub(&responder, base.clone()).await?;
    let owner_ctx = || {
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true })
    };
    let response = reject_join_request(
        State(Arc::clone(&responder)),
        owner_ctx(),
        Path((key.clone(), REQUEST_ID.to_string())),
    )
    .await
    .into_response();
    assert_eq!(response.status(), StatusCode::OK, "the owner rejects");
    let reject_hash = head_of(&responder, &key).await?.state_hash;
    let response = update_named_group(
        State(Arc::clone(&responder)),
        owner_ctx(),
        Path(key.clone()),
        Json(UpdateGroupRequest {
            name: Some("renamed after the reject".to_string()),
            description: None,
        }),
    )
    .await
    .into_response();
    assert_eq!(response.status(), StatusCode::OK, "the owner renames");
    let terminal = head_of(&responder, &key).await?;
    // The log keeps one copy of the reject.
    let logged_rejects = || async {
        let logs = responder.treekem_event_log.read().await;
        let rejects: Vec<NamedGroupMetadataEvent> = logs
            .get(base.stable_group_id())
            .into_iter()
            .flatten()
            .filter(|event| named_group_metadata_event_kind(event) == "join_request_rejected")
            .cloned()
            .collect();
        rejects
    };
    let rejects = logged_rejects().await;
    assert_eq!(rejects.len(), 1, "the signer logs its reject");
    remember_treekem_membership_event(&responder, &rejects[0]).await;
    assert_eq!(logged_rejects().await.len(), 1, "a second copy is not kept");
    let mut stub = invite_stub(&base);
    arm(
        &mut stub,
        vec![reject_hash, terminal.state_hash.clone()],
        owner,
    );
    install_stub(&joiner, stub).await?;
    seat_joiner_on_responder(&responder, &key, &joiner_hex).await;

    let served = page_from_responder(&joiner, &responder, &key).await?;

    assert_eq!(
        served,
        ["join_request_rejected", "group_metadata_updated"],
        "the reject and the rename are served, in chain order"
    );
    let head = head_of(&joiner, &key).await?;
    assert_eq!(
        head.state_hash, terminal.state_hash,
        "the joiner is at the head"
    );
    assert_eq!(head.name, "renamed after the reject");
    assert!(
        head.join_requests.is_empty(),
        "no request record is taken from the event"
    );
    assert!(!head.has_active_member(&joiner_hex), "still pre-Welcome");
    assert_eq!(
        head.secret_epoch, base.secret_epoch,
        "no epoch from the chain"
    );
    assert_no_tree(&joiner, &key).await;
    Ok(())
}

/// A page-served reject on a pre-Welcome joiner obeys ADR 0109 rule (b).
/// Inside an armed sequence it applies, with or without the request record.
/// With no armed sequence it is refused with the rule (b) label (RED
/// before: the ordinary apply took it). A request that is known and not
/// pending is refused, as on a member.
#[tokio::test]
async fn pre_welcome_page_reject_link_obeys_rule_b() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    let base = base_group(&owner, None)?;
    let (commit, event) = reject_link(&base, &owner)?;
    let armed = |mut stub: GroupInfo| {
        arm(&mut stub, vec![commit.state_hash.clone()], &owner);
        stub
    };
    let mut resolved = base.clone();
    set_join_request_cancelled(&mut resolved, REQUEST_ID, &agent(REQUESTER));
    // (case, stub, applies)
    let cases = [
        ("armed, no request record", armed(invite_stub(&base)), true),
        ("armed, pending request", armed(base.clone()), true),
        ("armed, request not pending", armed(resolved), false),
        ("unarmed, pending request", base.clone(), false),
        ("unarmed, no request record", invite_stub(&base), false),
    ];
    for (case, stub, applies) in cases {
        let (state, _dir) = secure_endpoint_test_state().await?;
        let was_armed = stub.invite_lineage.is_some();
        let held_request = stub.join_requests.contains_key(REQUEST_ID);
        let key = install_stub(&state, stub).await?;
        let trace = page_trace(&state, &key, &owner, vec![event.clone()]).await;
        let head = head_of(&state, &key).await?;
        if !applies {
            assert_eq!(head.state_hash, base.state_hash, "{case}: nothing applied");
            assert_eq!(
                trace.contains("pre_welcome_no_armed_sequence"),
                !was_armed,
                "{case}: the rule (b) label: {trace}"
            );
            continue;
        }
        assert_eq!(
            head.state_hash, commit.state_hash,
            "{case}: the link applied"
        );
        assert_eq!(
            head.join_requests
                .get(REQUEST_ID)
                .map(|request| request.status),
            held_request.then_some(x0x::groups::JoinRequestStatus::Rejected),
            "{case}: a held request is resolved; none is created"
        );
        let local = hex::encode(state.agent.agent_id().as_bytes());
        assert!(!head.has_active_member(&local), "{case}: still pre-Welcome");
        assert_no_tree(&state, &key).await;
    }
    Ok(())
}

/// The reject with no request record applies only as a page link on a
/// pre-Welcome node, and only when the page sender is the event's `actor`
/// and an Active admin. A copy from another admin, a copy that a Member
/// sends under its own name, a gossip copy and a copy on a seated node are
/// refused.
#[tokio::test]
async fn reject_without_a_request_record_needs_the_signer_and_a_page() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    let page = |state: Arc<AppState>, event: NamedGroupMetadataEvent, sender: AgentId| async move {
        let page_link = named_group_metadata_event_commit(&event)
            .map(|commit| commit.state_hash.clone())
            .unwrap_or_default();
        let _ = TREEKEM_CATCHUP_PAGE_LINK
            .scope(
                page_link,
                apply_named_group_metadata_event(&state, event, sender, true, None),
            )
            .await;
    };
    // A page link from another Active admin, not the signer.
    let base = base_group(&owner, None)?;
    let (commit, event) = reject_link(&base, &owner)?;
    let mut stub = invite_stub(&base);
    arm(&mut stub, vec![commit.state_hash.clone()], &owner);
    let (state, _dir) = secure_endpoint_test_state().await?;
    let key = install_stub(&state, stub.clone()).await?;
    page(Arc::clone(&state), event.clone(), AgentId([0x51; 32])).await;
    assert_eq!(
        head_of(&state, &key).await?.state_hash,
        base.state_hash,
        "a relayed reject is refused"
    );
    // A Member is the page sender and the event's `actor`. The commit is
    // the owner's and does not cover `actor`, so only the role check
    // refuses this copy.
    let mut by_member = event.clone();
    if let NamedGroupMetadataEvent::JoinRequestRejected { actor, .. } = &mut by_member {
        *actor = agent(PROMOTED);
    }
    page(Arc::clone(&state), by_member, AgentId([0x52; 32])).await;
    assert_eq!(
        head_of(&state, &key).await?.state_hash,
        base.state_hash,
        "a reject that a Member sends under its own name is refused"
    );
    // A gossip or direct-message copy from the signer (no page).
    let _ = apply_named_group_metadata_event(&state, event, owner.agent_id(), true, None).await;
    assert_eq!(
        head_of(&state, &key).await?.state_hash,
        base.state_hash,
        "a gossip reject with no request record is refused"
    );
    // A page link on a node that holds an Active seat.
    let (state, _dir) = secure_endpoint_test_state().await?;
    let local = hex::encode(state.agent.agent_id().as_bytes());
    let seated = base_group(&owner, Some(&local))?;
    let (commit, event) = reject_link(&seated, &owner)?;
    let mut stub = invite_stub(&seated);
    arm(&mut stub, vec![commit.state_hash.clone()], &owner);
    let key = install_stub(&state, stub).await?;
    page(Arc::clone(&state), event, owner.agent_id()).await;
    assert_eq!(
        head_of(&state, &key).await?.state_hash,
        seated.state_hash,
        "a seated node keeps the request check"
    );
    Ok(())
}

// ─── #1623: the signed reject names the request that it rejects ────────────
// RED on main: the commit of a reject covers no request, so a copy with
// another `request_id` passed every check.

const OTHER_REQUESTER: &str = "56";
const OTHER_REQUEST_ID: &str = "issue1623-other-request";

/// `base` with a second pending request. Join requests are in no signed
/// root, so the sealed head is unchanged.
fn with_second_request(mut base: GroupInfo) -> GroupInfo {
    let mut request = x0x::groups::JoinRequest::new(
        base.stable_group_id().to_string(),
        agent(OTHER_REQUESTER),
        None,
        600,
    );
    request.request_id = OTHER_REQUEST_ID.to_string();
    set_join_request_created(&mut base, request, None);
    base
}

/// The reject of `REQUEST_ID` that the real REST route signs on
/// `responder`, read from its catch-up log.
async fn route_reject(
    responder: &Arc<AppState>,
    base: &GroupInfo,
) -> anyhow::Result<NamedGroupMetadataEvent> {
    let key = install_stub(responder, base.clone()).await?;
    let response = reject_join_request(
        State(Arc::clone(responder)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path((key, REQUEST_ID.to_string())),
    )
    .await
    .into_response();
    anyhow::ensure!(response.status() == StatusCode::OK, "the owner rejects");
    let logs = responder.treekem_event_log.read().await;
    logs.get(base.stable_group_id())
        .into_iter()
        .flatten()
        .find(|event| named_group_metadata_event_kind(event) == "join_request_rejected")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("the signer logs its reject"))
}

/// A wire copy of `event` with JSON fields set (`Some`) or removed (`None`).
fn rewritten(
    event: &NamedGroupMetadataEvent,
    edits: &[(&str, Option<&str>)],
) -> anyhow::Result<NamedGroupMetadataEvent> {
    let mut value = serde_json::to_value(event)?;
    let fields = value
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("an event is a JSON object"))?;
    for (field, text) in edits {
        match text {
            Some(text) => fields.insert((*field).to_string(), serde_json::json!(text)),
            None => fields.remove(*field),
        };
    }
    Ok(serde_json::from_value(value)?)
}

fn request_status(head: &GroupInfo, request_id: &str) -> Option<x0x::groups::JoinRequestStatus> {
    head.join_requests
        .get(request_id)
        .map(|request| request.status)
}

/// A seated member holds two pending requests. Only the reject as its
/// signer made it applies. A copy that names the other request, or another
/// requester, is refused, from the signer and from another admin, with the
/// binding or with the binding removed.
#[tokio::test]
async fn relabelled_reject_is_refused_on_a_seated_member() -> anyhow::Result<()> {
    use x0x::groups::JoinRequestStatus::{Pending, Rejected};
    let other_admin = agent(ADMIN);
    let other_requester = agent(OTHER_REQUESTER);
    // (case, edits, sent by the signer, applies)
    type Edits<'a> = Vec<(&'a str, Option<&'a str>)>;
    let cases: [(&str, Edits, bool, bool); 7] = [
        ("the signer's own copy", vec![], true, true),
        (
            "the signer's copy with no binding (a signer older than #1623)",
            vec![("request_binding", None)],
            true,
            true,
        ),
        (
            "the request_id is changed",
            vec![("request_id", Some(OTHER_REQUEST_ID))],
            true,
            false,
        ),
        (
            "the requester is changed",
            vec![("requester_agent_id", Some(&other_requester))],
            true,
            false,
        ),
        (
            "another admin names another request",
            vec![
                ("request_id", Some(OTHER_REQUEST_ID)),
                ("actor", Some(&other_admin)),
            ],
            false,
            false,
        ),
        (
            "another admin removes the binding and names another request",
            vec![
                ("request_binding", None),
                ("request_id", Some(OTHER_REQUEST_ID)),
                ("actor", Some(&other_admin)),
            ],
            false,
            false,
        ),
        (
            "another admin removes the binding and keeps the request",
            vec![("request_binding", None), ("actor", Some(&other_admin))],
            false,
            false,
        ),
    ];
    let mut wrong = Vec::new();
    for (case, edits, from_signer, applies) in cases {
        let (responder, _responder_dir) = secure_endpoint_test_state().await?;
        let (member, _member_dir) = secure_endpoint_test_state().await?;
        let owner = responder.agent.identity().agent_keypair();
        let member_hex = hex::encode(member.agent.agent_id().as_bytes());
        let base = with_second_request(base_group(owner, Some(&member_hex))?);
        let honest = route_reject(&responder, &base).await?;
        let rejected = head_of(&responder, &base.mls_group_id).await?;
        let key = install_stub(&member, base.clone()).await?;
        let sender = if from_signer {
            owner.agent_id()
        } else {
            AgentId([0x51; 32])
        };

        let _ = apply_named_group_metadata_event(
            &member,
            rewritten(&honest, &edits)?,
            sender,
            true,
            None,
        )
        .await;

        let head = head_of(&member, &key).await?;
        let expected = if applies { &rejected } else { &base };
        let got = (
            head.state_hash == rejected.state_hash,
            request_status(&head, REQUEST_ID),
            request_status(&head, OTHER_REQUEST_ID),
        );
        let want = (
            expected.state_hash == rejected.state_hash,
            Some(if applies { Rejected } else { Pending }),
            Some(Pending),
        );
        if got != want {
            wrong.push(format!(
                "{case}: (applied, request, other request) is {got:?}, not {want:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// The #1844 page path: a pre-Welcome joiner holds no request record. It
/// applies the signer's page reject, with the binding or (older signer)
/// with none. It refuses a copy that names another request or requester,
/// a binding that is not the signer's signature, and every copy that
/// another admin presents under its own name.
#[tokio::test]
async fn relabelled_page_reject_is_refused_on_a_pre_welcome_joiner() -> anyhow::Result<()> {
    let (responder, _responder_dir) = secure_endpoint_test_state().await?;
    let owner = responder.agent.identity().agent_keypair();
    let base = with_second_request(base_group(owner, None)?);
    let honest = route_reject(&responder, &base).await?;
    let rejected = head_of(&responder, &base.mls_group_id).await?;
    let other_admin = agent(ADMIN);
    let other_requester = agent(OTHER_REQUESTER);
    type Edits<'a> = Vec<(&'a str, Option<&'a str>)>;
    // (case, edits, the page sender is the signer, applies)
    let cases: [(&str, Edits, bool, bool); 8] = [
        ("the signer's own copy", vec![], true, true),
        (
            "the signer's copy with no binding (a signer older than #1623)",
            vec![("request_binding", None)],
            true,
            true,
        ),
        (
            "the request_id is changed",
            vec![("request_id", Some(OTHER_REQUEST_ID))],
            true,
            false,
        ),
        (
            "the requester is changed",
            vec![("requester_agent_id", Some(&other_requester))],
            true,
            false,
        ),
        (
            "the binding is not a signature",
            vec![("request_binding", Some("00"))],
            true,
            false,
        ),
        (
            "another admin presents the signer's bound reject",
            vec![("actor", Some(&other_admin))],
            false,
            false,
        ),
        (
            "another admin presents the signer's commit with no binding",
            vec![("request_binding", None), ("actor", Some(&other_admin))],
            false,
            false,
        ),
        (
            "another admin removes the binding and names another request",
            vec![
                ("request_binding", None),
                ("request_id", Some(OTHER_REQUEST_ID)),
                ("actor", Some(&other_admin)),
            ],
            false,
            false,
        ),
    ];
    let mut wrong = Vec::new();
    for (case, edits, from_signer, applies) in cases {
        let (joiner, _joiner_dir) = secure_endpoint_test_state().await?;
        let mut stub = invite_stub(&base);
        arm(&mut stub, vec![rejected.state_hash.clone()], owner);
        let key = install_stub(&joiner, stub).await?;
        let sender = if from_signer {
            owner.agent_id()
        } else {
            AgentId([0x51; 32])
        };

        let _ = TREEKEM_CATCHUP_PAGE_LINK
            .scope(
                rejected.state_hash.clone(),
                apply_named_group_metadata_event(
                    &joiner,
                    rewritten(&honest, &edits)?,
                    sender,
                    true,
                    None,
                ),
            )
            .await;

        let head = head_of(&joiner, &key).await?;
        let applied = head.state_hash == rejected.state_hash;
        if applied != applies || (!applied && head.state_hash != base.state_hash) {
            wrong.push(format!("{case}: applied is {applied}, not {applies}"));
        }
        assert!(head.join_requests.is_empty(), "{case}: no request record");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// Mixed versions, wire shape. The binding is one more JSON field, written
/// last and only when it is set. A v0.48.1 decoder (no such field, no
/// `deny_unknown_fields`) reads the new event and gets the same commit. A
/// reject from v0.48.1 decodes here with no binding.
#[test]
fn reject_binding_is_an_additive_wire_field() -> anyhow::Result<()> {
    /// The `JoinRequestRejected` variant as v0.48.1 declares it.
    #[derive(Debug, Deserialize)]
    #[serde(tag = "event", rename_all = "snake_case")]
    enum ReleasedEvent {
        JoinRequestRejected {
            group_id: String,
            request_id: String,
            actor: String,
            requester_agent_id: String,
            #[serde(default)]
            commit: Option<x0x::groups::GroupStateCommit>,
        },
    }
    let owner = AgentKeypair::generate()?;
    let base = base_group(&owner, None)?;
    let (commit, legacy) = reject_link(&base, &owner)?;
    let binding = x0x::groups::state_commit::sign_join_request_reject(
        &commit,
        REQUEST_ID,
        &agent(REQUESTER),
        &owner,
    )?;
    let mut bound = legacy.clone();
    if let NamedGroupMetadataEvent::JoinRequestRejected {
        request_binding, ..
    } = &mut bound
    {
        *request_binding = Some(binding.clone());
    }

    let legacy_wire = serde_json::to_string(&legacy)?;
    let bound_wire = serde_json::to_string(&bound)?;
    assert!(
        !legacy_wire.contains("request_binding"),
        "no binding: the v0.48.1 bytes"
    );
    assert_eq!(
        bound_wire,
        format!(
            "{},\"request_binding\":\"{binding}\"}}",
            legacy_wire.strip_suffix('}').unwrap_or_default()
        ),
        "the binding is the last field"
    );
    let ReleasedEvent::JoinRequestRejected {
        group_id,
        request_id,
        actor,
        requester_agent_id,
        commit: released_commit,
    } = serde_json::from_str(&bound_wire)?;
    assert_eq!(
        (group_id.as_str(), request_id.as_str()),
        (base.stable_group_id(), REQUEST_ID)
    );
    assert_eq!(actor, hex::encode(owner.agent_id().as_bytes()));
    assert_eq!(requester_agent_id, agent(REQUESTER));
    assert_eq!(released_commit.as_ref(), Some(&commit));
    assert_eq!(
        released_commit.map(|commit| commit.verify_structure()),
        Some(Ok(())),
        "the commit's signed bytes are unchanged"
    );
    assert_eq!(
        serde_json::from_str::<NamedGroupMetadataEvent>(&legacy_wire)?,
        legacy,
        "a v0.48.1 reject decodes with no binding"
    );
    Ok(())
}

/// The step that the ordinary apply and the GSS held-chain walk share
/// (#1606) refuses a reject that does not name the signer's request.
#[test]
fn reject_step_refuses_a_request_that_the_signer_did_not_name() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let base = with_second_request(base_group(&owner, None)?);
    let (commit, _) = reject_link(&base, &owner)?;
    let requester = agent(REQUESTER);
    let binding = x0x::groups::state_commit::sign_join_request_reject(
        &commit, REQUEST_ID, &requester, &owner,
    )?;
    let step = |request_id: &str, actor: &str, sender: &str, binding: Option<&str>| {
        event_steps::join_request_rejected(
            &base,
            sender,
            event_steps::RejectedRequest {
                request_id,
                actor,
                requester_agent_id: &requester,
                request_binding: binding,
            },
            &commit,
        )
        .is_ok()
    };
    let admin = agent(ADMIN);
    assert!(step(REQUEST_ID, &owner_hex, &owner_hex, Some(&binding)));
    assert!(
        step(REQUEST_ID, &owner_hex, &owner_hex, None),
        "a reject of a signer older than #1623"
    );
    assert!(
        !step(OTHER_REQUEST_ID, &owner_hex, &owner_hex, Some(&binding)),
        "the binding names another request"
    );
    assert!(
        !step(REQUEST_ID, &owner_hex, &owner_hex, Some("00")),
        "a binding that is not a signature"
    );
    assert!(
        !step(OTHER_REQUEST_ID, &admin, &admin, None),
        "another admin cannot present the signer's commit with no binding"
    );
    assert!(
        !step(REQUEST_ID, &admin, &admin, Some(&binding)),
        "another admin cannot present the signer's commit with its binding"
    );
    Ok(())
}

/// #1427: a removal this node signed, saved to its catch-up log and, after
/// a restart, loaded back. `s4_open` opens an S4 row for the removed
/// member before the load. Returns the logged event keys after the load,
/// the expected key, and whether the saved file existed.
async fn issue1427_restart_with_saved_removal(
    s4_open: bool,
) -> anyhow::Result<(Vec<Option<String>>, Option<String>, bool)> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = state.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let mut ahead = base_group(owner, None)?;
    let base = ahead.clone();
    let removal = seal_link(&mut ahead, owner, 2_000, |next| {
        next.remove_member(&agent(REMOVED), Some(owner_hex.clone()));
        take_treekem_epoch(next);
    })?;
    let removal = removal_event(&base, &owner_hex, &removal);
    let group_id = named_group_metadata_event_group_id(&removal).to_string();
    let stable = ahead.stable_group_id().to_string();
    state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), ahead);
    remember_treekem_membership_event(&state, &removal).await;
    let saved = treekem_catchup_log_path(&state, &group_id).exists();

    // A restart starts with an empty in-memory log; the S4 store loads
    // first.
    state.treekem_event_log.write().await.clear();
    if s4_open {
        let target: [u8; 32] = hex::decode(agent(REMOVED))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("agent id length"))?;
        revocation_eviction::open_fallback_row_for_test(&state, &stable, target, &group_id).await;
    }
    restore_treekem_catchup_logs(&state).await;
    let restored = state
        .treekem_event_log
        .read()
        .await
        .get(&group_id)
        .map(|log| log.iter().map(treekem_membership_event_key).collect())
        .unwrap_or_default();
    Ok((restored, treekem_membership_event_key(&removal), saved))
}

/// #1427: the catch-up log is kept on disk. After a restart the node
/// serves the removal it signed before the restart.
#[tokio::test]
async fn issue1427_catchup_log_is_restored_after_a_restart() -> anyhow::Result<()> {
    let (restored, key, saved) = issue1427_restart_with_saved_removal(false).await?;
    assert!(saved, "#1427: the catch-up log is saved");
    assert_eq!(
        restored,
        vec![key],
        "#1427: the restarted node serves the removal it signed"
    );
    Ok(())
}

/// #1427 (the 1581e rule): a removal whose S4 row is still open after the
/// restart is not served from the saved log. S4 owns its delivery.
#[tokio::test]
async fn issue1427_restore_holds_a_removal_s4_still_delivers() -> anyhow::Result<()> {
    let (restored, _, saved) = issue1427_restart_with_saved_removal(true).await?;
    assert!(saved, "#1427: the catch-up log is saved");
    assert!(
        restored.is_empty(),
        "#1427: a removal with an open S4 row must not be served from the saved log"
    );
    Ok(())
}

/// #1427: a saved log of a group this node no longer stores is removed at
/// the next start.
#[tokio::test]
async fn issue1427_saved_log_of_a_gone_group_is_dropped() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = state.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let mut ahead = base_group(owner, None)?;
    let base = ahead.clone();
    let removal = seal_link(&mut ahead, owner, 2_000, |next| {
        next.remove_member(&agent(REMOVED), Some(owner_hex.clone()));
        take_treekem_epoch(next);
    })?;
    let removal = removal_event(&base, &owner_hex, &removal);
    let group_id = named_group_metadata_event_group_id(&removal).to_string();
    state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), ahead);
    remember_treekem_membership_event(&state, &removal).await;
    let saved = treekem_catchup_log_path(&state, &group_id);
    assert!(saved.exists());
    state.named_groups.write().await.clear();
    state.treekem_event_log.write().await.clear();
    restore_treekem_catchup_logs(&state).await;
    assert!(state.treekem_event_log.read().await.is_empty());
    assert!(
        !saved.exists(),
        "#1427: a log of a removed group is dropped"
    );
    Ok(())
}

fn issue1427_added(target: &str) -> NamedGroupMetadataEvent {
    NamedGroupMetadataEvent::MemberAdded {
        roster_certificates_b64: Vec::new(),
        group_id: "1427".repeat(8),
        revision: 2,
        actor: agent("01"),
        agent_id: target.to_string(),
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
        commit: None,
        reseat_mandate: None,
    }
}

fn issue1427_removed(target: &str) -> NamedGroupMetadataEvent {
    NamedGroupMetadataEvent::MemberRemoved {
        target_key_package_b64: None,
        group_id: "1427".repeat(8),
        revision: 3,
        actor: agent("01"),
        agent_id: target.to_string(),
        treekem_commit_b64: None,
        treekem_epoch: None,
        secret_epoch: None,
        commit: None,
    }
}

fn issue1427_banned(target: &str) -> NamedGroupMetadataEvent {
    NamedGroupMetadataEvent::MemberBanned {
        group_id: "1427".repeat(8),
        revision: 3,
        actor: agent("01"),
        agent_id: target.to_string(),
        secret_epoch: None,
        treekem_commit_b64: None,
        treekem_epoch: None,
        commit: None,
        target_key_package_b64: None,
    }
}

/// #1926 review: a cached add admits a requester that is not yet Active,
/// but a later removal or ban of it in the log refuses it. The saved log
/// keeps that add across restarts, so the latest event must decide.
#[test]
fn issue1427_removed_or_banned_requester_is_not_served_by_its_cached_add() {
    let j = agent(REQUESTER);
    let other = agent(REMOVED);
    let added = issue1427_added(&j);
    assert!(cached_add_still_current([&added], &j));
    assert!(!cached_add_still_current([&added], &other));
    let removed = issue1427_removed(&j);
    assert!(
        !cached_add_still_current([&added, &removed], &j),
        "#1427: a removal after the add must refuse the requester"
    );
    let banned = issue1427_banned(&j);
    assert!(
        !cached_add_still_current([&added, &banned], &j),
        "#1427: a ban after the add must refuse the requester"
    );
    assert!(
        cached_add_still_current([&added, &removed, &added], &j),
        "#1427: a later add admits the requester again"
    );
    let other_removed = issue1427_removed(&other);
    assert!(cached_add_still_current([&added, &other_removed], &j));
}

/// #1926 review: a saved log file that is truncated, corrupt or of an
/// unknown version is skipped with a warning; it loads nothing.
#[tokio::test]
async fn issue1427_corrupt_or_unknown_saved_log_loads_nothing() -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = state.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let mut ahead = base_group(owner, None)?;
    let base = ahead.clone();
    let removal = seal_link(&mut ahead, owner, 2_000, |next| {
        next.remove_member(&agent(REMOVED), Some(owner_hex.clone()));
        take_treekem_epoch(next);
    })?;
    let removal = removal_event(&base, &owner_hex, &removal);
    let group_id = named_group_metadata_event_group_id(&removal).to_string();
    state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), ahead);
    remember_treekem_membership_event(&state, &removal).await;
    let path = treekem_catchup_log_path(&state, &group_id);
    let good = std::fs::read(&path)?;
    let saved: serde_json::Value = serde_json::from_slice(&good)?;
    assert_eq!(
        saved["version"], 1,
        "#1427: the saved log carries its version"
    );

    let mut newer = saved.clone();
    newer["version"] = serde_json::json!(2);
    let truncated = good[..good.len() / 2].to_vec();
    for (what, bytes) in [
        ("truncated", truncated),
        ("corrupt", b"{not json".to_vec()),
        ("unknown version", serde_json::to_vec(&newer)?),
        ("bare event list", serde_json::to_vec(&saved["events"])?),
    ] {
        std::fs::write(&path, &bytes)?;
        state.treekem_event_log.write().await.clear();
        restore_treekem_catchup_logs(&state).await;
        assert!(
            state.treekem_event_log.read().await.is_empty(),
            "#1427: a {what} saved log must load nothing"
        );
    }
    // The good file still loads.
    std::fs::write(&path, &good)?;
    restore_treekem_catchup_logs(&state).await;
    assert_eq!(
        state
            .treekem_event_log
            .read()
            .await
            .get(&group_id)
            .map(|log| log.len()),
        Some(1)
    );
    Ok(())
}

/// #1926 review (blocker): through a real save and restore. J is added and
/// then removed; S4 owns the removal (a row exists, in any phase), so the
/// restore holds it back. It must hold back J's add too, or the add alone
/// would serve the removed J pages after the restart.
#[tokio::test]
async fn issue1427_restore_holds_the_add_of_a_held_removal_target() -> anyhow::Result<()> {
    restore_with_held_removal(false).await
}

/// #1926 review follow-up: J is added, removed (S4 owns the removal) and
/// then added again. Only the add before the last held removal is held
/// back. The re-add is a later, legitimate membership and must still serve
/// J pages after the restart.
#[tokio::test]
async fn issue1427_restore_serves_a_readd_after_a_held_removal() -> anyhow::Result<()> {
    restore_with_held_removal(true).await
}

/// The saved catch-up log of `group_id`, read with the lock taken.
async fn logged_events(state: &AppState, group_id: &str) -> Vec<NamedGroupMetadataEvent> {
    state
        .treekem_event_log
        .read()
        .await
        .get(group_id)
        .map(|log| log.iter().cloned().collect())
        .unwrap_or_default()
}

async fn restore_with_held_removal(readd: bool) -> anyhow::Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = state.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let j = agent(REQUESTER);
    let mut ahead = base_group(owner, None)?;
    let before_add = ahead.clone();
    let add = seal_link(&mut ahead, owner, 2_000, |next| {
        next.add_member(
            j.clone(),
            x0x::groups::GroupRole::Member,
            Some(owner_hex.clone()),
            None,
        );
        take_treekem_epoch(next);
    })?;
    let added = NamedGroupMetadataEvent::MemberAdded {
        roster_certificates_b64: Vec::new(),
        group_id: before_add.stable_group_id().to_string(),
        revision: add.revision,
        actor: owner_hex.clone(),
        agent_id: j.clone(),
        display_name: None,
        treekem_commit_b64: treekem_commit_b64(),
        treekem_welcome_b64: None,
        welcome_ref: None,
        treekem_epoch: Some(TREEKEM_EPOCH),
        treekem_key_package_hash: None,
        member_joined_recovery: None,
        member_recovery_history: Vec::new(),
        certificate_b64: None,
        owner_mandate: None,
        commit: Some(add.clone()),
        reseat_mandate: None,
    };
    let removal = seal_link(&mut ahead, owner, 3_000, |next| {
        next.remove_member(&j, Some(owner_hex.clone()));
        take_treekem_epoch(next);
    })?;
    let removed = NamedGroupMetadataEvent::MemberRemoved {
        target_key_package_b64: None,
        group_id: before_add.stable_group_id().to_string(),
        revision: removal.revision,
        actor: owner_hex.clone(),
        agent_id: j.clone(),
        treekem_commit_b64: treekem_commit_b64(),
        treekem_epoch: Some(TREEKEM_EPOCH + 1),
        secret_epoch: None,
        commit: Some(removal.clone()),
    };
    let readded = if readd {
        let again = seal_link(&mut ahead, owner, 4_000, |next| {
            next.add_member(
                j.clone(),
                x0x::groups::GroupRole::Member,
                Some(owner_hex.clone()),
                None,
            );
            take_treekem_epoch(next);
        })?;
        let mut event = added.clone();
        if let NamedGroupMetadataEvent::MemberAdded {
            revision,
            treekem_epoch,
            commit,
            ..
        } = &mut event
        {
            *revision = again.revision;
            *treekem_epoch = Some(TREEKEM_EPOCH + 2);
            *commit = Some(again);
        }
        Some(event)
    } else {
        None
    };
    let group_id = named_group_metadata_event_group_id(&added).to_string();
    let stable = ahead.stable_group_id().to_string();
    state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), ahead);
    remember_treekem_membership_event(&state, &added).await;
    remember_treekem_membership_event(&state, &removed).await;
    if let Some(event) = &readded {
        remember_treekem_membership_event(&state, event).await;
    }
    let before = logged_events(&state, &group_id).await;
    assert_eq!(
        before.len(),
        2 + usize::from(readd),
        "#1427: every link is logged"
    );
    assert_eq!(cached_add_still_current(before.iter(), &j), readd);

    // Restart: the S4 store holds a row for J, then the saved log loads.
    state.treekem_event_log.write().await.clear();
    let target: [u8; 32] = hex::decode(&j)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("agent id length"))?;
    revocation_eviction::open_fallback_row_for_test(&state, &stable, target, &group_id).await;
    restore_treekem_catchup_logs(&state).await;
    let restored = logged_events(&state, &group_id).await;
    if readd {
        assert!(
            cached_add_still_current(restored.iter(), &j),
            "#1427: the re-add after the held removal still serves J"
        );
        assert_eq!(
            restored.len(),
            1,
            "#1427: only the re-add is restored; the first add and the removal stay out"
        );
    } else {
        assert!(
            !cached_add_still_current(restored.iter(), &j),
            "#1427: after the restart a held removal must not leave J served through its add"
        );
        assert!(
            restored.is_empty(),
            "#1427: the add and the removal of a held target both stay out"
        );
    }
    Ok(())
}

// ─── #2003: relayed state-only links (A08 amendment of 17 Nov 2026) ──────

/// A responder that is not the signer but holds a seat (the joiner takes
/// a page only from a member on its roster): it holds the base with
/// `BANNED` banned and applies the owner's role change, rename and unban as
/// ordinary deliveries. Returns the responder, the group key, the base and
/// the links.
async fn relaying_responder(
    owner: &AgentKeypair,
) -> anyhow::Result<(
    Arc<AppState>,
    tempfile::TempDir,
    String,
    GroupInfo,
    Vec<Link>,
)> {
    let (responder, dir) = secure_endpoint_test_state().await?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let responder_hex = hex::encode(responder.agent.agent_id().as_bytes());
    let mut base = base_group(owner, Some(&responder_hex))?;
    seal_link(&mut base, owner, 1_500, |next| {
        next.ban_member(&agent(BANNED), Some(owner_hex));
    })?;
    let key = install_stub(&responder, base.clone()).await?;
    let links = state_only_links(&base, owner)?;
    for (_, _, event) in &links {
        deliver_direct(&responder, &key, owner, event.clone()).await;
    }
    let last = links.last().map(|(_, commit, _)| commit.state_hash.clone());
    anyhow::ensure!(
        Some(head_of(&responder, &key).await?.state_hash) == last,
        "the responder applied the owner's three links"
    );
    Ok((responder, dir, key, base, links))
}

/// A pre-Welcome joiner on `base`, armed with the links' hashes.
async fn armed_joiner(
    base: &GroupInfo,
    links: &[Link],
    owner: &AgentKeypair,
) -> anyhow::Result<(Arc<AppState>, tempfile::TempDir)> {
    let (joiner, dir) = secure_endpoint_test_state().await?;
    let mut stub = base.clone();
    arm(
        &mut stub,
        links
            .iter()
            .map(|(_, commit, _)| commit.state_hash.clone())
            .collect(),
        owner,
    );
    install_stub(&joiner, stub).await?;
    Ok((joiner, dir))
}

/// #2003 (ADR 0109 §2, A08 amendment of 17 Nov 2026): an admin that did
/// not sign a role change, a rename or an unban keeps it when it applies
/// it, and serves it to a pre-Welcome joiner it attested. The joiner
/// applies each relayed link as its signer's, inside its armed attested
/// sequence, and reaches the head. RED on main: the responder kept only
/// links it signed, so the page was empty and the joiner stayed at its
/// base (H-S3-r: J stayed `catching_up` with no keys).
#[tokio::test]
async fn an_attested_joiner_gets_relayed_state_only_links() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    let (responder, _rdir, key, base, links) = relaying_responder(&owner).await?;
    let (joiner, _jdir) = armed_joiner(&base, &links, &owner).await?;
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    seat_joiner_on_responder(&responder, &key, &joiner_hex).await;
    group_recovery::note_attested_for_test(&responder, base.stable_group_id(), &joiner_hex).await;

    let served = page_from_responder(&joiner, &responder, &key).await?;

    assert_eq!(
        served,
        [
            "member_role_updated",
            "group_metadata_updated",
            "member_unbanned"
        ],
        "the relayed links are served in chain order"
    );
    let head = head_of(&joiner, &key).await?;
    assert_eq!(
        Some(&head.state_hash),
        links.last().map(|(_, commit, _)| &commit.state_hash),
        "the joiner is at the head"
    );
    assert_eq!(head.name, "renamed on a page");
    assert!(!head.has_active_member(&joiner_hex), "still pre-Welcome");
    assert_no_tree(&joiner, &key).await;
    Ok(())
}

/// #2003: the bound on the relay. A requester this node did not attest
/// gets no link that another node signed: an ordinary or released
/// receiver would refuse the relayed copy and ask again. Control for
/// [`an_attested_joiner_gets_relayed_state_only_links`].
#[tokio::test]
async fn an_unattested_requester_gets_no_relayed_link() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    let (responder, _rdir, key, base, links) = relaying_responder(&owner).await?;
    let (joiner, _jdir) = armed_joiner(&base, &links, &owner).await?;
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    seat_joiner_on_responder(&responder, &key, &joiner_hex).await;

    let served = page_from_responder(&joiner, &responder, &key).await?;

    assert!(served.is_empty(), "nothing relayed: {served:?}");
    assert_eq!(head_of(&joiner, &key).await?.state_hash, base.state_hash);
    Ok(())
}

/// #2003: a relayed link applies as its signer's only on a pre-Welcome
/// node whose armed sequence admits it. With no armed sequence the page
/// sender stays the authority, so another admin's copy is refused, as
/// before.
#[tokio::test]
async fn a_relayed_link_outside_an_armed_sequence_is_refused() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    // The relay holds a seat, so only the missing armed sequence refuses.
    let relay = AgentKeypair::generate()?;
    let base = base_group(&owner, Some(&hex::encode(relay.agent_id().as_bytes())))?;
    let links = state_only_links(&base, &owner)?;
    let (joiner, _dir) = secure_endpoint_test_state().await?;
    let key = install_stub(&joiner, base.clone()).await?;
    let (_, _, event) = links.first().ok_or_else(|| anyhow::anyhow!("role link"))?;
    deliver_page(&joiner, &key, &relay, vec![event.clone()]).await;
    assert_eq!(
        head_of(&joiner, &key).await?.state_hash,
        base.state_hash,
        "an unarmed joiner refuses the relayed copy"
    );
    Ok(())
}

/// #2003: a join-request rejection is not relayed. Its commit does not
/// cover `actor`, so only its signer may serve it; a responder that did not
/// sign it does not keep it, even for a requester it attested.
#[tokio::test]
async fn a_rejection_is_not_relayed() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    let (responder, _rdir) = secure_endpoint_test_state().await?;
    let responder_hex = hex::encode(responder.agent.agent_id().as_bytes());
    let base = base_group(&owner, Some(&responder_hex))?;
    let key = install_stub(&responder, base.clone()).await?;
    let (commit, event) = reject_link(&base, &owner)?;
    deliver_direct(&responder, &key, &owner, event).await;
    anyhow::ensure!(
        head_of(&responder, &key).await?.state_hash == commit.state_hash,
        "the responder applied the rejection"
    );
    let (joiner, _jdir) = secure_endpoint_test_state().await?;
    let mut stub = invite_stub(&base);
    arm(&mut stub, vec![commit.state_hash.clone()], &owner);
    install_stub(&joiner, stub).await?;
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    seat_joiner_on_responder(&responder, &key, &joiner_hex).await;
    group_recovery::note_attested_for_test(&responder, base.stable_group_id(), &joiner_hex).await;

    let served = page_from_responder(&joiner, &responder, &key).await?;

    assert!(
        served.is_empty(),
        "the rejection is not relayed: {served:?}"
    );
    Ok(())
}

#[test]
fn a_mixed_case_actor_still_matches_its_signer() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    let base = base_with_ban(&owner)?;
    for (_, commit, mut event) in state_only_links(&base, &owner)? {
        match &mut event {
            NamedGroupMetadataEvent::MemberRoleUpdated { actor, .. }
            | NamedGroupMetadataEvent::GroupMetadataUpdated { actor, .. }
            | NamedGroupMetadataEvent::MemberUnbanned { actor, .. } => {
                *actor = actor.to_ascii_uppercase();
                anyhow::ensure!(*actor != commit.committed_by, "the case differs");
            }
            _ => anyhow::bail!("not a state-only link"),
        }
        assert!(
            relayable_state_only_link(&event).is_some(),
            "{} is relayable",
            named_group_metadata_event_kind(&event)
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_attested_requester_served_by_a_cached_add_gets_no_relayed_link() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    let (responder, _rdir, key, base, links) = relaying_responder(&owner).await?;
    let (joiner, _jdir) = armed_joiner(&base, &links, &owner).await?;
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    responder
        .treekem_event_log
        .write()
        .await
        .entry(key.clone())
        .or_default()
        .push_back(issue1427_added(&joiner_hex));
    group_recovery::note_attested_for_test(&responder, base.stable_group_id(), &joiner_hex).await;

    let served = page_from_responder(&joiner, &responder, &key).await?;

    assert!(
        !served.iter().any(|kind| [
            "member_role_updated",
            "group_metadata_updated",
            "member_unbanned"
        ]
        .contains(kind)),
        "nothing relayed: {served:?}"
    );
    assert_eq!(head_of(&joiner, &key).await?.state_hash, base.state_hash);
    Ok(())
}

/// #2022 (from the review of #2021): the admin-ATA arm. A pre-Welcome
/// joiner armed only by an admin's ATA takes a relayed rename inside the
/// ATA's sequence as its signer's. The arm admits the link; it is not the
/// authority. So a rename that a plain member signed is refused by the
/// ordinary apply, and the same rename signed by an admin applies
/// (control). The page comes from a relay seated as a member that signed
/// neither link. Before, the unit tests used only the owner arm.
#[tokio::test]
async fn a_relayed_link_under_an_admin_ata_needs_an_admin_signer() -> anyhow::Result<()> {
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let admin = AgentKeypair::generate()?;
    let member = AgentKeypair::generate()?;
    let relay = AgentKeypair::generate()?;
    let mut base = base_group(&owner, Some(&hex::encode(relay.agent_id().as_bytes())))?;
    seal_link(&mut base, &owner, 1_500, |next| {
        for (keys, role) in [
            (&admin, x0x::groups::GroupRole::Admin),
            (&member, x0x::groups::GroupRole::Member),
        ] {
            next.add_member(
                hex::encode(keys.agent_id().as_bytes()),
                role,
                Some(owner_hex.clone()),
                None,
            );
        }
    })?;
    for (signer, applies) in [(&member, false), (&admin, true)] {
        let mut ahead = base.clone();
        let name = "renamed under an admin ATA".to_string();
        let commit = seal_link(&mut ahead, signer, 2_000, |next| next.name = name.clone())?;
        let event = NamedGroupMetadataEvent::GroupMetadataUpdated {
            group_id: base.stable_group_id().to_string(),
            revision: commit.revision,
            actor: hex::encode(signer.agent_id().as_bytes()),
            name: Some(name),
            description: None,
            commit: Some(commit.clone()),
        };
        anyhow::ensure!(relayable_state_only_link(&event).is_some(), "relayable");
        let (joiner, _dir) = secure_endpoint_test_state().await?;
        let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
        let key = install_stub(&joiner, base.clone()).await?;
        let ata = x0x::groups::recovery::AdminTerminalAttestation::sign(
            x0x::groups::recovery::AtaFields {
                group: base.stable_group_id().to_string(),
                subject: joiner_hex,
                attested_by: hex::encode(admin.agent_id().as_bytes()),
                signer_public_key: hex::encode(admin.public_key().as_bytes()),
                from_revision: base.state_revision,
                from_state_hash: base.state_hash.clone(),
                sequence: vec![commit.state_hash.clone()],
                segment_terminal_revision: commit.revision,
                segment_terminal_epoch: None,
                issued_at_ms: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_millis() as u64),
            },
            &admin,
        )
        .map_err(|refusal| anyhow::anyhow!("sign the ATA: {refusal:?}"))?;
        anyhow::ensure!(
            group_recovery::arm_admin_ata_for_test(&joiner, base.stable_group_id(), ata).await,
            "the ATA is stored"
        );
        let stub = head_of(&joiner, &key).await?;
        anyhow::ensure!(
            group_recovery::armed_admin_sequence(&joiner, &stub).await
                == Some(vec![commit.state_hash.clone()]),
            "the admin ATA arms the joiner"
        );
        anyhow::ensure!(armed_anchored_gap_sequence(&stub).is_none(), "no owner arm");

        deliver_page(&joiner, &key, &relay, vec![event]).await;

        let head = head_of(&joiner, &key).await?;
        let expected = if applies {
            &commit.state_hash
        } else {
            &base.state_hash
        };
        assert_eq!(
            &head.state_hash,
            expected,
            "applies: {applies} (a rename signed by a {} relayed under an admin ATA)",
            if applies { "admin" } else { "member" }
        );
        assert_no_tree(&joiner, &key).await;
    }
    Ok(())
}
