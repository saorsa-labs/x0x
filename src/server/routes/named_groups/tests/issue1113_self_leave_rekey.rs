//! #1113: a TreeKEM self-leave is only a roster removal until the lowest
//! active admin commits `remove_member`. ADR 0016 decision 6 names that
//! admin. ADR 0110's hand-off is still Proposed and is not what this tests.

use super::*;

struct LeaveFixture {
    state: Arc<AppState>,
    _dir: tempfile::TempDir,
    group_id: String,
    member_id: x0x::identity::AgentId,
    member_kp: x0x::identity::AgentKeypair,
    leaver_group: x0x::mls::TreeKemMlsGroup,
    epoch_before: u64,
}

async fn two_member_treekem_group() -> Result<LeaveFixture> {
    two_member_treekem_group_with_id("cd".repeat(16)).await
}

async fn two_member_treekem_group_with_id(group_id: String) -> Result<LeaveFixture> {
    let (mut state, dir) = secure_endpoint_test_state().await?;
    zero_s4_restart_wait(&mut state);
    let admin_id = state.agent.agent_id();
    let group_id_bytes = hex::decode(&group_id)?;
    let seed = super::super::agent_treekem_seed(state.agent.as_ref(), &group_id_bytes);
    let mut admin_group = x0x::mls::TreeKemMlsGroup::create(group_id_bytes, admin_id, &seed)?;
    let member_kp = x0x::identity::AgentKeypair::generate()?;
    let member_id = member_kp.agent_id();
    let member_hex = hex::encode(member_id.as_bytes());
    let prepared = x0x::mls::TreeKemMlsGroup::prepare_member(member_id, &[9u8; 32])?;
    let kp_bytes = prepared.key_package_bytes().to_vec();
    let added = admin_group.add_member(member_id, &kp_bytes)?;
    let leaver_group = x0x::mls::TreeKemMlsGroup::join_from_welcome(prepared, &added.welcome)?;
    let epoch_before = admin_group.epoch();

    let mut info = x0x::groups::GroupInfo::new(
        "leave-rekey".to_string(),
        String::new(),
        admin_id,
        group_id.clone(),
    );
    info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    info.add_member(
        member_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(hex::encode(admin_id.as_bytes())),
        None,
    );
    info.set_member_treekem_key_package(
        &member_hex,
        base64::engine::general_purpose::STANDARD.encode(&kp_bytes),
    );
    info.secret_epoch = epoch_before;
    info.security_binding = Some(format!("treekem:epoch={epoch_before}"));
    info.recompute_state_hash();

    state
        .named_groups
        .write()
        .await
        .insert(group_id.clone(), info);
    state.treekem_groups.write().await.insert(
        group_id.clone(),
        Arc::new(tokio::sync::Mutex::new(admin_group)),
    );

    Ok(LeaveFixture {
        state,
        _dir: dir,
        group_id,
        member_id,
        member_kp,
        leaver_group,
        epoch_before,
    })
}

/// 32 zero bytes sort below every real agent id. 32 `0xff` bytes sort above.
fn fixed_admin_hex(bytes: [u8; 32], local: &x0x::identity::AgentId, below: bool) -> String {
    let candidate = x0x::identity::AgentId(bytes);
    if below {
        assert!(
            candidate.as_bytes() < local.as_bytes(),
            "the fixed lower admin must sort below the local admin"
        );
    } else {
        assert!(
            candidate.as_bytes() > local.as_bytes(),
            "the fixed higher admin must sort above the local admin"
        );
    }
    hex::encode(bytes)
}

fn add_fixed_admin(
    info: &mut x0x::groups::GroupInfo,
    admin_id: x0x::identity::AgentId,
    admin_hex: String,
) -> String {
    info.add_member(
        admin_hex.clone(),
        x0x::groups::GroupRole::Admin,
        Some(hex::encode(admin_id.as_bytes())),
        None,
    );
    info.recompute_state_hash();
    admin_hex
}

fn add_lower_admin(info: &mut x0x::groups::GroupInfo, admin_id: x0x::identity::AgentId) -> String {
    let lower_hex = fixed_admin_hex([0u8; 32], &admin_id, true);
    add_fixed_admin(info, admin_id, lower_hex)
}

async fn signed_self_leave(fixture: &LeaveFixture) -> Result<NamedGroupMetadataEvent> {
    let member_hex = hex::encode(fixture.member_id.as_bytes());
    let groups = fixture.state.named_groups.read().await;
    let mut leaving = groups.get(&fixture.group_id).cloned().expect("group");
    drop(groups);
    leaving.roster_revision = leaving.roster_revision.saturating_add(1);
    let revision = leaving.roster_revision;
    leaving.remove_member(&member_hex, Some(member_hex.clone()));
    let commit = leaving.seal_commit(&fixture.member_kp, now_millis_u64())?;
    Ok(NamedGroupMetadataEvent::MemberRemoved {
        target_key_package_b64: None,
        group_id: fixture.group_id.clone(),
        revision,
        actor: member_hex.clone(),
        agent_id: member_hex,
        treekem_commit_b64: None,
        treekem_epoch: None,
        secret_epoch: None,
        commit: Some(commit),
    })
}

async fn live_treekem_group(
    state: &AppState,
    group_id: &str,
) -> Arc<tokio::sync::Mutex<x0x::mls::TreeKemMlsGroup>> {
    let map = state.treekem_groups.read().await;
    let group = map.get(group_id).cloned().expect("live treekem group");
    drop(map);
    group
}

async fn live_epoch(state: &AppState, group_id: &str) -> u64 {
    let group = live_treekem_group(state, group_id).await;
    let guard = group.lock().await;
    guard.epoch()
}

async fn encrypt(state: &AppState, group_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    let group = live_treekem_group(state, group_id).await;
    let mut guard = group.lock().await;
    Ok(guard.encrypt_message(plaintext)?)
}

/// ADR 0110 §4: this binary seals a self-leaver's retained leaf with
/// `CryptoExclusionV1`. Tests of the retained legacy paths (the outbox
/// replay of a repeated `MemberRemoved` an earlier binary saved, and the
/// receive checks for a legacy admin's event) produce that event the way a
/// released v0.48.1 binary does.
fn legacy_sender() {
    super::super::revocation_eviction::crypto_exclusion::author_legacy_rekeys_on_this_thread_for_test();
}

/// The newest `CryptoExclusionV1` frame `state` committed or installed.
async fn crypto_exclusion_frame(
    state: &AppState,
    group_id: &str,
) -> Option<(
    Vec<u8>,
    x0x::groups::crypto_exclusion::SignedCryptoExclusionV1,
)> {
    let stable = {
        let groups = state.named_groups.read().await;
        groups.get(group_id)?.stable_group_id().to_string()
    };
    let bytes =
        super::super::revocation_eviction::crypto_exclusion::latest_frame_for_test(state, &stable)
            .await?;
    let frame = x0x::groups::crypto_exclusion::decode_frame(&bytes).ok()?;
    Some((bytes, frame))
}

fn crypto_exclusion_treekem_commit(
    frame: &x0x::groups::crypto_exclusion::SignedCryptoExclusionV1,
) -> Option<Vec<u8>> {
    match &frame.body.crypto {
        x0x::groups::crypto_exclusion::CryptoExclusionCryptoV1::TreeKem { commit, .. } => {
            Some(commit.clone())
        }
        x0x::groups::crypto_exclusion::CryptoExclusionCryptoV1::Gss { .. } => None,
    }
}

/// Only the per-group head round holds an S4 seal here, not the boot
/// wait (ADR 0110 §2).
fn zero_s4_restart_wait(state: &mut Arc<AppState>) {
    super::super::revocation_eviction::zero_restart_wait_for_test(state);
}

/// ADR 0110 §2 (#1508 review P1): the crypto-only exclusion seals only
/// from the leaver's own S4 row, opened by the worker after the leave is
/// durable. Run the worker steps that open the row and drive the rekey.
async fn s4_worker(state: &std::sync::Arc<AppState>) {
    super::super::revocation_eviction::run_worker_steps_for_test(state).await;
}

fn published_removal_commit(state: &AppState) -> Option<Vec<u8>> {
    let published = state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .expect("publish recorder");
    published.iter().rev().find_map(|(_, bytes)| {
        let event = serde_json::from_slice::<NamedGroupMetadataEvent>(bytes).ok()?;
        let NamedGroupMetadataEvent::MemberRemoved {
            treekem_commit_b64: Some(commit_b64),
            ..
        } = event
        else {
            return None;
        };
        base64::engine::general_purpose::STANDARD
            .decode(commit_b64)
            .ok()
    })
}

/// The lowest active admin, on applying the self-leave, advances the epoch.
/// The leaver's retained group cannot read the next epoch.
#[tokio::test]
async fn lowest_admin_rekey_locks_self_leaver_out_of_the_next_epoch() -> Result<()> {
    let mut fixture = two_member_treekem_group().await?;
    let before = encrypt(&fixture.state, &fixture.group_id, b"before-leave").await?;
    let opened = fixture
        .leaver_group
        .decrypt_message(&before)
        .expect("leaver still holds the pre-leave epoch");
    assert_eq!(opened, b"before-leave");

    let event = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, event, fixture.member_id, true, None)
            .await;
    assert!(
        applied.accepted,
        "self-leave must apply before the responsive rekey: {applied:?}"
    );
    s4_worker(&fixture.state).await;

    let epoch_after = live_epoch(&fixture.state, &fixture.group_id).await;
    assert!(
        epoch_after > fixture.epoch_before,
        "lowest admin must advance the TreeKEM epoch on self-leave; before {}, after {epoch_after}",
        fixture.epoch_before
    );
    // ADR 0110 §4: the removal is a crypto-only exclusion, never a
    // repeated `MemberRemoved` on the metadata topic.
    assert!(
        published_removal_commit(&fixture.state).is_none(),
        "no repeated MemberRemoved may be published for an already-Removed seat"
    );
    let (_, frame) = crypto_exclusion_frame(&fixture.state, &fixture.group_id)
        .await
        .expect("responsive rekey must commit a CryptoExclusionV1");
    assert_eq!(frame.body.target, *fixture.member_id.as_bytes());
    let commit = crypto_exclusion_treekem_commit(&frame).expect("TreeKEM exclusion");
    let process = fixture.leaver_group.process_commit(&commit);
    assert!(
        process.is_err(),
        "the leaver must not process the post-leave commit: {process:?}"
    );
    let after = encrypt(&fixture.state, &fixture.group_id, b"after-rekey").await?;
    let decrypted = fixture.leaver_group.decrypt_message(&after);
    assert!(
        decrypted.is_err(),
        "the leaver must not decrypt the next epoch: {decrypted:?}"
    );
    let survivors = {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let mut guard = group.lock().await;
        guard.decrypt_message(&after)?
    };
    assert_eq!(survivors, b"after-rekey");
    Ok(())
}

/// A higher admin updates the roster and does not rotate. The leaver keeps
/// the current epoch until the lowest admin commits.
#[tokio::test]
async fn higher_admin_does_not_rekey_a_self_leave() -> Result<()> {
    let mut fixture = two_member_treekem_group().await?;
    let admin_id = fixture.state.agent.agent_id();
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        add_lower_admin(info, admin_id);
    }
    let event = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, event, fixture.member_id, true, None)
            .await;
    assert!(
        applied.accepted,
        "roster self-leave must still apply: {applied:?}"
    );
    let epoch_after = live_epoch(&fixture.state, &fixture.group_id).await;
    assert_eq!(
        epoch_after, fixture.epoch_before,
        "a higher admin must not advance the epoch"
    );
    assert!(
        published_removal_commit(&fixture.state).is_none(),
        "a higher admin must not publish a TreeKEM removal"
    );
    let ciphertext = encrypt(&fixture.state, &fixture.group_id, b"still-same-epoch").await?;
    let opened = fixture.leaver_group.decrypt_message(&ciphertext)?;
    assert_eq!(opened, b"still-same-epoch");
    Ok(())
}

/// When the designated admin is no longer on the roster, the new lowest
/// admin's online pass commits the removal the earlier pass deferred.
#[tokio::test]
async fn online_pass_rekeys_after_the_designated_admin_is_gone() -> Result<()> {
    let mut fixture = two_member_treekem_group().await?;
    let admin_id = fixture.state.agent.agent_id();
    let lower_hex = {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        add_lower_admin(info, admin_id)
    };
    let event = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, event, fixture.member_id, true, None)
            .await;
    assert!(
        applied.accepted,
        "roster self-leave must apply: {applied:?}"
    );
    s4_worker(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "the higher admin's apply must leave the epoch unchanged"
    );

    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.remove_member(&lower_hex, Some(hex::encode(admin_id.as_bytes())));
    }
    // ADR 0110 §2: the S4 designation is evaluated again on the new roster.
    s4_open(&fixture.state).await;
    rekey_outstanding_treekem_self_leaves(&fixture.state).await;

    let epoch_after = live_epoch(&fixture.state, &fixture.group_id).await;
    assert!(
        epoch_after > fixture.epoch_before,
        "the new lowest admin must rekey on the online pass; before {}, after {epoch_after}",
        fixture.epoch_before
    );
    let after = encrypt(&fixture.state, &fixture.group_id, b"after-handoff").await?;
    let decrypted = fixture.leaver_group.decrypt_message(&after);
    assert!(
        decrypted.is_err(),
        "the leaver must not decrypt the epoch committed on the online pass: {decrypted:?}"
    );
    Ok(())
}

fn mark_incapable(state: &AppState, agent_id: &x0x::identity::AgentId) {
    state
        .named_group_test_recorders
        .incapable_self_leave_admins
        .lock()
        .expect("incapable admins")
        .push(*agent_id.as_bytes());
}

async fn stored_hash(state: &AppState, group_id: &str) -> String {
    state
        .named_groups
        .read()
        .await
        .get(group_id)
        .expect("group")
        .state_hash
        .clone()
}

fn published_removal_event(state: &AppState) -> Option<NamedGroupMetadataEvent> {
    let published = state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .expect("publish recorder");
    published.iter().rev().find_map(|(_, bytes)| {
        let event = serde_json::from_slice::<NamedGroupMetadataEvent>(bytes).ok()?;
        match &event {
            NamedGroupMetadataEvent::MemberRemoved {
                treekem_commit_b64: Some(_),
                ..
            } => Some(event),
            _ => None,
        }
    })
}

/// A roster that holds only the KeyPackage hash does not report the rekey
/// done. Restoring the bytes on the Removed member lets the next pass commit.
#[tokio::test]
async fn missing_key_package_defers_until_the_bytes_return() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let member_hex = hex::encode(fixture.member_id.as_bytes());
    let package = {
        let groups = fixture.state.named_groups.read().await;
        let info = groups.get(&fixture.group_id).expect("group");
        let member = info.members_v2.get(&member_hex).expect("member");
        assert!(member.treekem_key_package_hash.is_some());
        current_member_treekem_key_package(member).expect("package bytes")
    };
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        let member = info.members_v2.get_mut(&member_hex).expect("member");
        member.treekem_key_package_b64 = None;
    }
    let event = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, event, fixture.member_id, true, None)
            .await;
    assert!(
        applied.accepted,
        "the roster removal must apply: {applied:?}"
    );
    s4_worker(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "a missing KeyPackage must defer the rekey"
    );
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.set_member_treekem_key_package(&member_hex, package);
    }
    rekey_outstanding_treekem_self_leaves(&fixture.state).await;
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "bytes on a Removed member must let the next pass commit"
    );
    Ok(())
}

/// A non-empty TreeKEM queue blocks the in-apply commit. The pass runs
/// after the queue is empty and extends the head that is current then.
#[tokio::test]
async fn queued_treekem_event_blocks_the_rekey_until_the_queue_is_empty() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let event = signed_self_leave(&fixture).await?;
    {
        let mut pending = fixture.state.treekem_pending_events.write().await;
        pending
            .entry(fixture.group_id.clone())
            .or_default()
            .push_back(PendingTreeKemMetadataEvent {
                event: event.clone(),
                sender: fixture.member_id,
                queued_at: std::time::Instant::now(),
            });
    }
    let applied =
        apply_named_group_metadata_event(&fixture.state, event, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    s4_worker(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "a queued TreeKEM event must block the in-apply rekey"
    );
    fixture.state.treekem_pending_events.write().await.clear();
    let hash_before = stored_hash(&fixture.state, &fixture.group_id).await;
    // The queued event was higher-head evidence; S4 evaluates again.
    s4_open(&fixture.state).await;
    schedule_self_leave_rekey_if_idle(&fixture.state, &fixture.group_id).await;
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "the pass must commit once the queue is empty"
    );
    let hash_after = stored_hash(&fixture.state, &fixture.group_id).await;
    assert_ne!(
        hash_after, hash_before,
        "the rekey must extend the head that was current when the queue drained"
    );
    Ok(())
}

/// Demoting the designated admin through the role-update apply, not a
/// hand-built map edit, makes the next admin commit.
#[tokio::test]
async fn demotion_of_the_designated_admin_rekeys() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let admin_id = fixture.state.agent.agent_id();
    let lower_hex = {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        add_lower_admin(info, admin_id)
    };
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    s4_worker(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before
    );

    let actor = hex::encode(admin_id.as_bytes());
    let signing = fixture.state.agent.identity().agent_keypair();
    let (revision, commit) = {
        let groups = fixture.state.named_groups.read().await;
        let mut next = groups.get(&fixture.group_id).expect("group").clone();
        drop(groups);
        next.roster_revision = next.roster_revision.saturating_add(1);
        let revision = next.roster_revision;
        next.set_member_role(&lower_hex, x0x::groups::GroupRole::Member);
        let commit = next.seal_commit(signing, now_millis_u64())?;
        (revision, commit)
    };
    let role_event = NamedGroupMetadataEvent::MemberRoleUpdated {
        group_id: fixture.group_id.clone(),
        revision,
        actor,
        agent_id: lower_hex,
        role: x0x::groups::GroupRole::Member,
        commit: Some(commit),
        card_delegation: None,
    };
    let role_applied =
        apply_named_group_metadata_event(&fixture.state, role_event, admin_id, true, None).await;
    assert!(
        role_applied.accepted,
        "demotion must apply: {role_applied:?}"
    );
    // ADR 0110 §2: the S4 designation is evaluated again on the new roster.
    s4_worker(&fixture.state).await;
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "demoting the designated admin must run the rekey"
    );
    Ok(())
}

/// #1508 review P1 (ADR 0110 §2): the fallback time of an older
/// departure never authorizes a fresh one. This node is rank 1 for both
/// leavers; the older row's fallback time has passed, the fresh leaver's
/// has not, so the fresh leaver's leaf is not sealed.
#[tokio::test]
async fn an_older_departures_fallback_does_not_seal_a_fresh_leaver() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let admin_id = fixture.state.agent.agent_id();
    let stable = {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        add_lower_admin(info, admin_id);
        info.stable_group_id().to_string()
    };
    super::super::revocation_eviction::open_fallback_row_for_test(
        &fixture.state,
        &stable,
        [0x42; 32],
        &fixture.group_id,
    )
    .await;
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "another row's fallback time must not seal this leaver"
    );
    rekey_outstanding_treekem_self_leaves(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "the rekey pass waits for this leaver's own fallback time too"
    );
    Ok(())
}

/// #1508 review P1 (ADR 0110 §2): the designated admin's in-apply rekey
/// seals only from the leaver's own S4 row and only after the head round.
/// Here the restart sync wait has not passed: no seal in the apply and none
/// after the worker opens the row.
#[tokio::test]
async fn the_in_apply_rekey_waits_for_the_row_and_the_head_round() -> Result<()> {
    let mut fixture = two_member_treekem_group().await?;
    if let Some(fresh) = Arc::get_mut(&mut fixture.state) {
        fresh.revocation_evictions = super::super::revocation_eviction::S4Runtime::new(
            x0x::groups::eviction::S4Timing::default(),
        );
    }
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "no seal before the leaver's S4 row exists"
    );
    s4_worker(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "no seal before the head round of the restart sync wait"
    );
    Ok(())
}

/// The lowest raw admin does not commit when the test marks that admin as
/// an old binary. The next eligible admin does, at its ranked fallback
/// time: ADR 0110 §2 and §4 (#1508 review P1) give the designated admin
/// its window W first, even when its advert lacks the capability.
#[tokio::test]
async fn old_lowest_admin_yields_to_the_next_eligible_admin() -> Result<()> {
    let mut fixture = two_member_treekem_group().await?;
    let window = std::time::Duration::from_millis(300);
    if let Some(fresh) = Arc::get_mut(&mut fixture.state) {
        fresh.revocation_evictions =
            super::super::revocation_eviction::S4Runtime::new(x0x::groups::eviction::S4Timing {
                designated_window: window,
                completion_bound: window,
                fallback_stagger: std::time::Duration::from_millis(100),
                restart_sync_wait: std::time::Duration::ZERO,
            });
    }
    let admin_id = fixture.state.agent.agent_id();
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        add_lower_admin(info, admin_id);
    }
    mark_incapable(&fixture.state, &x0x::identity::AgentId([0u8; 32]));
    let event = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, event, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    s4_worker(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "the fallback admin waits for the designated admin's window"
    );
    tokio::time::sleep(window + std::time::Duration::from_millis(200)).await;
    s4_worker(&fixture.state).await;
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "an incapable lower admin must not block an eligible higher admin"
    );
    Ok(())
}

/// The local admin is the lowest raw id and is marked incapable. A higher
/// eligible admin is the committer, so this daemon does not rekey.
#[tokio::test]
async fn incapable_lowest_admin_does_not_rekey() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let admin_id = fixture.state.agent.agent_id();
    mark_incapable(&fixture.state, &admin_id);
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        let higher = fixed_admin_hex([0xff; 32], &admin_id, false);
        add_fixed_admin(info, admin_id, higher);
    }
    let event = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, event, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "an incapable lowest admin must not commit"
    );
    Ok(())
}

/// A crash after the epoch is saved still has the removal event on disk.
/// Restart loads it back into the catch-up log.
#[tokio::test]
async fn restart_reloads_the_removal_event_saved_before_publish() -> Result<()> {
    legacy_sender();
    let fixture = two_member_treekem_group().await?;
    let event = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, event, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    assert!(published_removal_event(&fixture.state).is_some());
    fixture.state.treekem_event_log.write().await.clear();
    resume_durable_self_leave_rekeys(&fixture.state).await;
    let logs = fixture.state.treekem_event_log.read().await;
    let reloaded = logs.values().any(|events| {
        events.iter().any(|event| {
            matches!(
                event,
                NamedGroupMetadataEvent::MemberRemoved {
                    treekem_commit_b64: Some(_),
                    ..
                }
            )
        })
    });
    assert!(
        reloaded,
        "restart must reload the removal commit into the catch-up log"
    );
    Ok(())
}

/// A remaining member applies the published rekey and reaches the same
/// epoch and state hash as the committer.
#[tokio::test]
async fn remaining_member_converges_on_the_rekey() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let survivor_seed = [7u8; 32];
    let survivor_kp = x0x::identity::AgentKeypair::generate()?;
    let survivor_id = survivor_kp.agent_id();
    let survivor_hex = hex::encode(survivor_id.as_bytes());
    let prepared = x0x::mls::TreeKemMlsGroup::prepare_member(survivor_id, &survivor_seed)?;
    let kp_bytes = prepared.key_package_bytes().to_vec();
    let welcome = {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let mut guard = group.lock().await;
        let added = guard.add_member(survivor_id, &kp_bytes)?;
        added.welcome
    };
    let mut survivor = x0x::mls::TreeKemMlsGroup::join_from_welcome(prepared, &welcome)?;
    let survivor_snap = survivor.to_snapshot_bytes()?;
    let epoch = live_epoch(&fixture.state, &fixture.group_id).await;
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.add_member(
            survivor_hex.clone(),
            x0x::groups::GroupRole::Member,
            Some(hex::encode(fixture.state.agent.agent_id().as_bytes())),
            None,
        );
        info.set_member_treekem_key_package(
            &survivor_hex,
            base64::engine::general_purpose::STANDARD.encode(&kp_bytes),
        );
        info.secret_epoch = epoch;
        info.security_binding = Some(format!("treekem:epoch={epoch}"));
        info.recompute_state_hash();
    }
    let pre_leave = {
        let groups = fixture.state.named_groups.read().await;
        groups.get(&fixture.group_id).expect("group").clone()
    };
    let leave = signed_self_leave(&fixture).await?;
    let applied = apply_named_group_metadata_event(
        &fixture.state,
        leave.clone(),
        fixture.member_id,
        true,
        None,
    )
    .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    s4_worker(&fixture.state).await;
    let committer_hash = stored_hash(&fixture.state, &fixture.group_id).await;
    let committer_epoch = live_epoch(&fixture.state, &fixture.group_id).await;
    let (rekey, frame) = crypto_exclusion_frame(&fixture.state, &fixture.group_id)
        .await
        .expect("crypto-only exclusion frame");
    let commit_bytes = crypto_exclusion_treekem_commit(&frame).expect("rekey commit");
    survivor
        .process_commit(&commit_bytes)
        .expect("the remaining member processes the rekey");
    assert_eq!(survivor.epoch(), committer_epoch);

    let (replica, _dir) = secure_endpoint_test_state().await?;
    replica
        .named_groups
        .write()
        .await
        .insert(fixture.group_id.clone(), pre_leave);
    let restored = x0x::mls::TreeKemMlsGroup::restore(&survivor_snap, survivor_id, &survivor_seed)?;
    replica.treekem_groups.write().await.insert(
        fixture.group_id.clone(),
        Arc::new(tokio::sync::Mutex::new(restored)),
    );
    let replica_leave =
        apply_named_group_metadata_event(&replica, leave, fixture.member_id, true, None).await;
    assert!(
        replica_leave.accepted,
        "the replica must apply the self-leave: {replica_leave:?}"
    );
    let replica_rekey = super::super::revocation_eviction::crypto_exclusion::receive(
        &replica,
        fixture.state.agent.agent_id(),
        &rekey,
    )
    .await;
    assert_eq!(
        replica_rekey,
        super::super::revocation_eviction::crypto_exclusion::ReceiveOutcome::Applied,
        "the replica must apply the crypto-only exclusion"
    );
    let again = super::super::revocation_eviction::crypto_exclusion::receive(
        &replica,
        fixture.state.agent.agent_id(),
        &rekey,
    )
    .await;
    assert_eq!(
        again,
        super::super::revocation_eviction::crypto_exclusion::ReceiveOutcome::Duplicate,
        "a second copy is a duplicate"
    );
    assert_eq!(
        stored_hash(&replica, &fixture.group_id).await,
        committer_hash,
        "the remaining member must reach the committer's state hash"
    );
    assert_eq!(
        live_epoch(&replica, &fixture.group_id).await,
        committer_epoch
    );
    Ok(())
}

fn publish_count(state: &AppState) -> usize {
    state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .expect("publish recorder")
        .len()
}

fn log_has_removal(event: &NamedGroupMetadataEvent, with_commit: bool) -> bool {
    match event {
        NamedGroupMetadataEvent::MemberRemoved {
            treekem_commit_b64, ..
        } => treekem_commit_b64.is_some() == with_commit,
        _ => false,
    }
}

fn add_active_peer(info: &mut x0x::groups::GroupInfo, peer: x0x::identity::AgentId) -> String {
    let peer_hex = hex::encode(peer.as_bytes());
    info.add_member(peer_hex.clone(), x0x::groups::GroupRole::Member, None, None);
    info.recompute_state_hash();
    peer_hex
}

fn empty_catchup(group_id: &str, truncated: bool) -> TreeKemCatchupResponse {
    TreeKemCatchupResponse {
        message_type: "treekem_catchup_response".to_string(),
        group_id: group_id.to_string(),
        events: Vec::new(),
        truncated,
        responder_state_hash: None,
        responder_state_revision: None,
        rejoin_answer: None,
    }
}

/// A truncated page stays open for that peer. Another peer's last page does
/// not seal. The same peer's last page does.
#[tokio::test]
async fn truncated_catchup_page_does_not_seal() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let peer = x0x::identity::AgentId([0xff; 32]);
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        add_active_peer(info, peer);
    }
    let leave = signed_self_leave(&fixture).await?;
    let member_hex = hex::encode(fixture.member_id.as_bytes());
    let truncated = TreeKemCatchupResponse {
        message_type: "treekem_catchup_response".to_string(),
        group_id: fixture.group_id.clone(),
        events: vec![leave],
        truncated: true,
        responder_state_hash: None,
        responder_state_revision: None,
        rejoin_answer: None,
    };
    // The transport sender is an active peer, not the leaver. The commit
    // signature is the author.
    handle_treekem_catchup_response(
        &fixture.state,
        &peer,
        &clean_sender_machine(),
        true,
        truncated,
    )
    .await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "a truncated catch-up page must not seal the rekey"
    );
    {
        let groups = fixture.state.named_groups.read().await;
        let member = groups
            .get(&fixture.group_id)
            .and_then(|info| info.members_v2.get(&member_hex))
            .expect("leaver remains on the roster");
        assert_eq!(member.state, x0x::groups::GroupMemberState::Removed);
    }
    handle_treekem_catchup_response(
        &fixture.state,
        &fixture.state.agent.agent_id(),
        &clean_sender_machine(),
        true,
        empty_catchup(&fixture.group_id, false),
    )
    .await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "another peer's terminal page must not close the open page stream"
    );
    s4_open(&fixture.state).await;
    handle_treekem_catchup_response(
        &fixture.state,
        &peer,
        &clean_sender_machine(),
        true,
        empty_catchup(&fixture.group_id, false),
    )
    .await;
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "the same peer's last page must let the pass seal"
    );
    Ok(())
}

/// The in-apply path seals one leaf. A second live leaf is sealed by the
/// pass that runs after the membership guard drops.
#[tokio::test]
async fn second_live_leaf_is_sealed_after_the_in_apply_commit() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let extra_id = x0x::identity::AgentKeypair::generate()?.agent_id();
    let extra_hex = hex::encode(extra_id.as_bytes());
    let prepared = x0x::mls::TreeKemMlsGroup::prepare_member(extra_id, &[3u8; 32])?;
    let kp_bytes = prepared.key_package_bytes().to_vec();
    {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let mut guard = group.lock().await;
        guard.add_member(extra_id, &kp_bytes)?;
    }
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.add_member(
            extra_hex.clone(),
            x0x::groups::GroupRole::Member,
            Some(hex::encode(fixture.state.agent.agent_id().as_bytes())),
            None,
        );
        info.set_member_treekem_key_package(
            &extra_hex,
            base64::engine::general_purpose::STANDARD.encode(&kp_bytes),
        );
        let member = info.members_v2.get_mut(&extra_hex).expect("extra");
        member.state = x0x::groups::GroupMemberState::Removed;
        let epoch = {
            drop(groups);
            live_epoch(&fixture.state, &fixture.group_id).await
        };
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.secret_epoch = epoch;
        info.security_binding = Some(format!("treekem:epoch={epoch}"));
        info.recompute_state_hash();
    }
    let epoch_before = live_epoch(&fixture.state, &fixture.group_id).await;
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    s4_worker(&fixture.state).await;
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await >= epoch_before.saturating_add(2),
        "both live removed leaves must be sealed, one in the apply and one after the guard drops"
    );
    Ok(())
}

/// Demotion through the role route, not the receive path, runs the pass.
#[tokio::test]
async fn demotion_route_rekeys_when_the_local_admin_becomes_designated() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let admin_id = fixture.state.agent.agent_id();
    let lower_hex = {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        add_lower_admin(info, admin_id)
    };
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    s4_worker(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "the lower admin is designated, so this daemon must wait"
    );
    let response = update_member_role(
        State(Arc::clone(&fixture.state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path((fixture.group_id.clone(), lower_hex)),
        Json(UpdateMemberRoleRequest {
            role: "member".to_string(),
        }),
    )
    .await
    .into_response();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the role route must succeed"
    );
    // ADR 0110 §2: the S4 designation is evaluated again on the new roster.
    s4_worker(&fixture.state).await;
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "the role route must run the rekey after the guard drops"
    );
    Ok(())
}

/// A successful publish leaves the rekey off the republish list. Resume of a
/// state loaded from that disk still serves the predecessor and the rekey,
/// and it does not send the rekey again.
#[tokio::test]
async fn disk_restart_serves_predecessor_without_republish() -> Result<()> {
    legacy_sender();
    let fixture = two_member_treekem_group().await?;
    fixture
        .state
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let data_dir = fixture._dir.path().to_path_buf();
    let agent = Arc::clone(&fixture.state.agent);
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    let path = self_leave_rekey_outbox_path(&fixture.state, &fixture.group_id);
    let file = read_self_leave_rekey_outbox(&path).await?;
    assert!(
        file.pending.is_empty(),
        "a successful publish must take the rekey off the republish list"
    );
    assert!(
        !file.served.is_empty(),
        "catch-up must still have the published rekey"
    );
    assert!(
        !file.predecessors.is_empty(),
        "catch-up must still have the roster-only self-leave"
    );
    let restarted = secure_endpoint_test_state_at(&data_dir, agent).await?;
    let named = restarted.named_groups.read().await.clone();
    let restored =
        restore_treekem_groups(&named, restarted.agent.as_ref(), &restarted.treekem_dir).await;
    *restarted.treekem_groups.write().await = restored;
    resume_durable_self_leave_rekeys(&restarted).await;
    assert_eq!(
        publish_count(&restarted),
        0,
        "restart must not send a rekey that was already published"
    );
    let logs = restarted.treekem_event_log.read().await;
    let events: Vec<_> = logs.values().flat_map(|events| events.iter()).collect();
    assert!(
        events.iter().any(|event| log_has_removal(event, false)),
        "restart must serve the predecessor self-leave"
    );
    assert!(
        events.iter().any(|event| log_has_removal(event, true)),
        "restart must serve the published rekey"
    );
    Ok(())
}

/// An outbox commit that is not in the stored chain is not published.
#[tokio::test]
async fn resume_drops_a_rekey_that_is_not_in_the_stored_chain() -> Result<()> {
    legacy_sender();
    let fixture = two_member_treekem_group().await?;
    fixture
        .state
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    let mut orphan = published_removal_event(&fixture.state).expect("rekey");
    if let NamedGroupMetadataEvent::MemberRemoved {
        revision,
        treekem_epoch,
        commit,
        ..
    } = &mut orphan
    {
        *revision = revision.saturating_add(9);
        *treekem_epoch = Some(treekem_epoch.unwrap_or(0).saturating_add(9));
        if let Some(commit) = commit.as_mut() {
            commit.state_hash = "not-in-the-stored-chain".to_string();
        }
    }
    remember_durable_self_leave_rekey(&fixture.state, &fixture.group_id, &orphan, None)
        .await
        .expect("orphan saved");
    let before = publish_count(&fixture.state);
    resume_durable_self_leave_rekeys(&fixture.state).await;
    assert_eq!(
        publish_count(&fixture.state),
        before,
        "resume must not publish a commit the stored chain does not hold"
    );
    let path = self_leave_rekey_outbox_path(&fixture.state, &fixture.group_id);
    let file = read_self_leave_rekey_outbox(&path).await?;
    assert!(
        file.pending.iter().all(|event| {
            named_group_metadata_event_commit(event)
                .is_none_or(|commit| commit.state_hash != "not-in-the-stored-chain")
        }),
        "the unapplied commit must leave the republish list"
    );
    Ok(())
}

/// Two replicas of one tree apply one signed leave. Only the lower admin
/// commits. The higher admin applies that commit and reaches the same hash.
#[tokio::test]
async fn two_concurrent_admins_only_the_lower_id_commits() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let admin_b_kp = x0x::identity::AgentKeypair::generate()?;
    let id_b = admin_b_kp.agent_id();
    let (mut state_b, _dir_b) = secure_endpoint_test_state_with_key(admin_b_kp).await?;
    zero_s4_restart_wait(&mut state_b);
    assert_eq!(state_b.agent.agent_id(), id_b);
    let id_a = fixture.state.agent.agent_id();
    let lower_is_a = id_a.as_bytes() < id_b.as_bytes();
    let b_hex = hex::encode(id_b.as_bytes());
    let prepared = x0x::mls::TreeKemMlsGroup::prepare_member(id_b, &[4u8; 32])?;
    let kp_bytes = prepared.key_package_bytes().to_vec();
    let welcome = {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let mut guard = group.lock().await;
        let added = guard.add_member(id_b, &kp_bytes)?;
        added.welcome
    };
    let admin_b_group = x0x::mls::TreeKemMlsGroup::join_from_welcome(prepared, &welcome)?;
    let epoch = live_epoch(&fixture.state, &fixture.group_id).await;
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.add_member(
            b_hex.clone(),
            x0x::groups::GroupRole::Admin,
            Some(hex::encode(id_a.as_bytes())),
            None,
        );
        info.set_member_treekem_key_package(
            &b_hex,
            base64::engine::general_purpose::STANDARD.encode(&kp_bytes),
        );
        info.secret_epoch = epoch;
        info.security_binding = Some(format!("treekem:epoch={epoch}"));
        info.recompute_state_hash();
    }
    let shared = {
        let groups = fixture.state.named_groups.read().await;
        groups.get(&fixture.group_id).expect("group").clone()
    };
    state_b
        .named_groups
        .write()
        .await
        .insert(fixture.group_id.clone(), shared);
    state_b.treekem_groups.write().await.insert(
        fixture.group_id.clone(),
        Arc::new(tokio::sync::Mutex::new(admin_b_group)),
    );
    let leave = signed_self_leave(&fixture).await?;
    let epoch_before = live_epoch(&fixture.state, &fixture.group_id).await;
    let (applied_a, applied_b) = tokio::join!(
        apply_named_group_metadata_event(
            &fixture.state,
            leave.clone(),
            fixture.member_id,
            true,
            None
        ),
        apply_named_group_metadata_event(&state_b, leave, fixture.member_id, true, None),
    );
    assert!(
        applied_a.accepted,
        "admin A must apply the shared leave: {applied_a:?}"
    );
    assert!(
        applied_b.accepted,
        "admin B must apply the shared leave: {applied_b:?}"
    );
    s4_worker(&fixture.state).await;
    s4_worker(&state_b).await;
    let epoch_a = live_epoch(&fixture.state, &fixture.group_id).await;
    let epoch_b = live_epoch(&state_b, &fixture.group_id).await;
    let (committer, holder, committer_epoch) = if lower_is_a {
        assert!(epoch_a > epoch_before, "the lower admin must commit");
        assert_eq!(epoch_b, epoch_before, "the higher admin must hold off");
        (&fixture.state, &state_b, epoch_a)
    } else {
        assert!(epoch_b > epoch_before, "the lower admin must commit");
        assert_eq!(epoch_a, epoch_before, "the higher admin must hold off");
        (&state_b, &fixture.state, epoch_b)
    };
    let (rekey, _) = crypto_exclusion_frame(committer, &fixture.group_id)
        .await
        .expect("the lower admin commits one crypto-only exclusion");
    let committer_id = committer.agent.agent_id();
    let applied =
        super::super::revocation_eviction::crypto_exclusion::receive(holder, committer_id, &rekey)
            .await;
    assert_eq!(
        applied,
        super::super::revocation_eviction::crypto_exclusion::ReceiveOutcome::Applied,
        "the higher admin must apply the shared exclusion"
    );
    assert_eq!(
        stored_hash(holder, &fixture.group_id).await,
        stored_hash(committer, &fixture.group_id).await,
        "both replicas must reach the committer's state hash"
    );
    assert_eq!(live_epoch(holder, &fixture.group_id).await, committer_epoch);
    Ok(())
}

async fn wait_until(mut ready: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while !ready() && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// An older hash-only Removed seat must not be the only package request
/// while a later leaver still has a live leaf.
#[tokio::test]
async fn historical_hash_only_seat_does_not_block_the_live_leaver() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let member_hex = hex::encode(fixture.member_id.as_bytes());
    let old = x0x::identity::AgentId([0u8; 32]);
    let old_hex = hex::encode(old.as_bytes());
    let witness = x0x::identity::AgentId([0x11; 32]);
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        add_active_peer(info, witness);
        info.add_member(old_hex.clone(), x0x::groups::GroupRole::Member, None, None);
        info.set_member_treekem_key_package(&old_hex, "historical-package".to_string());
        let member = info.members_v2.get_mut(&old_hex).expect("old seat");
        member.state = x0x::groups::GroupMemberState::Removed;
        member.treekem_key_package_b64 = None;
        let leaver = info.members_v2.get_mut(&member_hex).expect("leaver");
        leaver.treekem_key_package_b64 = None;
        info.recompute_state_hash();
    }
    let leaver_pause = detached_send_test_seam::arm(
        &detached_send_test_seam::key_package_catchup_key(&fixture.group_id, &member_hex),
    );
    let old_pause = detached_send_test_seam::arm(
        &detached_send_test_seam::key_package_catchup_key(&fixture.group_id, &old_hex),
    );
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "missing bytes must defer the rekey"
    );
    wait_until(|| leaver_pause.reached()).await;
    assert!(
        leaver_pause.reached(),
        "the live leaver's package must be requested"
    );
    assert!(
        !old_pause.reached(),
        "a historical hash-only seat must not be the package request"
    );
    Ok(())
}

/// A failed outbox directory sync leaves the saved commit in place. The
/// retry installs that commit. It does not persist a second payload.
#[tokio::test]
async fn retry_after_outbox_sync_failure_reuses_the_saved_commit() -> Result<()> {
    legacy_sender();
    let fixture = two_member_treekem_group().await?;
    fail_self_leave_outbox_write_number(2);
    skip_self_leave_rekey_ack(true);
    fixture
        .state
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the roster leave must apply: {applied:?}");
    // The failed parent fsync rolls the tree back. The apply's follow-up
    // pass is the retry. It restores the saved snapshot. It does not
    // create a second TreeKEM commit.
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "the follow-up retry must install the saved commit"
    );
    let path = self_leave_rekey_outbox_path(&fixture.state, &fixture.group_id);
    let saved = read_self_leave_rekey_outbox(&path).await?;
    assert!(
        !saved.predecessors.is_empty(),
        "the predecessor must be durable before the failed rekey write"
    );
    assert_eq!(
        saved.pending.len(),
        1,
        "one pending rekey must remain until the ack"
    );
    let pending = &saved.pending[0];
    let saved_bytes = match pending {
        NamedGroupMetadataEvent::MemberRemoved {
            treekem_commit_b64: Some(commit_b64),
            ..
        } => base64::engine::general_purpose::STANDARD.decode(commit_b64)?,
        _ => panic!("pending event must be the rekey"),
    };
    assert!(
        saved.committer_snapshots.is_empty(),
        "a durable epoch must not keep the post-commit private tree in the outbox"
    );
    let published = published_removal_commit(&fixture.state).expect("published bytes");
    assert_eq!(
        published, saved_bytes,
        "the published commit must be the saved commit, not a second payload"
    );
    let epoch_after = live_epoch(&fixture.state, &fixture.group_id).await;
    fail_self_leave_outbox_write_number(0);
    rekey_outstanding_treekem_self_leaves(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        epoch_after,
        "a later pass must not seal a second commit for the same leave"
    );
    let again = read_self_leave_rekey_outbox(&path).await?;
    assert_eq!(again.pending.len(), 1, "the unacked rekey stays pending");
    skip_self_leave_rekey_ack(false);
    Ok(())
}

async fn publish_fault_leaves_rekey_pending(fault: &str) -> Result<()> {
    legacy_sender();
    let fixture = two_member_treekem_group().await?;
    fixture
        .state
        .named_group_test_recorders
        .metadata_publish_fault
        .lock()
        .expect("fault")
        .replace(fault.to_string());
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "the epoch is installed before publish"
    );
    let path = self_leave_rekey_outbox_path(&fixture.state, &fixture.group_id);
    let file = read_self_leave_rekey_outbox(&path).await?;
    assert!(
        !file.pending.is_empty(),
        "{fault} must leave the rekey pending"
    );
    assert!(
        file.served.is_empty(),
        "{fault} must not mark the rekey published"
    );
    fixture
        .state
        .named_group_test_recorders
        .metadata_publish_fault
        .lock()
        .expect("fault")
        .take();
    fixture
        .state
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let before = publish_count(&fixture.state);
    resume_durable_self_leave_rekeys(&fixture.state).await;
    assert!(
        publish_count(&fixture.state) > before,
        "resume must send a rekey that publish did not accept"
    );
    let after = read_self_leave_rekey_outbox(&path).await?;
    assert!(
        after.pending.is_empty(),
        "a later successful publish must take the rekey off the republish list"
    );
    Ok(())
}

#[tokio::test]
async fn failed_publish_stays_pending() -> Result<()> {
    publish_fault_leaves_rekey_pending("transport").await
}

#[tokio::test]
async fn timed_out_publish_stays_pending() -> Result<()> {
    publish_fault_leaves_rekey_pending("timeout").await
}

/// Resume must not drop a pending rekey that the live path has saved and
/// not yet installed. The hash check runs under the membership lock.
#[tokio::test]
async fn resume_keeps_a_rekey_until_the_membership_lock_shows_it_stored() -> Result<()> {
    legacy_sender();
    let fixture = two_member_treekem_group().await?;
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    let mut pending = published_removal_event(&fixture.state).expect("rekey");
    if let NamedGroupMetadataEvent::MemberRemoved { commit, .. } = &mut pending {
        if let Some(commit) = commit.as_mut() {
            commit.state_hash = "installed-while-resume-waits".to_string();
        }
    }
    remember_durable_self_leave_rekey(&fixture.state, &fixture.group_id, &pending, None)
        .await
        .expect("pending saved");
    let lock = group_membership_lock(&fixture.state, &fixture.group_id).await;
    let guard = lock.lock().await;
    let state = Arc::clone(&fixture.state);
    let group_id = fixture.group_id.clone();
    let resumed = tokio::spawn(async move {
        resume_durable_self_leave_rekeys(&state).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let path = self_leave_rekey_outbox_path(&fixture.state, &fixture.group_id);
    let mid = read_self_leave_rekey_outbox(&path).await?;
    assert!(
        mid.pending.iter().any(|event| {
            named_group_metadata_event_commit(event)
                .is_some_and(|commit| commit.state_hash == "installed-while-resume-waits")
        }),
        "resume must not drop the event while the membership lock is held"
    );
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&group_id).expect("group");
        info.state_hash = "installed-while-resume-waits".to_string();
    }
    let before = publish_count(&fixture.state);
    drop(guard);
    resumed.await.expect("resume");
    assert!(
        publish_count(&fixture.state) > before,
        "resume must publish once the stored chain holds the commit"
    );
    Ok(())
}

#[cfg(unix)]
fn unix_mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

/// The outbox holds the post-commit private tree at mode 0600. Persist
/// deletes that copy. A later wipe deletes the file.
#[tokio::test]
async fn outbox_private_tree_is_mode_0600_dropped_after_persist_and_wiped() -> Result<()> {
    legacy_sender();
    let fixture = two_member_treekem_group().await?;
    skip_self_leave_rekey_ack(true);
    fixture
        .state
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    let path = self_leave_rekey_outbox_path(&fixture.state, &fixture.group_id);
    #[cfg(unix)]
    assert_eq!(unix_mode(&path), 0o600, "outbox_mode");
    let file = read_self_leave_rekey_outbox(&path).await?;
    assert!(
        file.committer_snapshots.is_empty(),
        "persist must delete the outbox private tree"
    );
    #[cfg(unix)]
    {
        let live_snap = treekem_snapshot_path(&fixture.state.treekem_dir, &fixture.group_id);
        assert_eq!(unix_mode(&live_snap), 0o600, "live_snap_mode");
    }

    let pending = file.pending.first().expect("pending rekey").clone();
    let snapshot = {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let guard = group.lock().await;
        guard.to_snapshot_bytes()?
    };
    remember_durable_self_leave_rekey(&fixture.state, &fixture.group_id, &pending, Some(&snapshot))
        .await?;
    #[cfg(unix)]
    assert_eq!(unix_mode(&path), 0o600, "crash-window outbox_mode");
    let parked = read_self_leave_rekey_outbox(&path).await?;
    assert_eq!(parked.committer_snapshots.len(), 1);
    let saved_tree = base64::engine::general_purpose::STANDARD
        .decode(&parked.committer_snapshots[0].snapshot_b64)?;
    let group_id_bytes = hex::decode(&fixture.group_id)?;
    let seed = agent_treekem_seed(fixture.state.agent.as_ref(), &group_id_bytes);
    let mut restored =
        x0x::mls::TreeKemMlsGroup::restore(&saved_tree, fixture.state.agent.agent_id(), &seed)?;
    let ciphertext = encrypt(&fixture.state, &fixture.group_id, b"live").await?;
    let opened = restored
        .decrypt_message(&ciphertext)
        .expect("snapshot_decrypts_live");
    assert_eq!(opened, b"live");

    wipe_local_group_crypto_material(&fixture.state, &fixture.group_id, None, "test-wipe").await;
    assert!(
        !tokio::fs::try_exists(&path).await?,
        "after_wipe_outbox_snapshots"
    );
    skip_self_leave_rekey_ack(false);
    Ok(())
}

/// A corrupt or unreadable outbox is not replaced with an empty file.
/// A missing file is still an empty outbox, so the first save can write it.
#[tokio::test]
async fn corrupt_or_unreadable_outbox_is_not_replaced() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let path = self_leave_rekey_outbox_path(&fixture.state, &fixture.group_id);
    tokio::fs::create_dir_all(path.parent().expect("outbox parent")).await?;
    let corrupt = b"not-json-outbox";
    tokio::fs::write(&path, corrupt).await?;
    let leave = signed_self_leave(&fixture).await?;
    let saved = remember_durable_self_leave_rekey(
        &fixture.state,
        &fixture.group_id,
        &leave,
        Some(b"snapshot-bytes"),
    )
    .await;
    assert!(
        saved.is_err(),
        "a corrupt outbox must fail the save: {saved:?}"
    );
    assert_eq!(
        tokio::fs::read(&path).await?,
        corrupt,
        "the save must not replace the corrupt outbox"
    );
    let updated = update_self_leave_outbox_file(&path, |file| {
        file.pending.clear();
        file.committer_snapshots.clear();
    })
    .await;
    assert!(
        updated.is_err(),
        "a later mutation must not rewrite a corrupt outbox"
    );
    assert_eq!(tokio::fs::read(&path).await?, corrupt);
    resume_durable_self_leave_rekeys(&fixture.state).await;
    assert_eq!(
        tokio::fs::read(&path).await?,
        corrupt,
        "resume must leave a corrupt outbox in place"
    );
    let member_hex = hex::encode(fixture.member_id.as_bytes());
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.remove_member(&member_hex, Some(member_hex.clone()));
        info.recompute_state_hash();
    }
    // The leave opens the leaver's S4 row (ADR 0110 §2), so a zero below
    // means the corrupt outbox deferred the seal.
    s4_open(&fixture.state).await;
    fixture
        .state
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let epoch_before = live_epoch(&fixture.state, &fixture.group_id).await;
    let _ = take_fresh_self_leave_rekey_attempts();
    resume_durable_self_leave_rekeys(&fixture.state).await;
    rekey_outstanding_treekem_self_leaves(&fixture.state).await;
    assert_eq!(
        take_fresh_self_leave_rekey_attempts(),
        0,
        "a corrupt outbox must not start a new rekey"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        epoch_before,
        "a corrupt outbox must not advance the epoch"
    );
    assert_eq!(tokio::fs::read(&path).await?, corrupt);

    tokio::fs::remove_file(&path).await?;
    tokio::fs::create_dir(&path).await?;
    let blocked = remember_durable_self_leave_rekey(
        &fixture.state,
        &fixture.group_id,
        &leave,
        Some(b"snapshot-bytes"),
    )
    .await;
    assert!(blocked.is_err(), "an unreadable outbox must fail the save");
    assert!(
        tokio::fs::metadata(&path).await?.is_dir(),
        "the unreadable path must stay in place"
    );
    let _ = take_fresh_self_leave_rekey_attempts();
    rekey_outstanding_treekem_self_leaves(&fixture.state).await;
    assert_eq!(
        take_fresh_self_leave_rekey_attempts(),
        0,
        "an unreadable outbox must not start a new rekey"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        epoch_before
    );
    assert!(tokio::fs::metadata(&path).await?.is_dir());

    tokio::fs::remove_dir(&path).await?;
    let missing = read_self_leave_rekey_outbox(&path).await?;
    assert!(missing.pending.is_empty());
    assert!(missing.committer_snapshots.is_empty());
    remember_durable_self_leave_rekey(
        &fixture.state,
        &fixture.group_id,
        &leave,
        Some(b"snapshot-bytes"),
    )
    .await?;
    let written = read_self_leave_rekey_outbox(&path).await?;
    assert_eq!(written.pending.len(), 1);
    assert_eq!(written.committer_snapshots.len(), 1);

    // The same removed-leaf setup authors a commit when the outbox is missing.
    // That is what makes a zero above mean "deferred", not "the pass never ran".
    let open = two_member_treekem_group().await?;
    let open_hex = hex::encode(open.member_id.as_bytes());
    {
        let mut groups = open.state.named_groups.write().await;
        let info = groups.get_mut(&open.group_id).expect("group");
        info.remove_member(&open_hex, Some(open_hex.clone()));
        info.recompute_state_hash();
    }
    s4_open(&open.state).await;
    open.state
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let open_epoch = live_epoch(&open.state, &open.group_id).await;
    let _ = take_fresh_self_leave_rekey_attempts();
    rekey_outstanding_treekem_self_leaves(&open.state).await;
    assert_eq!(
        take_fresh_self_leave_rekey_attempts(),
        1,
        "a missing outbox still starts one rekey"
    );
    assert!(
        live_epoch(&open.state, &open.group_id).await > open_epoch,
        "a missing outbox still lets the designated admin seal"
    );
    Ok(())
}

/// A member may relay an admin's signed removal. It may not attach its own
/// TreeKEM commit. The victim stays on the pre-rekey epoch, then the genuine
/// rekey installs and the leaver cannot read it.
#[tokio::test]
async fn relayed_removal_rejects_another_members_treekem_commit() -> Result<()> {
    legacy_sender();
    let mut fixture = two_member_treekem_group().await?;
    let member_b_kp = x0x::identity::AgentKeypair::generate()?;
    let member_b = member_b_kp.agent_id();
    let (victim_state, _victim_dir) = secure_endpoint_test_state().await?;
    let victim_id = victim_state.agent.agent_id();

    let b_prepared = x0x::mls::TreeKemMlsGroup::prepare_member(member_b, &[4u8; 32])?;
    let b_pkg = b_prepared.key_package_bytes().to_vec();
    let b_added = {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let mut guard = group.lock().await;
        guard.add_member(member_b, &b_pkg)?
    };
    fixture.leaver_group.process_commit(&b_added.commit)?;
    let mut member_b_group =
        x0x::mls::TreeKemMlsGroup::join_from_welcome(b_prepared, &b_added.welcome)?;

    let victim_seed = [5u8; 32];
    let victim_prepared = x0x::mls::TreeKemMlsGroup::prepare_member(victim_id, &victim_seed)?;
    let victim_pkg = victim_prepared.key_package_bytes().to_vec();
    let victim_added = {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let mut guard = group.lock().await;
        guard.add_member(victim_id, &victim_pkg)?
    };
    fixture.leaver_group.process_commit(&victim_added.commit)?;
    member_b_group.process_commit(&victim_added.commit)?;
    let victim_group =
        x0x::mls::TreeKemMlsGroup::join_from_welcome(victim_prepared, &victim_added.welcome)?;

    let epoch_before = live_epoch(&fixture.state, &fixture.group_id).await;
    let b_hex = hex::encode(member_b.as_bytes());
    let victim_hex = hex::encode(victim_id.as_bytes());
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        let admin_hex = hex::encode(fixture.state.agent.agent_id().as_bytes());
        info.add_member(
            b_hex.clone(),
            x0x::groups::GroupRole::Member,
            Some(admin_hex.clone()),
            None,
        );
        info.set_member_treekem_key_package(
            &b_hex,
            base64::engine::general_purpose::STANDARD.encode(&b_pkg),
        );
        info.add_member(
            victim_hex.clone(),
            x0x::groups::GroupRole::Member,
            Some(admin_hex),
            None,
        );
        info.set_member_treekem_key_package(
            &victim_hex,
            base64::engine::general_purpose::STANDARD.encode(&victim_pkg),
        );
        info.secret_epoch = epoch_before;
        info.security_binding = Some(format!("treekem:epoch={epoch_before}"));
        info.recompute_state_hash();
    }
    let shared = {
        let groups = fixture.state.named_groups.read().await;
        groups.get(&fixture.group_id).expect("group").clone()
    };
    victim_state
        .named_groups
        .write()
        .await
        .insert(fixture.group_id.clone(), shared);
    victim_state.treekem_groups.write().await.insert(
        fixture.group_id.clone(),
        Arc::new(tokio::sync::Mutex::new(victim_group)),
    );

    let attacker_commit = member_b_group.update()?;
    let leave = signed_self_leave(&fixture).await?;
    fixture
        .state
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let applied = apply_named_group_metadata_event(
        &fixture.state,
        leave.clone(),
        fixture.member_id,
        true,
        None,
    )
    .await;
    assert!(
        applied.accepted,
        "the admin must seal the leave: {applied:?}"
    );
    let victim_leave =
        apply_named_group_metadata_event(&victim_state, leave, fixture.member_id, true, None).await;
    assert!(
        victim_leave.accepted,
        "the victim must apply the roster leave: {victim_leave:?}"
    );
    assert_eq!(
        live_epoch(&victim_state, &fixture.group_id).await,
        epoch_before,
        "the roster leave must not advance the victim's epoch"
    );
    let genuine = published_removal_event(&fixture.state).expect("genuine rekey");
    let genuine_hash = named_group_metadata_event_commit(&genuine)
        .expect("signed commit")
        .state_hash
        .clone();
    let mut relayed = genuine.clone();
    if let NamedGroupMetadataEvent::MemberRemoved {
        treekem_commit_b64, ..
    } = &mut relayed
    {
        *treekem_commit_b64 =
            Some(base64::engine::general_purpose::STANDARD.encode(&attacker_commit));
    }
    let relayed_hash = named_group_metadata_event_commit(&relayed)
        .expect("signed commit")
        .state_hash
        .clone();
    assert_eq!(genuine_hash, relayed_hash, "roster_hash_equal");

    let admin_id = fixture.state.agent.agent_id();
    let rejected =
        apply_named_group_metadata_event(&victim_state, relayed, admin_id, true, None).await;
    assert!(
        !rejected.accepted,
        "a relayed TreeKEM commit from another member must be rejected: {rejected:?}"
    );
    assert_eq!(
        live_epoch(&victim_state, &fixture.group_id).await,
        epoch_before,
        "the victim must stay on the pre-rekey epoch"
    );

    let installed =
        apply_named_group_metadata_event(&victim_state, genuine, admin_id, true, None).await;
    assert!(
        installed.accepted,
        "the genuine rekey must still install: {installed:?}"
    );
    assert_eq!(
        live_epoch(&victim_state, &fixture.group_id).await,
        live_epoch(&fixture.state, &fixture.group_id).await
    );
    let ciphertext = encrypt(&fixture.state, &fixture.group_id, b"after-genuine").await?;
    let victim_opened = {
        let group = live_treekem_group(&victim_state, &fixture.group_id).await;
        let mut guard = group.lock().await;
        guard.decrypt_message(&ciphertext)?
    };
    assert_eq!(victim_opened, b"after-genuine");
    assert!(
        fixture.leaver_group.decrypt_message(&ciphertext).is_err(),
        "the leaver must not read the victim's new traffic"
    );
    assert!(
        member_b_group.decrypt_message(&ciphertext).is_err(),
        "the other member's own update must not read the genuine epoch"
    );
    Ok(())
}

struct CatchupRelay {
    fixture: LeaveFixture,
    victim_state: Arc<AppState>,
    _victim_dir: tempfile::TempDir,
    member_b: x0x::identity::AgentId,
    attacker_commit: Vec<u8>,
    epoch_before: u64,
}

impl CatchupRelay {
    /// The daemon's shutdown path for both states: drain the server tasks
    /// (an epoch-ahead catch-up still between rounds is one), then shut the
    /// Agent down, so nothing outlives the test.
    async fn shutdown(self) {
        for state in [&self.victim_state, &self.fixture.state] {
            crate::server::drain_server_tasks(state, Vec::new()).await;
            state.agent.shutdown().await;
        }
    }
}

async fn catchup_relay_fixture() -> Result<CatchupRelay> {
    let mut fixture = two_member_treekem_group().await?;
    let member_b_kp = x0x::identity::AgentKeypair::generate()?;
    let member_b = member_b_kp.agent_id();
    let (victim_state, victim_dir) = secure_endpoint_test_state().await?;
    let victim_id = victim_state.agent.agent_id();

    let b_prepared = x0x::mls::TreeKemMlsGroup::prepare_member(member_b, &[4u8; 32])?;
    let b_pkg = b_prepared.key_package_bytes().to_vec();
    let b_added = {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let mut guard = group.lock().await;
        guard.add_member(member_b, &b_pkg)?
    };
    fixture.leaver_group.process_commit(&b_added.commit)?;
    let mut member_b_group =
        x0x::mls::TreeKemMlsGroup::join_from_welcome(b_prepared, &b_added.welcome)?;

    let victim_prepared = x0x::mls::TreeKemMlsGroup::prepare_member(victim_id, &[5u8; 32])?;
    let victim_pkg = victim_prepared.key_package_bytes().to_vec();
    let victim_added = {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let mut guard = group.lock().await;
        guard.add_member(victim_id, &victim_pkg)?
    };
    fixture.leaver_group.process_commit(&victim_added.commit)?;
    member_b_group.process_commit(&victim_added.commit)?;
    let victim_group =
        x0x::mls::TreeKemMlsGroup::join_from_welcome(victim_prepared, &victim_added.welcome)?;

    let epoch_before = live_epoch(&fixture.state, &fixture.group_id).await;
    let b_hex = hex::encode(member_b.as_bytes());
    let victim_hex = hex::encode(victim_id.as_bytes());
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        let admin_hex = hex::encode(fixture.state.agent.agent_id().as_bytes());
        info.add_member(
            b_hex.clone(),
            x0x::groups::GroupRole::Member,
            Some(admin_hex.clone()),
            None,
        );
        info.set_member_treekem_key_package(
            &b_hex,
            base64::engine::general_purpose::STANDARD.encode(&b_pkg),
        );
        info.add_member(
            victim_hex.clone(),
            x0x::groups::GroupRole::Member,
            Some(admin_hex),
            None,
        );
        info.set_member_treekem_key_package(
            &victim_hex,
            base64::engine::general_purpose::STANDARD.encode(&victim_pkg),
        );
        info.secret_epoch = epoch_before;
        info.security_binding = Some(format!("treekem:epoch={epoch_before}"));
        info.recompute_state_hash();
    }
    let shared = {
        let groups = fixture.state.named_groups.read().await;
        groups.get(&fixture.group_id).expect("group").clone()
    };
    victim_state
        .named_groups
        .write()
        .await
        .insert(fixture.group_id.clone(), shared);
    victim_state.treekem_groups.write().await.insert(
        fixture.group_id.clone(),
        Arc::new(tokio::sync::Mutex::new(victim_group)),
    );
    let attacker_commit = member_b_group.update()?;
    Ok(CatchupRelay {
        fixture,
        victim_state,
        _victim_dir: victim_dir,
        member_b,
        attacker_commit,
        epoch_before,
    })
}

fn swap_treekem_commit(event: &NamedGroupMetadataEvent, commit: &[u8]) -> NamedGroupMetadataEvent {
    let mut relayed = event.clone();
    if let NamedGroupMetadataEvent::MemberRemoved {
        treekem_commit_b64, ..
    } = &mut relayed
    {
        *treekem_commit_b64 = Some(base64::engine::general_purpose::STANDARD.encode(commit));
    }
    relayed
}

async fn deliver_catchup(
    state: &Arc<AppState>,
    sender: &x0x::identity::AgentId,
    group_id: &str,
    event: NamedGroupMetadataEvent,
) {
    handle_treekem_catchup_response(
        state,
        sender,
        &clean_sender_machine(),
        true,
        TreeKemCatchupResponse {
            message_type: "treekem_catchup_response".to_string(),
            group_id: group_id.to_string(),
            events: vec![event],
            truncated: false,
            responder_state_hash: None,
            responder_state_revision: None,
            rejoin_answer: None,
        },
    )
    .await;
}

async fn group_is_quarantined(state: &AppState, group_id: &str) -> bool {
    let groups = state.named_groups.read().await;
    groups.get(group_id).expect("group").is_fork_quarantined()
}

/// The admin remove route still seals `treekem:epoch=N`. A third party
/// cannot relay those bytes, substituted or genuine. The author can.
#[tokio::test]
async fn catchup_legacy_binding_stays_with_the_author() -> Result<()> {
    let mut cast = catchup_relay_fixture().await?;
    let member_hex = hex::encode(cast.fixture.member_id.as_bytes());
    cast.fixture
        .state
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let response = remove_named_group_member(
        State(Arc::clone(&cast.fixture.state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path((cast.fixture.group_id.clone(), member_hex)),
    )
    .await
    .into_response();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the admin remove route must seal"
    );
    let genuine = published_removal_event(&cast.fixture.state).expect("legacy removal");
    let binding = named_group_metadata_event_commit(&genuine)
        .expect("signed commit")
        .security_binding
        .clone()
        .expect("legacy binding");
    assert!(
        binding.starts_with("treekem:epoch=") && !binding.contains(":commit="),
        "the admin remove route must keep the legacy binding, got {binding}"
    );
    let substituted = swap_treekem_commit(&genuine, &cast.attacker_commit);
    deliver_catchup(
        &cast.victim_state,
        &cast.member_b,
        &cast.fixture.group_id,
        substituted,
    )
    .await;
    assert_eq!(
        live_epoch(&cast.victim_state, &cast.fixture.group_id).await,
        cast.epoch_before,
        "a substituted legacy relay must not advance the epoch"
    );
    assert!(
        !group_is_quarantined(&cast.victim_state, &cast.fixture.group_id).await,
        "a rejected legacy relay must not quarantine the group"
    );
    deliver_catchup(
        &cast.victim_state,
        &cast.member_b,
        &cast.fixture.group_id,
        genuine.clone(),
    )
    .await;
    assert_eq!(
        live_epoch(&cast.victim_state, &cast.fixture.group_id).await,
        cast.epoch_before,
        "a third party must not install a legacy TreeKEM commit"
    );
    deliver_catchup(
        &cast.victim_state,
        &cast.fixture.state.agent.agent_id(),
        &cast.fixture.group_id,
        genuine,
    )
    .await;
    assert_eq!(
        live_epoch(&cast.victim_state, &cast.fixture.group_id).await,
        live_epoch(&cast.fixture.state, &cast.fixture.group_id).await,
        "the author must still deliver the legacy removal"
    );
    let ciphertext = encrypt(&cast.fixture.state, &cast.fixture.group_id, b"author-epoch").await?;
    let victim_opened = {
        let group = live_treekem_group(&cast.victim_state, &cast.fixture.group_id).await;
        let mut guard = group.lock().await;
        guard.decrypt_message(&ciphertext)?
    };
    assert_eq!(victim_opened, b"author-epoch");
    assert!(
        cast.fixture
            .leaver_group
            .decrypt_message(&ciphertext)
            .is_err(),
        "the removed member must not read the author's new ciphertext"
    );
    cast.shutdown().await;
    Ok(())
}

/// A digest-bound rekey can be relayed. Substituted bytes cannot.
#[tokio::test]
async fn catchup_third_party_relays_a_digest_bound_rekey() -> Result<()> {
    legacy_sender();
    let mut cast = catchup_relay_fixture().await?;
    cast.fixture
        .state
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let leave = signed_self_leave(&cast.fixture).await?;
    let applied = apply_named_group_metadata_event(
        &cast.fixture.state,
        leave.clone(),
        cast.fixture.member_id,
        true,
        None,
    )
    .await;
    assert!(
        applied.accepted,
        "the admin must seal the leave: {applied:?}"
    );
    deliver_catchup(
        &cast.victim_state,
        &cast.member_b,
        &cast.fixture.group_id,
        leave,
    )
    .await;
    assert_eq!(
        live_epoch(&cast.victim_state, &cast.fixture.group_id).await,
        cast.epoch_before,
        "the roster leave must not advance the epoch"
    );
    let genuine = published_removal_event(&cast.fixture.state).expect("digest rekey");
    let binding = named_group_metadata_event_commit(&genuine)
        .expect("signed commit")
        .security_binding
        .clone()
        .expect("digest binding");
    assert!(
        binding.contains(":commit="),
        "the self-leave rekey must name the TreeKEM digest, got {binding}"
    );
    let substituted = swap_treekem_commit(&genuine, &cast.attacker_commit);
    deliver_catchup(
        &cast.victim_state,
        &cast.member_b,
        &cast.fixture.group_id,
        substituted,
    )
    .await;
    assert_eq!(
        live_epoch(&cast.victim_state, &cast.fixture.group_id).await,
        cast.epoch_before,
        "a substituted digest relay must not install"
    );
    assert!(
        !group_is_quarantined(&cast.victim_state, &cast.fixture.group_id).await,
        "a rejected digest relay must not quarantine the group"
    );
    deliver_catchup(
        &cast.victim_state,
        &cast.member_b,
        &cast.fixture.group_id,
        genuine,
    )
    .await;
    assert_eq!(
        live_epoch(&cast.victim_state, &cast.fixture.group_id).await,
        live_epoch(&cast.fixture.state, &cast.fixture.group_id).await,
        "a third party must relay the genuine digest-bound rekey"
    );
    let ciphertext = encrypt(&cast.fixture.state, &cast.fixture.group_id, b"digest-epoch").await?;
    let victim_opened = {
        let group = live_treekem_group(&cast.victim_state, &cast.fixture.group_id).await;
        let mut guard = group.lock().await;
        guard.decrypt_message(&ciphertext)?
    };
    assert_eq!(victim_opened, b"digest-epoch");
    assert!(
        cast.fixture
            .leaver_group
            .decrypt_message(&ciphertext)
            .is_err(),
        "the leaver must not read the relayed epoch"
    );
    cast.shutdown().await;
    Ok(())
}

async fn mark_leaver_removed(fixture: &LeaveFixture) {
    let member_hex = hex::encode(fixture.member_id.as_bytes());
    let mut groups = fixture.state.named_groups.write().await;
    let info = groups.get_mut(&fixture.group_id).expect("group");
    info.remove_member(&member_hex, Some(member_hex.clone()));
    drop(groups);
    // ADR 0110 §2 (#1508 review P1): the leave opens the leaver's S4 row,
    // which every seal of its leaf needs.
    s4_open(&fixture.state).await;
}

/// Open and write the S4 rows of the current rosters (one pass), as the
/// worker does after a durable leave.
async fn s4_open(state: &Arc<AppState>) {
    super::super::revocation_eviction::open_rows_for_test(state).await;
}

fn catchup_page(
    group_id: &str,
    truncated: bool,
    responder_state_hash: Option<String>,
) -> TreeKemCatchupResponse {
    TreeKemCatchupResponse {
        message_type: "treekem_catchup_response".to_string(),
        group_id: group_id.to_string(),
        events: Vec::new(),
        truncated,
        responder_state_hash,
        responder_state_revision: None,
        rejoin_answer: None,
    }
}

async fn saved_head(state: &AppState, group_id: &str) -> String {
    let groups = state.named_groups.read().await;
    groups.get(group_id).expect("group").state_hash.clone()
}

async fn encrypt_status(state: &AppState, group_id: &str) -> StatusCode {
    let payload = base64::engine::general_purpose::STANDARD.encode(b"secret");
    let (status, _) =
        super::super::treekem_group_encrypt(state, group_id, None, &payload, None).await;
    status
}

fn key_package_reply(
    group_id: &str,
    responder_state_hash: Option<String>,
) -> TreeKemCatchupResponse {
    TreeKemCatchupResponse {
        message_type: "treekem_catchup_response".to_string(),
        group_id: group_id.to_string(),
        events: vec![NamedGroupMetadataEvent::MemberJoined {
            group_id: group_id.to_string(),
            stable_group_id: None,
            member_agent_id: "not-a-member".to_string(),
            member_public_key_b64: String::new(),
            role: x0x::groups::GroupRole::Member,
            display_name: None,
            inviter_agent_id: String::new(),
            invite_secret: String::new(),
            ts_ms: 0,
            treekem_key_package_b64: None,
            kem_public_key_b64: None,
            kem_signature_b64: None,
            certificate_b64: None,
            recovery_authority_agent_id: None,
            recovery_authority_public_key_b64: None,
            recovery_authority_signature_b64: None,
            recovery_authority_commit: None,
            signature_b64: String::new(),
            rejoin: None,
        }],
        truncated: false,
        responder_state_hash,
        responder_state_revision: None,
        rejoin_answer: None,
    }
}

async fn startup_with_witness(group_id: &str) -> Result<(LeaveFixture, x0x::identity::AgentId)> {
    let fixture = two_member_treekem_group_with_id(group_id.to_string()).await?;
    let admin_id = fixture.state.agent.agent_id();
    let witness = x0x::identity::AgentId([0xff; 32]);
    let witness_hex = fixed_admin_hex([0xff; 32], &admin_id, false);
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        add_fixed_admin(info, admin_id, witness_hex);
    }
    mark_leaver_removed(&fixture).await;
    join_fixture_detached_tasks(&fixture.state).await;
    Ok((fixture, witness))
}

/// Wait for every detached task that the fixture started, and for every
/// task that those tasks start.
///
/// The S4 pass in [`mark_leaver_removed`] starts a detached head ask to
/// the witness. That ask calls `request_treekem_catchup_page`, as the
/// startup sends do. The ask records a helper call only if its first
/// poll reads `catchup_page_force_ok` as set. That read happens once,
/// after the helper's test-seam park (a no-op unless a test arms the
/// seam). When that first poll comes after the test sets the
/// flag, the startup send-bound tests see one helper call more than the
/// startup sends (#1671; CI jobs 123010651244 and 122529831168). One
/// take of the registry is not enough: a task that one round joins can
/// start a successor, and a later round must join that successor also.
/// Every round runs while the flag is still clear, so every ask the
/// fixture owns reads the flag as clear. The tests then count only their
/// own sends.
async fn join_fixture_detached_tasks(state: &AppState) {
    for _ in 0..8 {
        let tasks = std::mem::take(
            state
                .detached_tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut()
                .expect("detached admission is open in the fixture"),
        );
        if tasks.is_empty() {
            return;
        }
        for task in tasks {
            tokio::time::timeout(std::time::Duration::from_secs(30), task)
                .await
                .expect("a fixture detached task finishes")
                .expect("a fixture detached task does not panic");
        }
    }
    panic!("the fixture's detached tasks did not settle within eight join rounds");
}

/// A task that [`join_fixture_detached_tasks`] waits for can start
/// another task that also calls the catch-up helper. The join must wait
/// for that successor also. When it does not, the successor can run its
/// first poll after the test sets `catchup_page_force_ok`, and the
/// send-bound tests count one helper call too many (#1671).
#[tokio::test]
async fn the_fixture_join_waits_for_successor_tasks() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let ask_owner = Arc::clone(&state);
    assert!(
        state.spawn_detached(async move {
            let helper_state = Arc::clone(&ask_owner);
            ask_owner.spawn_detached(async move {
                let _ = request_treekem_catchup_page(
                    &helper_state,
                    "successor-ask-group",
                    &x0x::identity::AgentId([0x41; 32]),
                )
                .await;
            });
        }),
        "detached admission is open in the fixture"
    );
    join_fixture_detached_tasks(&state).await;
    state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let recorded = state
        .named_group_test_recorders
        .catchup_responses
        .lock()
        .expect("catch-up recorder")
        .len();
    assert_eq!(
        recorded, 0,
        "the successor ask must complete before the flag is set"
    );
    Ok(())
}

/// Startup must not seal on a timer, an empty page, or a hash that is not
/// the local saved head. The matching head is the signal that permits the seal.
#[tokio::test]
async fn startup_seals_only_after_the_peer_reports_the_saved_head() -> Result<()> {
    // A distinct id: the catch-up gate is process-wide, and the other
    // tests in this module share "cd" * 16.
    let (fixture, witness) = startup_with_witness(&"ce".repeat(16)).await?;
    startup_self_leave_rekey(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "startup must not seal before the saved head is verified"
    );
    let head = saved_head(&fixture.state, &fixture.group_id).await;
    for page in [
        catchup_page(&fixture.group_id, false, None),
        catchup_page(
            &fixture.group_id,
            false,
            Some("newer-saved-head".to_string()),
        ),
        key_package_reply(&fixture.group_id, Some(head.clone())),
    ] {
        handle_treekem_catchup_response(
            &fixture.state,
            &witness,
            &clean_sender_machine(),
            true,
            page,
        )
        .await;
        assert_eq!(
            live_epoch(&fixture.state, &fixture.group_id).await,
            fixture.epoch_before,
            "a page without the local saved head must not seal"
        );
    }
    let head = saved_head(&fixture.state, &fixture.group_id).await;
    handle_treekem_catchup_response(
        &fixture.state,
        &witness,
        &clean_sender_machine(),
        true,
        catchup_page(&fixture.group_id, false, Some(head)),
    )
    .await;
    let epoch_after = live_epoch(&fixture.state, &fixture.group_id).await;
    assert!(
        epoch_after > fixture.epoch_before,
        "the matching saved head must let the designated admin seal; \
         before {}, after {epoch_after}",
        fixture.epoch_before
    );
    Ok(())
}

/// With no other active member, no peer can hold a later head. Startup seals
/// without a catch-up response and without a wait.
#[tokio::test]
async fn startup_seals_when_no_other_active_member_can_be_ahead() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    mark_leaver_removed(&fixture).await;
    startup_self_leave_rekey(&fixture.state).await;
    let epoch_after = live_epoch(&fixture.state, &fixture.group_id).await;
    assert!(
        epoch_after > fixture.epoch_before,
        "startup must seal when no other active member remains; before {}, after {epoch_after}",
        fixture.epoch_before
    );
    Ok(())
}

/// A restarted responder with an empty event log still reports its saved
/// head. That newer head must not let the committer seal.
#[tokio::test]
async fn cold_responder_newer_head_does_not_clear_the_startup_gate() -> Result<()> {
    let (responder, requester) = startup_with_witness(&"c1".repeat(16)).await?;
    {
        let mut groups = responder.state.named_groups.write().await;
        let info = groups.get_mut(&responder.group_id).expect("group");
        info.state_hash = "newer-saved-head".to_string();
    }
    handle_treekem_catchup_request(
        &responder.state,
        &requester,
        &clean_sender_machine(),
        true,
        TreeKemCatchupRequest {
            message_type: "treekem_catchup_request".to_string(),
            group_id: responder.group_id.clone(),
            requester_agent_id: hex::encode(requester.as_bytes()),
            from_revision: 0,
            from_treekem_epoch: 0,
            current_state_hash: "older-head".to_string(),
            missing_prev_state_hash: None,
            target_member_id: None,
            limit: 8,
            rejoin_query: None,
        },
    )
    .await;
    let recorded = responder
        .state
        .named_group_test_recorders
        .catchup_responses
        .lock()
        .expect("catch-up recorder")
        .last()
        .cloned()
        .expect("cold responder built a page");
    let page: TreeKemCatchupResponse = serde_json::from_slice(&recorded)?;
    assert!(page.events.is_empty(), "a cold log has no membership page");
    assert!(!page.truncated, "an empty cold log is a terminal page");
    assert_eq!(
        page.responder_state_hash.as_deref(),
        Some("newer-saved-head"),
        "the cold responder must report its saved head"
    );

    let (committer, witness) = startup_with_witness(&"c2".repeat(16)).await?;
    startup_self_leave_rekey(&committer.state).await;
    let mut foreign = page;
    foreign.group_id = committer.group_id.clone();
    handle_treekem_catchup_response(
        &committer.state,
        &witness,
        &clean_sender_machine(),
        true,
        foreign,
    )
    .await;
    assert_eq!(
        live_epoch(&committer.state, &committer.group_id).await,
        committer.epoch_before,
        "a newer saved head must not clear the startup gate"
    );
    Ok(())
}

/// The last other active member can leave before answering. The roster fact
/// retires the obligation under the membership lock, and the epoch advances.
#[tokio::test]
async fn startup_seals_when_the_last_other_member_leaves_during_the_wait() -> Result<()> {
    let (fixture, witness) = startup_with_witness(&"c3".repeat(16)).await?;
    startup_self_leave_rekey(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "the wait must hold while the other member is still active"
    );
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.remove_member(
            &hex::encode(witness.as_bytes()),
            Some(hex::encode(fixture.state.agent.agent_id().as_bytes())),
        );
    }
    schedule_self_leave_rekey_if_idle(&fixture.state, &fixture.group_id).await;
    let epoch_after = live_epoch(&fixture.state, &fixture.group_id).await;
    assert!(
        epoch_after > fixture.epoch_before,
        "the last other member leaving must retire the wait and seal; \
         before {}, after {epoch_after}",
        fixture.epoch_before
    );
    Ok(())
}

/// A Removed row whose leaf is already gone must not arm the startup wait,
/// even when another active member remains.
#[tokio::test]
async fn historical_removed_row_does_not_open_the_startup_wait() -> Result<()> {
    let (fixture, _witness) = startup_with_witness(&"c4".repeat(16)).await?;
    let admin_id = fixture.state.agent.agent_id();
    let group_id_bytes = hex::decode(&fixture.group_id)?;
    let seed = super::super::agent_treekem_seed(fixture.state.agent.as_ref(), &group_id_bytes);
    let solo = x0x::mls::TreeKemMlsGroup::create(group_id_bytes, admin_id, &seed)?;
    fixture.state.treekem_groups.write().await.insert(
        fixture.group_id.clone(),
        Arc::new(tokio::sync::Mutex::new(solo)),
    );
    startup_self_leave_rekey(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        0,
        "a historical Removed row must not send startup catch-up"
    );
    assert_eq!(
        encrypt_status(&fixture.state, &fixture.group_id).await,
        StatusCode::OK,
        "a historical Removed row must not withhold ciphertext"
    );
    Ok(())
}

/// A failed startup send stays pending. Reconnect may retry inside the
/// per-peer bound. When that peer's three sends are spent, the wait ends
/// and the designated admin seals.
#[tokio::test]
async fn failed_startup_send_retries_within_a_bound_and_withholds_ciphertext() -> Result<()> {
    let (fixture, _witness) = startup_with_witness(&"c5".repeat(16)).await?;
    fixture
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(false, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        1
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "a failed send must not seal"
    );
    assert_eq!(
        encrypt_status(&fixture.state, &fixture.group_id).await,
        StatusCode::CONFLICT,
        "new ciphertext must be withheld while the live leaf remains"
    );
    retry_startup_self_leave_catchup(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        2
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "a second failed send must not seal"
    );
    retry_startup_self_leave_catchup(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        3
    );
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "spending the per-peer send bound must end the wait and seal"
    );
    assert_ne!(
        encrypt_status(&fixture.state, &fixture.group_id).await,
        StatusCode::CONFLICT,
        "ciphertext must not stay withheld after the send bound"
    );
    retry_startup_self_leave_catchup(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        3,
        "the send bound must stop further catch-up requests"
    );
    Ok(())
}

/// Four other members each receive a startup ask. The old group-wide cap
/// stopped at three, so the fourth peer was never asked.
#[tokio::test]
async fn startup_asks_a_fourth_peer_and_reasks_a_peer_that_returns() -> Result<()> {
    let (fixture, _witness) = startup_with_witness(&"c7".repeat(16)).await?;
    let admin_hex = hex::encode(fixture.state.agent.agent_id().as_bytes());
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        for byte in [0x11u8, 0x22, 0x33] {
            let peer = x0x::identity::AgentId([byte; 32]);
            info.add_member(
                hex::encode(peer.as_bytes()),
                x0x::groups::GroupRole::Member,
                Some(admin_hex.clone()),
                None,
            );
        }
    }
    fixture
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        4,
        "each of the four peers must be asked"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "the first ask must not seal"
    );
    assert_eq!(
        encrypt_status(&fixture.state, &fixture.group_id).await,
        StatusCode::CONFLICT
    );
    let late = x0x::identity::AgentId([0x44; 32]);
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.add_member(
            hex::encode(late.as_bytes()),
            x0x::groups::GroupRole::Member,
            Some(admin_hex),
            None,
        );
    }
    retry_startup_self_leave_catchup(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        9,
        "the four peers are asked again and the returning peer is asked once"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "a peer that still has a send remaining must keep the wait open"
    );
    Ok(())
}

/// A request that leaves this process is not a completed catch-up. The gate
/// stays open until the saved head comes back.
#[tokio::test]
async fn sent_startup_request_without_a_response_keeps_the_gate() -> Result<()> {
    let (fixture, _witness) = startup_with_witness(&"c6".repeat(16)).await?;
    fixture
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        1
    );
    let recorded = fixture
        .state
        .named_group_test_recorders
        .catchup_responses
        .lock()
        .expect("catch-up recorder")
        .clone();
    assert_eq!(
        recorded.last().map(Vec::as_slice),
        Some(fixture.group_id.as_bytes()),
        "the startup pass must send the catch-up request"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "a lost response must not seal"
    );
    assert_eq!(
        encrypt_status(&fixture.state, &fixture.group_id).await,
        StatusCode::CONFLICT,
        "a lost response must withhold ciphertext"
    );
    Ok(())
}

async fn add_removed_leaf_group(state: &Arc<AppState>, group_id: &str) -> Result<u64> {
    let admin_id = state.agent.agent_id();
    let group_id_bytes = hex::decode(group_id)?;
    let seed = super::super::agent_treekem_seed(state.agent.as_ref(), &group_id_bytes);
    let mut admin_group = x0x::mls::TreeKemMlsGroup::create(group_id_bytes, admin_id, &seed)?;
    let member_kp = x0x::identity::AgentKeypair::generate()?;
    let member_id = member_kp.agent_id();
    let member_hex = hex::encode(member_id.as_bytes());
    let prepared = x0x::mls::TreeKemMlsGroup::prepare_member(member_id, &[9u8; 32])?;
    let kp_bytes = prepared.key_package_bytes().to_vec();
    let added = admin_group.add_member(member_id, &kp_bytes)?;
    let _leaver = x0x::mls::TreeKemMlsGroup::join_from_welcome(prepared, &added.welcome)?;
    let epoch_before = admin_group.epoch();
    let mut info = x0x::groups::GroupInfo::new(
        "leave-rekey".to_string(),
        String::new(),
        admin_id,
        group_id.to_string(),
    );
    info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    info.add_member(
        member_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(hex::encode(admin_id.as_bytes())),
        None,
    );
    info.set_member_treekem_key_package(
        &member_hex,
        base64::engine::general_purpose::STANDARD.encode(&kp_bytes),
    );
    info.remove_member(&member_hex, Some(member_hex.clone()));
    let witness_hex = fixed_admin_hex([0xff; 32], &admin_id, false);
    add_fixed_admin(&mut info, admin_id, witness_hex);
    info.secret_epoch = epoch_before;
    info.security_binding = Some(format!("treekem:epoch={epoch_before}"));
    info.recompute_state_hash();
    state
        .named_groups
        .write()
        .await
        .insert(group_id.to_string(), info);
    state.treekem_groups.write().await.insert(
        group_id.to_string(),
        Arc::new(tokio::sync::Mutex::new(admin_group)),
    );
    Ok(epoch_before)
}

/// Both groups are gated before either send, so a live schedule cannot seal
/// the later group while the earlier group's request is in flight.
#[tokio::test]
async fn startup_gates_every_group_before_either_send() -> Result<()> {
    let (first, witness) = startup_with_witness(&"c8".repeat(16)).await?;
    let second_id = "c9".repeat(16);
    let second_epoch = add_removed_leaf_group(&first.state, &second_id).await?;
    self_leave_startup_hold_for_gate_install(&first.state);
    schedule_self_leave_rekey_if_idle(&first.state, &second_id).await;
    assert_eq!(
        live_epoch(&first.state, &second_id).await,
        second_epoch,
        "a live rekey must not seal before startup installs the gates"
    );
    first
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&first.state).await;
    assert_eq!(
        live_epoch(&first.state, &first.group_id).await,
        first.epoch_before
    );
    assert_eq!(live_epoch(&first.state, &second_id).await, second_epoch);
    assert_eq!(
        self_leave_startup_send_count(&first.state, &first.group_id),
        1
    );
    assert_eq!(self_leave_startup_send_count(&first.state, &second_id), 1);
    let recorded = first
        .state
        .named_group_test_recorders
        .catchup_responses
        .lock()
        .expect("catch-up recorder")
        .clone();
    let sent: Vec<String> = recorded
        .iter()
        .filter_map(|bytes| String::from_utf8(bytes.clone()).ok())
        .filter(|id| id == &first.group_id || id == &second_id)
        .collect();
    assert_eq!(
        sent,
        vec![first.group_id.clone(), second_id.clone()],
        "startup must send in sorted group-key order after both gates exist"
    );
    let head = saved_head(&first.state, &first.group_id).await;
    handle_treekem_catchup_response(
        &first.state,
        &witness,
        &clean_sender_machine(),
        true,
        catchup_page(&first.group_id, false, Some(head)),
    )
    .await;
    assert!(live_epoch(&first.state, &first.group_id).await > first.epoch_before);
    assert_eq!(
        live_epoch(&first.state, &second_id).await,
        second_epoch,
        "clearing one group must not seal the other"
    );
    Ok(())
}

/// A peer who leaves before spending three sends must not block the seal
/// while another survivor remains. The survivor keeps the sends already spent.
#[tokio::test]
async fn departed_startup_peer_stops_blocking_while_a_survivor_remains() -> Result<()> {
    let (fixture, survivor) = startup_with_witness(&"d1".repeat(16)).await?;
    let departed = x0x::identity::AgentId([0x21; 32]);
    let admin_hex = hex::encode(fixture.state.agent.agent_id().as_bytes());
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.add_member(
            hex::encode(departed.as_bytes()),
            x0x::groups::GroupRole::Member,
            Some(admin_hex),
            None,
        );
    }
    fixture
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        2
    );
    let head = saved_head(&fixture.state, &fixture.group_id).await;
    handle_treekem_catchup_response(
        &fixture.state,
        &survivor,
        &clean_sender_machine(),
        true,
        catchup_page(&fixture.group_id, false, Some(head)),
    )
    .await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "the departed peer must still block before the roster drops that row"
    );
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.remove_member(
            &hex::encode(departed.as_bytes()),
            Some(hex::encode(fixture.state.agent.agent_id().as_bytes())),
        );
    }
    for _ in 0..5 {
        retry_startup_self_leave_catchup(&fixture.state).await;
    }
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "a departed peer must not keep the wait open while a survivor remains"
    );
    assert_ne!(
        encrypt_status(&fixture.state, &fixture.group_id).await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        1,
        "the survivor must keep the one send already spent"
    );
    Ok(())
}

/// B's matching head is kept while A's page stream is open. A's later
/// terminal page can then seal without a replay of B.
#[tokio::test]
async fn matching_head_is_kept_while_another_peers_page_is_open() -> Result<()> {
    let (fixture, peer_b) = startup_with_witness(&"d2".repeat(16)).await?;
    let peer_a = x0x::identity::AgentId([0x31; 32]);
    let admin_hex = hex::encode(fixture.state.agent.agent_id().as_bytes());
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.add_member(
            hex::encode(peer_a.as_bytes()),
            x0x::groups::GroupRole::Member,
            Some(admin_hex),
            None,
        );
    }
    fixture
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&fixture.state).await;
    let head = saved_head(&fixture.state, &fixture.group_id).await;
    handle_treekem_catchup_response(
        &fixture.state,
        &peer_a,
        &clean_sender_machine(),
        true,
        catchup_page(&fixture.group_id, true, Some(head.clone())),
    )
    .await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "a truncated page must not seal"
    );
    handle_treekem_catchup_response(
        &fixture.state,
        &peer_b,
        &clean_sender_machine(),
        true,
        catchup_page(&fixture.group_id, false, Some(head.clone())),
    )
    .await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "B's head must not seal while A's page stream is open"
    );
    handle_treekem_catchup_response(
        &fixture.state,
        &peer_a,
        &clean_sender_machine(),
        true,
        catchup_page(&fixture.group_id, false, Some(head)),
    )
    .await;
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "B's saved receipt must let the seal proceed when A's stream closes"
    );
    assert_ne!(
        encrypt_status(&fixture.state, &fixture.group_id).await,
        StatusCode::CONFLICT
    );
    Ok(())
}

/// The shared group-store protector withholds ciphertext while a startup
/// peer still blocks. REST already returns conflict. The ratchet must not move.
#[tokio::test]
async fn startup_hold_refuses_the_group_store_protector() -> Result<()> {
    let (fixture, _witness) = startup_with_witness(&"d3".repeat(16)).await?;
    fixture
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(false, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&fixture.state).await;
    assert_eq!(
        encrypt_status(&fixture.state, &fixture.group_id).await,
        StatusCode::CONFLICT
    );
    let before = {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let guard = group.lock().await;
        guard.to_snapshot_bytes()?
    };
    let info = fixture
        .state
        .named_groups
        .read()
        .await
        .get(&fixture.group_id)
        .expect("group")
        .clone();
    let protector = crate::server::routes::stores::treekem_task_list_protector(
        &fixture.state,
        &fixture.group_id,
        &info,
    )
    .expect("shared TreeKEM protector");
    let signing =
        x0x::kv::AuthorSigning::from_keypair(fixture.state.agent.identity().agent_keypair())
            .expect("signing");
    let sealed = protector
        .seal_record(
            &signing,
            x0x::kv::KvMutationKind::Control,
            &x0x::kv::KvStoreId::new([9; 32]),
            b"withheld-control",
            false,
        )
        .await;
    assert!(
        matches!(
            sealed,
            Err(x0x::kv::KvError::SecureRecord(ref message)) if message.contains("withheld")
        ),
        "the protector must withhold the control record: {sealed:?}"
    );
    let after = {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let guard = group.lock().await;
        guard.to_snapshot_bytes()?
    };
    assert_eq!(
        before, after,
        "a withheld seal must not advance the ratchet the removed member can still read"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before
    );
    Ok(())
}

/// Two overlapping retries at two sends must not make a fourth helper call.
/// The third attempt is reserved before the helper is awaited.
#[tokio::test]
async fn overlapping_startup_retries_cannot_exceed_the_send_bound() -> Result<()> {
    let (fixture, _witness) = startup_with_witness(&"d4".repeat(16)).await?;
    fixture
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&fixture.state).await;
    retry_startup_self_leave_catchup(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        2
    );
    let helper_calls = |state: &AppState, group_id: &str| -> usize {
        state
            .named_group_test_recorders
            .catchup_responses
            .lock()
            .expect("catch-up recorder")
            .iter()
            .filter(|bytes| bytes.as_slice() == group_id.as_bytes())
            .count()
    };
    assert_eq!(helper_calls(&fixture.state, &fixture.group_id), 2);
    let pause = detached_send_test_seam::arm(&format!("treekem-catchup-page:{}", fixture.group_id));
    let state = Arc::clone(&fixture.state);
    let first = tokio::spawn(async move {
        retry_startup_self_leave_catchup(&state).await;
    });
    wait_until(|| pause.reached()).await;
    assert!(
        pause.reached(),
        "the third send must park inside the helper"
    );
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        3,
        "the attempt is reserved before the helper returns"
    );
    assert_eq!(helper_calls(&fixture.state, &fixture.group_id), 2);
    retry_startup_self_leave_catchup(&fixture.state).await;
    assert_eq!(
        helper_calls(&fixture.state, &fixture.group_id),
        2,
        "an overlapping retry must not send once the bound is reserved"
    );
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        3
    );
    drop(pause);
    first.await.expect("first retry");
    assert_eq!(helper_calls(&fixture.state, &fixture.group_id), 3);
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        3
    );
    Ok(())
}

async fn add_roster_peer(state: &AppState, group_id: &str, byte: u8) {
    let admin_hex = hex::encode(state.agent.agent_id().as_bytes());
    let mut groups = state.named_groups.write().await;
    let info = groups.get_mut(group_id).expect("group");
    info.add_member(
        hex::encode(x0x::identity::AgentId([byte; 32]).as_bytes()),
        x0x::groups::GroupRole::Member,
        Some(admin_hex),
        None,
    );
}

/// Wall-clock wait. `tokio::time::sleep` does not advance while the clock is paused.
async fn yield_until(mut ready: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while !ready() && std::time::Instant::now() < deadline {
        tokio::task::yield_now().await;
    }
    ready()
}

/// One new roster peer before each of three timer passes must not freeze the
/// later peers below three asks. After the roster stops changing, the same
/// backoff spends what remains and the designated admin seals.
#[tokio::test]
async fn peers_added_across_backoff_passes_seal_once_every_budget_is_spent() -> Result<()> {
    let (fixture, _witness) = startup_with_witness(&"e1".repeat(16)).await?;
    fixture
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        1,
        "startup asks the first peer once and arms the backoff"
    );
    retry_startup_self_leave_catchup(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        2,
        "the network-join retry spends the first peer's second attempt"
    );
    let armed = std::time::Instant::now();
    while armed.elapsed() < std::time::Duration::from_millis(50) {
        tokio::task::yield_now().await;
    }
    tokio::time::pause();

    add_roster_peer(&fixture.state, &fixture.group_id, 0x41).await;
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    assert!(
        yield_until(|| self_leave_startup_send_count(&fixture.state, &fixture.group_id) >= 4).await,
        "the first timer pass must ask the new peer"
    );
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        4
    );

    add_roster_peer(&fixture.state, &fixture.group_id, 0x42).await;
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    assert!(
        yield_until(|| self_leave_startup_send_count(&fixture.state, &fixture.group_id) >= 6).await,
        "the second timer pass must ask the peer added before it"
    );
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        6
    );

    add_roster_peer(&fixture.state, &fixture.group_id, 0x43).await;
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    assert!(
        yield_until(|| self_leave_startup_send_count(&fixture.state, &fixture.group_id) >= 9).await,
        "three timer passes leave the newest peers short of three asks"
    );
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        9,
        "counts after three passes are A=3, B=3, C=2, D=1"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "remaining attempts must hold the old epoch"
    );
    assert_eq!(
        encrypt_status(&fixture.state, &fixture.group_id).await,
        StatusCode::CONFLICT,
        "REST encrypt stays 409 while a later peer still has an attempt"
    );

    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    assert!(
        yield_until(|| self_leave_startup_send_count(&fixture.state, &fixture.group_id) >= 11)
            .await,
        "a fixed roster must keep the backoff running"
    );
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        11
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "one peer still has an attempt, so the epoch must stay"
    );

    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    let sealed = {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let spent = self_leave_startup_send_count(&fixture.state, &fixture.group_id) == 12;
            let advanced =
                live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before;
            if spent && advanced {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            tokio::task::yield_now().await;
        }
    };
    assert!(
        sealed,
        "the fixed roster must seal once every eligible peer has spent three sends; sends {}, epoch {}",
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        live_epoch(&fixture.state, &fixture.group_id).await
    );
    assert_ne!(
        encrypt_status(&fixture.state, &fixture.group_id).await,
        StatusCode::CONFLICT,
        "ciphertext must not stay withheld after every attempt is spent"
    );
    let epoch_after = live_epoch(&fixture.state, &fixture.group_id).await;
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    let quiet = std::time::Instant::now();
    while quiet.elapsed() < std::time::Duration::from_millis(50) {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        12,
        "a later interval must not ask a peer that has spent three sends"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        epoch_after
    );
    Ok(())
}

fn backoff_owner(state: &AppState) -> u64 {
    state
        .startup_catchup_backoff_owner
        .load(std::sync::atomic::Ordering::SeqCst)
}

async fn arm_startup_pair(group_id: &str) -> Result<LeaveFixture> {
    let (fixture, _witness) = startup_with_witness(group_id).await?;
    fixture
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        1
    );
    retry_startup_self_leave_catchup(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        2
    );
    assert_ne!(
        backoff_owner(&fixture.state),
        0,
        "startup and the join retry must leave this daemon's backoff armed"
    );
    Ok(fixture)
}

async fn yield_for(duration: std::time::Duration) {
    let started = std::time::Instant::now();
    while started.elapsed() < duration {
        tokio::task::yield_now().await;
    }
}

/// Two daemons in one process each keep a backoff. The first daemon's task
/// must not consume the only ownership token. Both seal on the same tick.
#[tokio::test]
async fn two_startup_states_each_run_their_own_backoff() -> Result<()> {
    let first = arm_startup_pair(&"e2".repeat(16)).await?;
    let second = arm_startup_pair(&"e3".repeat(16)).await?;
    assert_ne!(
        backoff_owner(&first.state),
        backoff_owner(&second.state),
        "each daemon must hold its own backoff token"
    );
    yield_for(std::time::Duration::from_millis(50)).await;
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    let sealed = {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let first_sealed = self_leave_startup_send_count(&first.state, &first.group_id) == 3
                && live_epoch(&first.state, &first.group_id).await > first.epoch_before;
            let second_sealed = self_leave_startup_send_count(&second.state, &second.group_id) == 3
                && live_epoch(&second.state, &second.group_id).await > second.epoch_before;
            if first_sealed && second_sealed {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            tokio::task::yield_now().await;
        }
    };
    assert!(
        sealed,
        "both daemons must seal from their own timers; first sends {}, second sends {}",
        self_leave_startup_send_count(&first.state, &first.group_id),
        self_leave_startup_send_count(&second.state, &second.group_id)
    );
    assert_ne!(
        encrypt_status(&first.state, &first.group_id).await,
        StatusCode::CONFLICT
    );
    assert_ne!(
        encrypt_status(&second.state, &second.group_id).await,
        StatusCode::CONFLICT,
        "the second daemon must not stay on REST 409 after the shared tick"
    );
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    yield_for(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        self_leave_startup_send_count(&first.state, &first.group_id),
        3
    );
    assert_eq!(
        self_leave_startup_send_count(&second.state, &second.group_id),
        3
    );
    Ok(())
}

/// Cancelling the backoff releases that daemon's token. A later retry can
/// arm a new task, and that task still spends the attempt that remains.
#[tokio::test]
async fn cancelled_startup_backoff_can_be_scheduled_again() -> Result<()> {
    let (fixture, _witness) = startup_with_witness(&"e4".repeat(16)).await?;
    fixture
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        1
    );
    assert_ne!(backoff_owner(&fixture.state), 0);
    yield_for(std::time::Duration::from_millis(50)).await;
    {
        let mut slot = fixture
            .state
            .startup_catchup_backoff_abort
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        slot.take().expect("the backoff task is armed").abort();
    }
    assert!(
        yield_until(|| backoff_owner(&fixture.state) == 0).await,
        "cancellation must release this daemon's backoff token"
    );
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        1,
        "cancellation must not itself spend another attempt"
    );
    retry_startup_self_leave_catchup(&fixture.state).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        2
    );
    assert_ne!(
        backoff_owner(&fixture.state),
        0,
        "a retry after cancellation must arm a new backoff"
    );
    yield_for(std::time::Duration::from_millis(50)).await;
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    let sealed = {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let spent = self_leave_startup_send_count(&fixture.state, &fixture.group_id) == 3;
            let advanced =
                live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before;
            if spent && advanced {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            tokio::task::yield_now().await;
        }
    };
    assert!(
        sealed,
        "the restarted backoff must spend the last attempt and seal; sends {}, epoch {}",
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        live_epoch(&fixture.state, &fixture.group_id).await
    );
    assert_ne!(
        encrypt_status(&fixture.state, &fixture.group_id).await,
        StatusCode::CONFLICT
    );
    Ok(())
}

/// Production shutdown drains a sleeping startup backoff. After that fence,
/// advancing past the interval does not ask, seal, or arm a successor.
#[tokio::test]
async fn shutdown_drains_sleeping_startup_backoff() -> Result<()> {
    let fixture = arm_startup_pair(&"e6".repeat(16)).await?;
    let sends_before = self_leave_startup_send_count(&fixture.state, &fixture.group_id);
    let epoch_before = live_epoch(&fixture.state, &fixture.group_id).await;
    assert_eq!(sends_before, 2);
    assert_eq!(epoch_before, fixture.epoch_before);
    assert_ne!(backoff_owner(&fixture.state), 0);
    yield_for(std::time::Duration::from_millis(50)).await;
    let started = std::time::Instant::now();
    crate::server::drain_server_tasks(&fixture.state, Vec::new()).await;
    assert!(
        started.elapsed() < std::time::Duration::from_millis(1_500),
        "the sleeping backoff must leave on the shutdown signal, before the grace abort; elapsed {:?}",
        started.elapsed()
    );
    assert_eq!(
        backoff_owner(&fixture.state),
        0,
        "shutdown must release this daemon's backoff token"
    );
    assert!(
        fixture.state.detached_admission_closed(),
        "shutdown must close detached admission"
    );
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    yield_for(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        sends_before,
        "advancing past the backoff after shutdown must not ask"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        epoch_before,
        "advancing past the backoff after shutdown must not seal"
    );
    assert_eq!(
        backoff_owner(&fixture.state),
        0,
        "shutdown must not leave a successor backoff"
    );
    Ok(())
}

/// A join-task retry parked inside the durable named-groups write is an
/// admitted seal. Shutdown aborts that caller and still finishes the write.
/// After the fence, the interval does not ask, seal again, or arm a successor.
#[tokio::test]
async fn shutdown_finishes_paused_startup_seal_without_a_successor() -> Result<()> {
    use super::issue1269_shutdown_apply_boundary::{leftover_temp_files, wait_reached};

    let fixture = arm_startup_pair(&"e7".repeat(16)).await?;
    let head_before = saved_head(&fixture.state, &fixture.group_id).await;
    let path = fixture.state.named_groups_path.clone();
    let pause = atomic_write_test_seam::arm(&path);
    let caller_state = Arc::clone(&fixture.state);
    let caller = tokio::spawn(async move {
        retry_startup_self_leave_catchup(&caller_state).await;
    });
    assert!(
        wait_reached(&pause).await,
        "the third retry must park inside the durable named-groups write"
    );
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        3,
        "the send is reserved before the durable write"
    );
    assert_eq!(
        saved_head(&fixture.state, &fixture.group_id).await,
        head_before,
        "the new head must not be installed while the write is parked"
    );

    let drain_state = Arc::clone(&fixture.state);
    let drain = tokio::spawn(async move {
        crate::server::drain_server_tasks(&drain_state, vec![caller]).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    assert!(
        !drain.is_finished(),
        "the drain must wait for the admitted seal past the abort grace"
    );
    pause.release();
    tokio::time::timeout(std::time::Duration::from_secs(15), drain)
        .await
        .expect("the drain must finish the admitted seal")?;
    let head_after = saved_head(&fixture.state, &fixture.group_id).await;
    assert_ne!(
        head_after, head_before,
        "the admitted seal must install the new head"
    );
    assert!(
        std::fs::read_to_string(&path).is_ok_and(|json| json.contains(&head_after)),
        "the admitted seal must rename the durable named-groups file"
    );
    assert!(
        leftover_temp_files(&path).is_empty(),
        "the admitted seal must not leave a temp file"
    );
    let epoch_after = live_epoch(&fixture.state, &fixture.group_id).await;
    assert!(
        epoch_after > fixture.epoch_before,
        "the admitted seal must advance the epoch"
    );
    let sends_after = self_leave_startup_send_count(&fixture.state, &fixture.group_id);
    assert_eq!(sends_after, 3);
    assert_eq!(backoff_owner(&fixture.state), 0);
    assert!(fixture.state.detached_admission_closed());
    assert!(
        fixture
            .state
            .shielded_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_none(),
        "shutdown must close shielded admission"
    );

    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    yield_for(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        self_leave_startup_send_count(&fixture.state, &fixture.group_id),
        sends_after,
        "advancing past the backoff after shutdown must not ask"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        epoch_after,
        "advancing past the backoff after shutdown must not seal again"
    );
    assert_eq!(
        saved_head(&fixture.state, &fixture.group_id).await,
        head_after
    );
    assert_eq!(
        backoff_owner(&fixture.state),
        0,
        "shutdown must not leave a successor backoff"
    );
    Ok(())
}

/// Designated admin A and ordinary member B share one roster and one group
/// id, with distinct identities and storage. B's terminal page for a later
/// admin-signed head must not clear A's hold on the earlier head.
#[tokio::test]
async fn other_daemon_matching_head_does_not_clear_this_startup_hold() -> Result<()> {
    let admin = two_member_treekem_group_with_id("e5".repeat(16)).await?;
    let (member_state, _member_dir) = secure_endpoint_test_state().await?;
    let member_id = member_state.agent.agent_id();
    let witness = x0x::identity::AgentId([0xff; 32]);
    mark_leaver_removed(&admin).await;
    {
        let mut groups = admin.state.named_groups.write().await;
        let info = groups.get_mut(&admin.group_id).expect("group");
        let admin_hex = hex::encode(admin.state.agent.agent_id().as_bytes());
        info.add_member(
            hex::encode(member_id.as_bytes()),
            x0x::groups::GroupRole::Member,
            Some(admin_hex),
            None,
        );
        let witness_hex = fixed_admin_hex([0xff; 32], &admin.state.agent.agent_id(), false);
        add_fixed_admin(info, admin.state.agent.agent_id(), witness_hex);
        info.seal_commit(
            admin.state.agent.identity().agent_keypair(),
            now_millis_u64(),
        )?;
    }
    let h1_info = {
        let groups = admin.state.named_groups.read().await;
        groups.get(&admin.group_id).expect("group").clone()
    };
    let h1 = h1_info.state_hash.clone();
    member_state
        .named_groups
        .write()
        .await
        .insert(admin.group_id.clone(), h1_info.clone());
    let mut advanced = h1_info;
    advanced.description = "later-admin-head".to_string();
    let commit = advanced.seal_commit(
        admin.state.agent.identity().agent_keypair(),
        now_millis_u64(),
    )?;
    let h2 = commit.state_hash.clone();
    assert_ne!(h1, h2, "the admin-signed description must move the head");
    let applied = apply_named_group_metadata_event(
        &member_state,
        NamedGroupMetadataEvent::GroupMetadataUpdated {
            group_id: admin.group_id.clone(),
            revision: advanced.roster_revision,
            actor: hex::encode(admin.state.agent.agent_id().as_bytes()),
            name: None,
            description: Some("later-admin-head".to_string()),
            commit: Some(commit),
        },
        admin.state.agent.agent_id(),
        true,
        None,
    )
    .await;
    assert!(
        applied.accepted,
        "admin-signed H2 must apply on the ordinary member: {applied:?}"
    );
    assert_eq!(saved_head(&admin.state, &admin.group_id).await, h1);
    assert_eq!(saved_head(&member_state, &admin.group_id).await, h2);

    admin
        .state
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    startup_self_leave_rekey(&admin.state).await;
    assert_eq!(
        self_leave_startup_send_count(&admin.state, &admin.group_id),
        2,
        "startup asks the ordinary member and the witness once each"
    );
    assert_eq!(
        live_epoch(&admin.state, &admin.group_id).await,
        admin.epoch_before
    );
    assert_eq!(
        encrypt_status(&admin.state, &admin.group_id).await,
        StatusCode::CONFLICT
    );

    handle_treekem_catchup_response(
        &admin.state,
        &member_id,
        &clean_sender_machine(),
        true,
        catchup_page(&admin.group_id, false, Some(h1.clone())),
    )
    .await;
    assert_eq!(
        live_epoch(&admin.state, &admin.group_id).await,
        admin.epoch_before,
        "the member's matching head leaves the witness unsatisfied"
    );
    assert_eq!(
        encrypt_status(&admin.state, &admin.group_id).await,
        StatusCode::CONFLICT
    );

    let witness_page = catchup_page(&admin.group_id, false, Some(h2.clone()));
    handle_treekem_catchup_response(
        &admin.state,
        &witness,
        &clean_sender_machine(),
        true,
        witness_page.clone(),
    )
    .await;
    assert_eq!(
        saved_head(&admin.state, &admin.group_id).await,
        h1,
        "a later head delivered to the admin must not replace H1"
    );
    assert_eq!(
        live_epoch(&admin.state, &admin.group_id).await,
        admin.epoch_before,
        "the admin must refuse the witness page for H2"
    );
    assert_eq!(
        self_leave_startup_send_count(&admin.state, &admin.group_id),
        2
    );
    assert_eq!(
        encrypt_status(&admin.state, &admin.group_id).await,
        StatusCode::CONFLICT
    );

    handle_treekem_catchup_response(
        &member_state,
        &witness,
        &clean_sender_machine(),
        true,
        witness_page,
    )
    .await;
    assert_eq!(saved_head(&member_state, &admin.group_id).await, h2);
    assert_eq!(
        saved_head(&admin.state, &admin.group_id).await,
        h1,
        "the member's receipt must not change the admin's saved head"
    );
    assert_eq!(
        self_leave_startup_send_count(&admin.state, &admin.group_id),
        2,
        "the member's terminal H2 receipt must not spend or clear the admin's sends"
    );
    assert_eq!(
        live_epoch(&admin.state, &admin.group_id).await,
        admin.epoch_before,
        "the member's terminal H2 receipt must not let the admin rekey"
    );
    assert_eq!(
        encrypt_status(&admin.state, &admin.group_id).await,
        StatusCode::CONFLICT,
        "the member's terminal H2 receipt must leave the admin on HTTP 409"
    );

    schedule_self_leave_rekey_if_idle(&admin.state, &admin.group_id).await;
    retry_startup_self_leave_catchup(&admin.state).await;
    assert_eq!(
        live_epoch(&admin.state, &admin.group_id).await,
        admin.epoch_before,
        "a later retry must not seal while the admin's H1 hold remains"
    );
    assert_eq!(
        encrypt_status(&admin.state, &admin.group_id).await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        self_leave_startup_send_count(&admin.state, &admin.group_id),
        3,
        "the witness still blocks, so the retry asks that peer once more"
    );
    Ok(())
}

/// A second self-leave rekey of the same leaver, chained from `parent`.
/// An update on a restored pre-seal tree makes the TreeKEM commit differ
/// from the sealed rekey. The signed roster binding names those bytes.
async fn deliver_conflicting_self_leave_rekey(
    fixture: &LeaveFixture,
    parent: &x0x::groups::GroupInfo,
    pre_seal_snapshot: &[u8],
    actor_hex: &str,
) -> Result<bool> {
    let leaver_hex = hex::encode(fixture.member_id.as_bytes());
    let kp_b64 = parent
        .members_v2
        .get(&leaver_hex)
        .and_then(current_member_treekem_key_package)
        .expect("the parent roster still holds the leaver KeyPackage");
    let kp_bytes = base64::engine::general_purpose::STANDARD.decode(kp_b64)?;
    let group_id_bytes = hex::decode(&fixture.group_id)?;
    let seed = super::super::agent_treekem_seed(fixture.state.agent.as_ref(), &group_id_bytes);
    let mut fork_tree = x0x::mls::TreeKemMlsGroup::restore(
        pre_seal_snapshot,
        fixture.state.agent.agent_id(),
        &seed,
    )?;
    fork_tree.update()?;
    let treekem_commit = fork_tree.remove_member_verified(fixture.member_id, &kp_bytes)?;
    let treekem_epoch = fork_tree.epoch();
    let mut sibling = parent.clone();
    sibling.roster_revision = sibling.roster_revision.saturating_add(1);
    let revision = sibling.roster_revision;
    sibling.remove_member(&leaver_hex, Some(actor_hex.to_string()));
    sibling.secret_epoch = treekem_epoch;
    sibling.security_binding = Some(treekem_commit_binding(treekem_epoch, &treekem_commit));
    let commit = sibling.seal_commit(
        fixture.state.agent.identity().agent_keypair(),
        now_millis_u64(),
    )?;
    let event = NamedGroupMetadataEvent::MemberRemoved {
        target_key_package_b64: None,
        group_id: fixture.group_id.clone(),
        revision,
        actor: actor_hex.to_string(),
        agent_id: leaver_hex,
        treekem_commit_b64: Some(base64::engine::general_purpose::STANDARD.encode(&treekem_commit)),
        treekem_epoch: Some(treekem_epoch),
        secret_epoch: None,
        commit: Some(commit),
    };
    let applied = apply_named_group_metadata_event(
        &fixture.state,
        event,
        fixture.state.agent.agent_id(),
        true,
        None,
    )
    .await;
    Ok(applied.accepted)
}

/// A conflicting self-leave rekey arrives on the metadata receive path.
/// The existing clear lifts the local marker and re-arms the evidence gate.
/// The next conflicting rekey quarantines the group again. The sealed
/// epoch stays.
#[tokio::test]
async fn receive_path_conflict_quarantines_again_after_the_local_clear() -> Result<()> {
    let fixture = two_member_treekem_group_with_id("cf".repeat(16)).await?;
    let admin_id = fixture.state.agent.agent_id();
    let admin_hex = hex::encode(admin_id.as_bytes());
    let lower_hex = {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        add_lower_admin(info, admin_id)
    };

    let event = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, event, fixture.member_id, true, None)
            .await;
    assert!(
        applied.accepted,
        "roster self-leave must apply before the fork: {applied:?}"
    );
    s4_worker(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "the higher admin must not seal the rekey"
    );
    let parent = {
        let groups = fixture.state.named_groups.read().await;
        groups.get(&fixture.group_id).cloned().expect("group")
    };
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        info.remove_member(&lower_hex, Some(lower_hex.clone()));
    }
    let pre_seal_snapshot = {
        let group = live_treekem_group(&fixture.state, &fixture.group_id).await;
        let guard = group.lock().await;
        guard.to_snapshot_bytes()?
    };
    s4_open(&fixture.state).await;
    startup_self_leave_rekey(&fixture.state).await;
    let sealed_epoch = live_epoch(&fixture.state, &fixture.group_id).await;
    assert!(
        sealed_epoch > fixture.epoch_before,
        "startup must seal once no other active member remains; before {}, after {sealed_epoch}",
        fixture.epoch_before
    );

    let accepted =
        deliver_conflicting_self_leave_rekey(&fixture, &parent, &pre_seal_snapshot, &admin_hex)
            .await?;
    assert!(
        !accepted,
        "the receive path must not adopt the conflicting self-leave rekey"
    );
    let quarantined = {
        let groups = fixture.state.named_groups.read().await;
        groups.get(&fixture.group_id).cloned().expect("group")
    };
    let marker = quarantined
        .fork_quarantine
        .as_ref()
        .expect("the receive-path conflict must set the existing fork quarantine");
    assert!(
        marker.no_anchor,
        "an ordinary TreeKEM group has no owner axis"
    );
    assert_eq!(marker.committed_by, admin_hex);
    assert!(
        reject_fork_quarantined(&fixture.state, &fixture.group_id, &quarantined).is_some(),
        "a quarantined group must be refused"
    );

    let session = clear_group_quarantine(
        State(Arc::clone(&fixture.state)),
        Extension(crate::server::rider_auth::ActorContext::Owner { durable: false }),
        Path(fixture.group_id.clone()),
        Json(ClearQuarantineRequest {
            force: true,
            reason: "a session token must not clear".to_string(),
        }),
    )
    .await
    .into_response();
    assert_eq!(
        session.status(),
        StatusCode::FORBIDDEN,
        "a session token must not clear fork quarantine"
    );
    {
        let groups = fixture.state.named_groups.read().await;
        assert!(
            groups
                .get(&fixture.group_id)
                .expect("group")
                .is_fork_quarantined(),
            "a refused session clear must leave the marker"
        );
    }

    let response = clear_group_quarantine(
        State(Arc::clone(&fixture.state)),
        Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(fixture.group_id.clone()),
        Json(ClearQuarantineRequest {
            force: true,
            reason: "operator verified the canonical head before this local clear".to_string(),
        }),
    )
    .await
    .into_response();
    let (status, body) = response_json(response).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "the durable force clear must lift the local marker: {body}"
    );
    let cleared = {
        let groups = fixture.state.named_groups.read().await;
        groups.get(&fixture.group_id).cloned().expect("group")
    };
    assert!(
        !cleared.is_fork_quarantined(),
        "the clear must remove the marker"
    );
    assert!(
        reject_fork_quarantined(&fixture.state, &fixture.group_id, &cleared).is_none(),
        "the local refusal must lift"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        sealed_epoch,
        "the clear must leave the sealed epoch in place"
    );

    let accepted_again =
        deliver_conflicting_self_leave_rekey(&fixture, &parent, &pre_seal_snapshot, &admin_hex)
            .await?;
    assert!(
        !accepted_again,
        "the later self-leave rekey must not replace the head"
    );
    let again = {
        let groups = fixture.state.named_groups.read().await;
        groups.get(&fixture.group_id).cloned().expect("group")
    };
    assert!(
        again.is_fork_quarantined(),
        "the clear re-arms the evidence gate, so the next conflict quarantines again"
    );
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        sealed_epoch,
        "the later conflict must also leave the sealed epoch in place"
    );
    Ok(())
}

/// #1427: a member that missed a removal commit, and sees no later
/// membership event, asks for catch-up when it gets a later-epoch
/// ciphertext. The page that a peer serves brings it to the new epoch.
#[tokio::test]
async fn epoch_ahead_ciphertext_requests_catchup_and_converges() -> Result<()> {
    let cast = catchup_relay_fixture().await?;
    let admin = &cast.fixture.state;
    let victim = &cast.victim_state;
    let group_id = &cast.fixture.group_id;
    let admin_id = admin.agent.agent_id();
    let victim_id = victim.agent.agent_id();
    let member_hex = hex::encode(cast.fixture.member_id.as_bytes());
    admin
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let removed = remove_named_group_member(
        State(Arc::clone(admin)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path((group_id.clone(), member_hex)),
    )
    .await
    .into_response();
    assert_eq!(
        removed.status(),
        StatusCode::OK,
        "the admin remove must seal"
    );
    let admin_epoch = live_epoch(admin, group_id).await;
    assert!(
        admin_epoch > cast.epoch_before,
        "the removal advances the epoch"
    );
    // The victim was offline: it never got the removal.
    assert_eq!(live_epoch(victim, group_id).await, cast.epoch_before);

    victim
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let ahead = encrypt(admin, group_id, b"after-removal").await?;
    let (status, _) = treekem_group_decrypt(
        victim,
        group_id,
        None,
        &base64::engine::general_purpose::STANDARD.encode(&ahead),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "the old epoch cannot read");
    let asked = || {
        victim
            .named_group_test_recorders
            .catchup_responses
            .lock()
            .expect("catch-up recorder")
            .iter()
            .any(|recorded| recorded == group_id.as_bytes())
    };
    wait_until(asked).await;
    assert!(
        asked(),
        "a later-epoch ciphertext must start a TreeKEM catch-up request"
    );

    // The peer serves the request the victim sent; the victim applies it.
    let request = {
        let groups = victim.named_groups.read().await;
        let info = groups.get(group_id).expect("group on the victim");
        TreeKemCatchupRequest {
            message_type: "treekem_catchup_request".to_string(),
            group_id: group_id.clone(),
            requester_agent_id: hex::encode(victim_id.as_bytes()),
            from_revision: info.state_revision,
            from_treekem_epoch: info.secret_epoch,
            current_state_hash: info.state_hash.clone(),
            missing_prev_state_hash: None,
            target_member_id: None,
            limit: TREEKEM_CATCHUP_RESPONSE_EVENT_CAP,
            rejoin_query: None,
        }
    };
    handle_treekem_catchup_request(admin, &victim_id, &clean_sender_machine(), true, request).await;
    let served = admin
        .named_group_test_recorders
        .catchup_responses
        .lock()
        .expect("catch-up recorder")
        .last()
        .cloned()
        .expect("the peer serves a catch-up page");
    let page: TreeKemCatchupResponse = serde_json::from_slice(&served)?;
    assert!(
        !page.events.is_empty(),
        "the page carries the missed removal"
    );
    handle_treekem_catchup_response(victim, &admin_id, &clean_sender_machine(), true, page).await;
    assert_eq!(
        live_epoch(victim, group_id).await,
        admin_epoch,
        "the returning member reaches the new epoch"
    );
    let next = encrypt(admin, group_id, b"caught-up").await?;
    let (status, body) = treekem_group_decrypt(
        victim,
        group_id,
        None,
        &base64::engine::general_purpose::STANDARD.encode(&next),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "decrypt after catch-up: {body:?}");
    cast.shutdown().await;
    Ok(())
}

/// #1427: a group-store record from a later epoch starts the same catch-up
/// request. A record from an older epoch does not.
#[tokio::test]
async fn epoch_ahead_store_record_requests_catchup() -> Result<()> {
    let cast = catchup_relay_fixture().await?;
    let victim = &cast.victim_state;
    let group_id = &cast.fixture.group_id;
    victim
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let info = victim
        .named_groups
        .read()
        .await
        .get(group_id)
        .expect("group on the victim")
        .clone();
    let protector =
        crate::server::routes::stores::treekem_task_list_protector(victim, group_id, &info)
            .expect("shared TreeKEM protector");
    let store_id = x0x::kv::KvStoreId::new([7; 32]);
    let record = |epoch: u64| x0x::kv::TreeKemKvStoreRecordV1 {
        version: 1,
        group_id: info.stable_group_id().as_bytes().to_vec(),
        store_id: *store_id.as_bytes(),
        epoch,
        reader_only: false,
        ciphertext: Vec::new(),
    };
    let asked = || {
        victim
            .named_group_test_recorders
            .catchup_responses
            .lock()
            .expect("catch-up recorder")
            .len()
    };

    let stale = protector
        .open_record(&store_id, &record(cast.epoch_before - 1))
        .await;
    assert!(stale.is_err(), "an older-epoch record must not open");
    // The older-epoch arm spawns nothing, so this reads a settled count.
    assert_eq!(
        asked(),
        0,
        "an older-epoch record must not request catch-up"
    );

    let ahead = protector
        .open_record(&store_id, &record(cast.epoch_before + 1))
        .await;
    assert!(ahead.is_err(), "a later-epoch record cannot open yet");
    wait_until(|| asked() > 0).await;
    assert!(
        asked() > 0,
        "a later-epoch store record must start a TreeKEM catch-up request"
    );
    cast.shutdown().await;
    Ok(())
}

/// #1427 (W3-H determinism red): the catch-up throttle window runs on the
/// runtime clock. On the wall clock, a paused runtime never let a peer out
/// of its window: a recovery that asked the signer before it knew the
/// signer's identity never asked it again.
#[tokio::test(start_paused = true)]
async fn epoch_ahead_catchup_window_runs_on_the_runtime_clock() {
    let peer = AgentId([7; 32]);
    let asked = tokio::time::Instant::now();
    assert!(
        epoch_ahead_catchup_peers(vec![peer], |_| Some(asked)).is_empty(),
        "a peer asked now is inside its window"
    );
    tokio::time::advance(TREEKEM_CATCHUP_THROTTLE).await;
    assert_eq!(
        epoch_ahead_catchup_peers(vec![peer], |_| Some(asked)),
        vec![peer],
        "the window ends one throttle period later on the runtime clock"
    );
}

/// #1427: one epoch-ahead observation asks at most three peers. The next
/// observation asks the peers not yet asked, so a reachable fourth peer
/// (for example the removal's signer) is tried after three silent ones.
#[test]
fn epoch_ahead_catchup_rotates_past_unanswered_peers() {
    let peers: Vec<AgentId> = (1..=5u8).map(|byte| AgentId([byte; 32])).collect();
    let mut asked: Vec<(AgentId, tokio::time::Instant)> = Vec::new();
    let last = |asked: &[(AgentId, tokio::time::Instant)], peer: &AgentId| {
        asked
            .iter()
            .find(|(seen, _)| seen == peer)
            .map(|(_, at)| *at)
    };

    let first = epoch_ahead_catchup_peers(peers.clone(), |peer| last(&asked, peer));
    assert_eq!(
        first,
        peers[..3],
        "the first observation keeps preference order"
    );
    let now = tokio::time::Instant::now();
    asked.extend(first.iter().map(|peer| (*peer, now)));

    let second = epoch_ahead_catchup_peers(peers.clone(), |peer| last(&asked, peer));
    assert_eq!(
        second,
        peers[3..],
        "the next observation asks the peers outside the first three"
    );
    asked.extend(second.iter().map(|peer| (*peer, now)));
    assert!(
        epoch_ahead_catchup_peers(peers.clone(), |peer| last(&asked, peer)).is_empty(),
        "every peer is inside the throttle window"
    );

    // After the window, the least recently asked go first.
    let older = now
        .checked_sub(TREEKEM_CATCHUP_THROTTLE * 3)
        .expect("monotonic clock past three windows");
    let old = now
        .checked_sub(TREEKEM_CATCHUP_THROTTLE * 2)
        .expect("monotonic clock past two windows");
    let asked: Vec<(AgentId, tokio::time::Instant)> = peers
        .iter()
        .enumerate()
        .map(|(index, peer)| (*peer, if index < 2 { old } else { older }))
        .collect();
    assert_eq!(
        epoch_ahead_catchup_peers(peers.clone(), |peer| last(&asked, peer)),
        peers[2..],
        "the least recently asked peers are asked first"
    );
}

/// #1427 (Codex RC2): one later-epoch record, then silence. The three
/// members asked first never answer and the signer ranks fourth. The
/// single observation must still go on to the signer, with no further
/// traffic to start a new request.
#[tokio::test]
async fn single_epoch_ahead_observation_reaches_the_fourth_ranked_signer() -> Result<()> {
    let cast = catchup_relay_fixture().await?;
    let victim = &cast.victim_state;
    let group_id = &cast.fixture.group_id;
    let signer = cast.fixture.state.agent.agent_id();
    let signer_hex = hex::encode(signer.as_bytes());
    // Admins rank first by agent id, so these three rank before the signer.
    let silent: Vec<AgentId> = (1..=3u8)
        .map(|last| {
            let mut id = [0u8; 32];
            id[31] = last;
            AgentId(id)
        })
        .collect();
    {
        let mut groups = victim.named_groups.write().await;
        let info = groups.get_mut(group_id).expect("group on the victim");
        for peer in &silent {
            info.add_member(
                hex::encode(peer.as_bytes()),
                x0x::groups::GroupRole::Admin,
                Some(signer_hex.clone()),
                None,
            );
        }
    }
    victim
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    tokio::time::pause();

    spawn_treekem_epoch_ahead_catchup(victim, group_id, cast.epoch_before + 1);

    let asked = |peer: &AgentId| {
        let prefix = format!("{group_id}:{}:", hex::encode(peer.as_bytes()));
        let throttle = victim.treekem_catchup_throttle.try_read();
        throttle.is_ok_and(|throttle| throttle.keys().any(|key| key.starts_with(&prefix)))
    };
    wait_until(|| asked(&signer)).await;
    for peer in &silent {
        assert!(asked(peer), "the first round asks the three silent admins");
    }
    assert!(
        asked(&signer),
        "one observation must go on to the fourth-ranked signer"
    );
    assert!(
        asked(&cast.fixture.member_id) && asked(&cast.member_b),
        "the later round asks the remaining members too"
    );
    cast.shutdown().await;
    Ok(())
}

/// #1427 (Codex RC3): a recovery for epoch e+1 asks every member. An
/// e+2 record then arrives, with every member inside the throttle
/// window. A delayed, terminal page that serves only e+1 then arrives.
/// The e+2 observation must not be lost: the recovery must ask again from
/// e+1.
#[tokio::test]
async fn newer_epoch_observation_survives_a_late_older_epoch_page() -> Result<()> {
    let cast = catchup_relay_fixture().await?;
    let admin = &cast.fixture.state;
    let victim = &cast.victim_state;
    let group_id = &cast.fixture.group_id;
    let admin_id = admin.agent.agent_id();
    let victim_id = victim.agent.agent_id();
    admin
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let remove = |member: AgentId| {
        remove_named_group_member(
            State(Arc::clone(admin)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Path((group_id.clone(), hex::encode(member.as_bytes()))),
        )
    };
    let removed = remove(cast.fixture.member_id).await.into_response();
    assert_eq!(removed.status(), StatusCode::OK, "the first remove seals");
    let first_epoch = live_epoch(admin, group_id).await;

    // The page a peer at the first epoch serves; it arrives late.
    let request = {
        let groups = victim.named_groups.read().await;
        let info = groups.get(group_id).expect("group on the victim");
        TreeKemCatchupRequest {
            message_type: "treekem_catchup_request".to_string(),
            group_id: group_id.clone(),
            requester_agent_id: hex::encode(victim_id.as_bytes()),
            from_revision: info.state_revision,
            from_treekem_epoch: info.secret_epoch,
            current_state_hash: info.state_hash.clone(),
            missing_prev_state_hash: None,
            target_member_id: None,
            limit: TREEKEM_CATCHUP_RESPONSE_EVENT_CAP,
            rejoin_query: None,
        }
    };
    handle_treekem_catchup_request(admin, &victim_id, &clean_sender_machine(), true, request).await;
    let served = admin
        .named_group_test_recorders
        .catchup_responses
        .lock()
        .expect("catch-up recorder")
        .last()
        .cloned()
        .expect("the peer serves a catch-up page");
    let late_page: TreeKemCatchupResponse = serde_json::from_slice(&served)?;

    let removed = remove(cast.member_b).await.into_response();
    assert_eq!(removed.status(), StatusCode::OK, "the second remove seals");
    let second_epoch = live_epoch(admin, group_id).await;
    assert!(second_epoch > first_epoch && first_epoch > cast.epoch_before);

    victim
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let sent = || {
        victim
            .named_group_test_recorders
            .catchup_responses
            .lock()
            .expect("catch-up recorder")
            .iter()
            .filter(|recorded| *recorded == group_id.as_bytes())
            .count()
    };
    spawn_treekem_epoch_ahead_catchup(victim, group_id, first_epoch);
    wait_until(|| sent() >= 3).await;
    assert_eq!(sent(), 3, "the first round asks all three members");

    spawn_treekem_epoch_ahead_catchup(victim, group_id, second_epoch);
    let target = || {
        victim
            .treekem_epoch_ahead_targets
            .try_lock()
            .ok()
            .and_then(|targets| targets.get(group_id).map(|target| target.epoch))
    };
    wait_until(|| target() == Some(second_epoch)).await;
    assert_eq!(
        target(),
        Some(second_epoch),
        "the running recovery takes the newer epoch"
    );

    handle_treekem_catchup_response(victim, &admin_id, &clean_sender_machine(), true, late_page)
        .await;
    assert_eq!(
        live_epoch(victim, group_id).await,
        first_epoch,
        "the late page brings only the older epoch"
    );
    let before = sent();
    tokio::time::pause();
    wait_until(|| sent() > before).await;
    assert!(
        sent() > before,
        "the recovery must go on asking for the newer epoch"
    );
    cast.shutdown().await;
    Ok(())
}

/// #1427 (Codex RC4): the last round of a recovery asks the signer, which
/// is offline. The signer then comes back and sends one record at the
/// same missed epoch, after that attempt and before the round ends. The
/// observation changes no target epoch, but it must not be lost: the
/// recovery must ask the signer again, with no further traffic.
#[tokio::test]
async fn same_epoch_observation_in_the_last_round_asks_again() -> Result<()> {
    let cast = catchup_relay_fixture().await?;
    let victim = &cast.victim_state;
    let group_id = &cast.fixture.group_id;
    let signer = cast.fixture.state.agent.agent_id();
    let missed = cast.epoch_before + 1;
    victim
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let sent = || {
        victim
            .named_group_test_recorders
            .catchup_responses
            .lock()
            .expect("catch-up recorder")
            .iter()
            .filter(|recorded| *recorded == group_id.as_bytes())
            .count()
    };
    let prefix = format!("{group_id}:{}:", hex::encode(signer.as_bytes()));
    let signer_asked_at = || {
        victim
            .treekem_catchup_throttle
            .try_read()
            .ok()
            .and_then(|throttle| {
                throttle
                    .iter()
                    .filter(|(key, _)| key.starts_with(&prefix))
                    .map(|(_, at)| *at)
                    .max()
            })
    };
    tokio::time::pause();

    spawn_treekem_epoch_ahead_catchup(victim, group_id, missed);
    wait_until(|| sent() >= 3).await;
    assert_eq!(sent(), 3, "the first round asks all three members");

    // Halfway between the rounds before the last one and the last one. The
    // throttle runs on the runtime clock, so each window passes between
    // rounds and each round asks every member again.
    let rounds = TREEKEM_EPOCH_AHEAD_CATCHUP_ROUNDS;
    let windows = u32::try_from(rounds)?;
    tokio::time::sleep(TREEKEM_CATCHUP_THROTTLE * (windows - 2) + TREEKEM_CATCHUP_THROTTLE / 2)
        .await;
    assert_eq!(
        sent(),
        3 * (rounds - 1),
        "each round after a throttle window asks every member again"
    );
    // Hold the throttle so the last round stops after it reads its target.
    let throttle = victim.treekem_catchup_throttle.write().await;
    tokio::time::sleep(TREEKEM_CATCHUP_THROTTLE).await;
    // Hold the targets so the last round stops before it ends.
    let mut targets = victim.treekem_epoch_ahead_targets.lock().await;
    drop(throttle);
    wait_until(|| sent() >= 3 * rounds).await;
    assert_eq!(sent(), 3 * rounds, "the last round asks the offline signer");
    let last_round = signer_asked_at().expect("the last round stamps the signer");

    // The signer is back and sends one record at the same epoch.
    assert!(
        !note_epoch_ahead_observation(&mut targets, group_id, missed),
        "the running recovery takes the observation"
    );
    drop(targets);

    wait_until(|| sent() > 3 * rounds).await;
    assert!(
        sent() > 3 * rounds,
        "a same-epoch observation in the last round must start a new request"
    );
    wait_until(|| signer_asked_at().is_some_and(|at| at > last_round)).await;
    assert!(
        signer_asked_at().is_some_and(|at| at > last_round),
        "the new request asks the signer"
    );
    cast.shutdown().await;
    Ok(())
}

/// #1427 (Codex RC5): eight candidates, three per round. The throttle
/// runs on the runtime clock, so each round asks the three members asked
/// least recently. The signer ranks sixth: the second round asks it, and
/// the penultimate round asks it again while it is offline. The signer
/// then comes back and sends one record at the same missed epoch. The last
/// round asks only other members. The observation must not be lost: the
/// recovery must ask the signer again, with no further traffic.
#[tokio::test]
async fn same_epoch_observation_in_the_penultimate_round_asks_the_holder_again() -> Result<()> {
    let cast = catchup_relay_fixture().await?;
    let victim = &cast.victim_state;
    let group_id = &cast.fixture.group_id;
    let signer = cast.fixture.state.agent.agent_id();
    let signer_hex = hex::encode(signer.as_bytes());
    let missed = cast.epoch_before + 1;
    // Admins rank first by agent id, so these five rank before the signer.
    let silent: Vec<AgentId> = (1..=5u8)
        .map(|last| {
            let mut id = [0u8; 32];
            id[31] = last;
            AgentId(id)
        })
        .collect();
    {
        let mut groups = victim.named_groups.write().await;
        let info = groups.get_mut(group_id).expect("group on the victim");
        for peer in &silent {
            info.add_member(
                hex::encode(peer.as_bytes()),
                x0x::groups::GroupRole::Admin,
                Some(signer_hex.clone()),
                None,
            );
        }
    }
    victim
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let sent = || {
        victim
            .named_group_test_recorders
            .catchup_responses
            .lock()
            .expect("catch-up recorder")
            .iter()
            .filter(|recorded| *recorded == group_id.as_bytes())
            .count()
    };
    let prefix = format!("{group_id}:{}:", hex::encode(signer.as_bytes()));
    let signer_asked_at = || {
        victim
            .treekem_catchup_throttle
            .try_read()
            .ok()
            .and_then(|throttle| {
                throttle
                    .iter()
                    .filter(|(key, _)| key.starts_with(&prefix))
                    .map(|(_, at)| *at)
                    .max()
            })
    };
    tokio::time::pause();

    spawn_treekem_epoch_ahead_catchup(victim, group_id, missed);
    wait_until(|| sent() >= 6).await;
    assert_eq!(
        sent(),
        6,
        "the first two rounds ask six of the eight members"
    );
    let second_round = signer_asked_at().expect("the second round asks the signer");

    // Between the penultimate and the last round.
    let rounds = TREEKEM_EPOCH_AHEAD_CATCHUP_ROUNDS;
    let windows = u32::try_from(rounds)?;
    tokio::time::sleep(TREEKEM_CATCHUP_THROTTLE * (windows - 3) + TREEKEM_CATCHUP_THROTTLE / 2)
        .await;
    assert_eq!(
        sent(),
        3 * (rounds - 1),
        "each round asks the three members asked least recently"
    );
    let penultimate = signer_asked_at().expect("the signer was asked");
    assert!(
        penultimate > second_round,
        "the penultimate round asks the offline signer again"
    );

    // The signer is back and sends one record at the same epoch.
    assert!(
        !note_epoch_ahead_observation(
            &mut *victim.treekem_epoch_ahead_targets.lock().await,
            group_id,
            missed,
        ),
        "the running recovery takes the observation"
    );
    wait_until(|| sent() >= 3 * rounds).await;
    assert_eq!(
        sent(),
        3 * rounds,
        "the last round asks three other members"
    );
    assert_eq!(
        signer_asked_at(),
        Some(penultimate),
        "the last round does not ask the signer"
    );

    wait_until(|| signer_asked_at().is_some_and(|at| at > penultimate)).await;
    assert!(
        signer_asked_at().is_some_and(|at| at > penultimate),
        "the recovery must ask the signer again after its observation"
    );
    cast.shutdown().await;
    Ok(())
}

/// #1427 (Codex RC3): the signer ranks after twenty silent admins, so
/// past six rounds of three. One observation must still reach it.
#[tokio::test]
async fn single_epoch_ahead_observation_asks_every_candidate() -> Result<()> {
    let cast = catchup_relay_fixture().await?;
    let victim = &cast.victim_state;
    let group_id = &cast.fixture.group_id;
    let signer = cast.fixture.state.agent.agent_id();
    let signer_hex = hex::encode(signer.as_bytes());
    let silent: Vec<AgentId> = (1..=20u8)
        .map(|last| {
            let mut id = [0u8; 32];
            id[31] = last;
            AgentId(id)
        })
        .collect();
    {
        let mut groups = victim.named_groups.write().await;
        let info = groups.get_mut(group_id).expect("group on the victim");
        for peer in &silent {
            info.add_member(
                hex::encode(peer.as_bytes()),
                x0x::groups::GroupRole::Admin,
                Some(signer_hex.clone()),
                None,
            );
        }
    }
    victim
        .named_group_test_recorders
        .catchup_page_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    tokio::time::pause();

    spawn_treekem_epoch_ahead_catchup(victim, group_id, cast.epoch_before + 1);

    let asked = |peer: &AgentId| {
        let prefix = format!("{group_id}:{}:", hex::encode(peer.as_bytes()));
        let throttle = victim.treekem_catchup_throttle.try_read();
        throttle.is_ok_and(|throttle| throttle.keys().any(|key| key.starts_with(&prefix)))
    };
    let everyone: Vec<AgentId> = silent
        .iter()
        .copied()
        .chain([signer, cast.fixture.member_id, cast.member_b])
        .collect();
    wait_until(|| everyone.iter().all(&asked)).await;
    assert!(
        asked(&signer),
        "one observation must go on to the signer ranked 21st"
    );
    for peer in &everyone {
        assert!(asked(peer), "every candidate is asked");
    }
    cast.shutdown().await;
    Ok(())
}

fn advertise_registry(state: &AppState, peer: x0x::identity::AgentId, bits: u64) {
    let mut capabilities = x0x::dm::DmCapabilities::v1_gossip_ready(vec![9; 16]);
    capabilities.application_registry = x0x::dm::CapabilityRegistry { version: 1, bits };
    assert!(
        state.agent.capability_store().insert(
            peer,
            x0x::identity::MachineId([4; 32]),
            capabilities,
            x0x::dm_capability::now_unix_ms(),
        ),
        "verified capability advert"
    );
}

/// ADR 0110 §4 (D76): an Active survivor whose current verified advert
/// lacks `crypto_exclusion_v1` holds the crypto-only exclusion. The leaver
/// keeps its leaf, nothing is published, and the commit runs once the
/// survivor's advert sets the bit.
#[tokio::test]
async fn lacking_survivor_advert_holds_the_crypto_only_exclusion() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let survivor = x0x::identity::AgentId([0x77; 32]);
    {
        let mut groups = fixture.state.named_groups.write().await;
        let info = groups.get_mut(&fixture.group_id).expect("group");
        add_active_peer(info, survivor);
    }
    let all = x0x::dm::CapabilityRegistry::current().bits;
    advertise_registry(
        &fixture.state,
        survivor,
        all & !x0x::dm::CapabilityRegistry::CRYPTO_EXCLUSION_V1,
    );
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    s4_worker(&fixture.state).await;
    assert_eq!(
        live_epoch(&fixture.state, &fixture.group_id).await,
        fixture.epoch_before,
        "a lacking survivor holds the exclusion"
    );
    assert!(crypto_exclusion_frame(&fixture.state, &fixture.group_id)
        .await
        .is_none());
    assert!(
        published_removal_commit(&fixture.state).is_none(),
        "the hold never falls back to a repeated MemberRemoved"
    );

    advertise_registry(&fixture.state, survivor, all);
    rekey_outstanding_treekem_self_leaves(&fixture.state).await;
    assert!(
        live_epoch(&fixture.state, &fixture.group_id).await > fixture.epoch_before,
        "the exclusion runs once the survivor upgrades"
    );
    let (_, frame) = crypto_exclusion_frame(&fixture.state, &fixture.group_id)
        .await
        .expect("crypto-only exclusion frame");
    assert_eq!(frame.body.target, *fixture.member_id.as_bytes());
    Ok(())
}

/// ADR 0110 §4: a frame whose outer signature does not verify is refused,
/// and a second copy of an installed frame is a duplicate.
#[tokio::test]
async fn tampered_crypto_exclusion_is_refused() -> Result<()> {
    let fixture = two_member_treekem_group().await?;
    let leave = signed_self_leave(&fixture).await?;
    let applied =
        apply_named_group_metadata_event(&fixture.state, leave, fixture.member_id, true, None)
            .await;
    assert!(applied.accepted, "the leave must apply: {applied:?}");
    s4_worker(&fixture.state).await;
    let (bytes, mut frame) = crypto_exclusion_frame(&fixture.state, &fixture.group_id)
        .await
        .expect("crypto-only exclusion frame");
    let admin = fixture.state.agent.agent_id();
    let ce = &super::super::revocation_eviction::crypto_exclusion::ReceiveOutcome::Duplicate;
    assert_eq!(
        &super::super::revocation_eviction::crypto_exclusion::receive(
            &fixture.state,
            admin,
            &bytes
        )
        .await,
        ce
    );
    if let Some(byte) = frame.signature.first_mut() {
        *byte ^= 0xff;
    }
    let tampered = x0x::groups::crypto_exclusion::encode_frame(&frame)?;
    assert_eq!(
        super::super::revocation_eviction::crypto_exclusion::receive(
            &fixture.state,
            admin,
            &tampered
        )
        .await,
        super::super::revocation_eviction::crypto_exclusion::ReceiveOutcome::Refused(
            x0x::groups::crypto_exclusion::CryptoExclusionRefusal::BadSignature
        )
    );
    Ok(())
}
