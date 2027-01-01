#![cfg(test)]
//! XX-312 M3: the per-group memory of a group this node left goes away, on
//! every leave path, and not before a peer can still need it.
//!
//! Inert: no test joins a network. The sweep takes its clock as an
//! argument, so the ten minutes are simulated.

use super::super::left_group_sweep::{
    begin_group_leave, clear_left_group_caches, sweep_left_groups, LEFT_GROUP_GRACE,
};
use super::*;

const GROUPS_PER_PATH: usize = 100;

/// Parks the armed log insert between its withdrawn check and the insert.
pub(in crate::server) async fn park_before_log_insert(state: &AppState) {
    let armed = state
        .named_group_test_recorders
        .membership_log_insert_pause
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some((reached, resume)) = armed {
        reached.notify_one();
        resume.notified().await;
    }
}

#[derive(Clone, Copy, Debug)]
enum LeavePath {
    Gss,
    TreeKem,
    LocalDrop,
    RemovedSelf,
}

fn local_hex(state: &AppState) -> String {
    hex::encode(state.agent.agent_id().as_bytes())
}

fn minutes(count: u64) -> Duration {
    Duration::from_secs(count * 60)
}

fn clock_now() -> tokio::time::Instant {
    tokio::time::Instant::now()
}

async fn sweep_after(state: &AppState, start: tokio::time::Instant, elapsed: Duration) {
    sweep_left_groups(state, start + elapsed, LEFT_GROUP_GRACE).await;
}

fn public_message(group_id: &str) -> x0x::groups::GroupPublicMessage {
    x0x::groups::GroupPublicMessage {
        group_id: group_id.to_string(),
        state_hash_at_send: "state".into(),
        revision_at_send: 1,
        author_agent_id: "33".repeat(32),
        author_public_key: "key".into(),
        author_user_id: None,
        kind: x0x::groups::GroupPublicMessageKind::Chat,
        body: "body".into(),
        timestamp: 1,
        thread_root: None,
        thread_parent: None,
        mentions: Vec::new(),
        delegation_digest: None,
        rider_provenance: None,
        signature: "signature".into(),
    }
}

/// A signed add of `added` that a catch-up page can serve.
fn cached_add(
    state: &Arc<AppState>,
    info: &x0x::groups::GroupInfo,
    added: &str,
) -> NamedGroupMetadataEvent {
    NamedGroupMetadataEvent::MemberAdded {
        roster_certificates_b64: Vec::new(),
        group_id: info.stable_group_id().to_string(),
        revision: info.roster_revision,
        actor: local_hex(state),
        agent_id: added.to_string(),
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
        commit: Some(sign_metadata_terminality_commit(
            info,
            info,
            state,
            now_millis_u64(),
        )),
        reseat_mandate: None,
    }
}

/// Stores a group the local agent can leave through `path`, with an entry
/// in every map the leave or the sweeper clears.
async fn seat_group(state: &Arc<AppState>, id: &str, path: LeavePath) -> x0x::groups::GroupInfo {
    let (mut info, _, member_hex) = metadata_terminality_test_group(state, id);
    info.policy.confidentiality = x0x::groups::GroupConfidentiality::SignedPublic;
    if let Some(member) = info.members_v2.get_mut(&member_hex) {
        member.role = x0x::groups::GroupRole::Admin;
    }
    if matches!(path, LeavePath::TreeKem | LeavePath::LocalDrop) {
        info.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    }
    if matches!(path, LeavePath::LocalDrop) {
        info.members_v2.remove(&local_hex(state));
    }
    info.recompute_state_hash();
    let stable = info.stable_group_id().to_string();
    let now = clock_now();
    state
        .named_groups
        .write()
        .await
        .insert(id.to_string(), info.clone());

    let add = cached_add(state, &info, &"44".repeat(32));
    remember_treekem_membership_event(state, &add).await;
    state.treekem_pending_events.write().await.insert(
        id.to_string(),
        VecDeque::from([PendingTreeKemMetadataEvent {
            event: add.clone(),
            sender: state.agent.agent_id(),
            queued_at: now.into_std(),
        }]),
    );
    {
        let mut throttle = state.treekem_catchup_throttle.write().await;
        throttle.insert(format!("{id}:{member_hex}:7:3"), now);
        throttle.insert(format!("{id}:member:{member_hex}:{member_hex}"), now);
    }
    state
        .public_messages
        .write()
        .await
        .insert(stable.clone(), vec![public_message(&stable)]);
    state
        .public_message_tasks
        .write()
        .await
        .insert(stable.clone(), tokio::spawn(std::future::pending()));
    drop(group_membership_lock(state, id).await);
    state
        .pending_join_result_processing
        .lock()
        .expect("join-result processing")
        .insert(join_result_key(id, &member_hex), Arc::default());
    let parked = || {
        vec![ParkedRoleUpdate {
            event: add.clone(),
            sender: state.agent.agent_id(),
            parked_at: now.into_std(),
        }]
    };
    state
        .parked_role_updates
        .lock()
        .expect("parked role updates")
        .insert(id.to_string(), parked());
    state
        .parked_gss_removals
        .lock()
        .expect("parked removals")
        .insert(id.to_string(), parked());
    state
        .treekem_catchup_refusals
        .lock()
        .expect("refusals")
        .insert(
            id.to_string(),
            TreeKemCatchupRefusalNote {
                reason: TreeKemCatchupRefusalReason::MachineRevoked,
                peer: [0x22; 32],
                at: now.into_std(),
            },
        );
    state
        .treekem_page_bookkeeping
        .stopped_peers
        .lock()
        .expect("stopped peers")
        .insert(
            id.to_string(),
            HashMap::from([(member_hex, (MachineId([0x22; 32]), now.into_std()))]),
        );
    info
}

async fn leave_through(state: &Arc<AppState>, id: &str, path: LeavePath) -> Result<()> {
    match path {
        LeavePath::Gss | LeavePath::TreeKem => {
            let (status, body) = response_json(
                leave_group(
                    State(Arc::clone(state)),
                    Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
                    Path(id.to_string()),
                )
                .await
                .into_response(),
            )
            .await?;
            assert_eq!(status, StatusCode::OK, "the leave applies: {body}");
        }
        LeavePath::LocalDrop => {
            let (status, body) =
                leave_treekem_group(Arc::clone(state), id.to_string(), local_hex(state)).await;
            assert_eq!(status, StatusCode::OK, "the drop applies: {:?}", body.0);
            assert_eq!(body.0["local_only"], serde_json::json!(true));
        }
        LeavePath::RemovedSelf => {
            let parent = state.named_groups.read().await[id].clone();
            let local = local_hex(state);
            let mut next = parent.clone();
            next.roster_revision = next.roster_revision.saturating_add(1);
            next.remove_member(&local, Some(local.clone()));
            let event = NamedGroupMetadataEvent::MemberRemoved {
                target_key_package_b64: None,
                group_id: parent.stable_group_id().to_string(),
                revision: next.roster_revision,
                actor: local.clone(),
                agent_id: local,
                treekem_commit_b64: None,
                treekem_epoch: None,
                secret_epoch: None,
                commit: Some(sign_metadata_terminality_commit(
                    &parent,
                    &next,
                    state,
                    now_millis_u64(),
                )),
            };
            let applied =
                apply_named_group_metadata_event(state, event, state.agent.agent_id(), true, None)
                    .await;
            assert!(applied.accepted, "the self-removal applies: {applied:?}");
        }
    }
    assert!(!state.named_groups.read().await.contains_key(id));
    Ok(())
}

fn saved_logs(state: &AppState) -> usize {
    std::fs::read_dir(state.data_dir.join("treekem-catchup-log")).map_or(0, Iterator::count)
}

async fn assert_leave_cleared(state: &AppState, why: &str) {
    assert!(
        state.treekem_pending_events.read().await.is_empty(),
        "{why}: pending events"
    );
    assert!(
        state.treekem_catchup_throttle.read().await.is_empty(),
        "{why}: catch-up throttle"
    );
    assert!(
        state.public_messages.read().await.is_empty(),
        "{why}: public messages"
    );
}

async fn assert_all_empty(state: &AppState, why: &str) {
    assert_leave_cleared(state, why).await;
    assert!(
        state.treekem_event_log.read().await.is_empty(),
        "{why}: event log"
    );
    assert_eq!(saved_logs(state), 0, "{why}: saved catch-up logs");
    assert!(
        state.group_membership_locks.read().await.is_empty(),
        "{why}: membership locks"
    );
    assert!(
        state
            .pending_join_result_processing
            .lock()
            .expect("lock")
            .is_empty(),
        "{why}: join-result processing locks"
    );
    assert!(
        state.parked_role_updates.lock().expect("lock").is_empty(),
        "{why}: parked role updates"
    );
    assert!(
        gss_share_hold::group_keys(state).is_empty(),
        "{why}: GSS holds"
    );
    assert!(
        state
            .treekem_catchup_refusals
            .lock()
            .expect("lock")
            .is_empty(),
        "{why}: catch-up refusals"
    );
    assert!(
        treekem_page_bookkeeping_group_ids(state).is_empty(),
        "{why}: page bookkeeping"
    );
}

async fn many_groups_leave_nothing(path: LeavePath) -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let ids: Vec<String> = (0..GROUPS_PER_PATH).map(|n| format!("{n:032x}")).collect();
    for id in &ids {
        seat_group(&state, id, path).await;
    }
    assert_eq!(state.treekem_event_log.read().await.len(), GROUPS_PER_PATH);
    assert_eq!(saved_logs(&state), GROUPS_PER_PATH);
    {
        // The local drop reads the process-global delete fault.
        let _fault_test_lock = match path {
            LeavePath::LocalDrop => Some(fault_test_lock().await),
            LeavePath::Gss | LeavePath::TreeKem | LeavePath::RemovedSelf => None,
        };
        for id in &ids {
            leave_through(&state, id, path).await?;
        }
    }
    let left = clock_now();
    assert_leave_cleared(&state, "right after the leaves").await;
    for minute in 1..=9 {
        sweep_after(&state, left, minutes(minute)).await;
    }
    assert_eq!(
        state.treekem_event_log.read().await.len(),
        GROUPS_PER_PATH,
        "{path:?}: every log is kept during the grace"
    );
    assert_eq!(saved_logs(&state), GROUPS_PER_PATH);
    sweep_after(&state, left, minutes(10)).await;
    sweep_after(&state, left, minutes(11)).await;
    assert_all_empty(&state, &format!("{path:?} after 11 minutes")).await;
    Ok(())
}

#[tokio::test]
async fn xx312_m3_hundred_gss_leaves_leave_nothing_behind() -> Result<()> {
    many_groups_leave_nothing(LeavePath::Gss).await
}

#[tokio::test]
async fn xx312_m3_hundred_treekem_leaves_leave_nothing_behind() -> Result<()> {
    many_groups_leave_nothing(LeavePath::TreeKem).await
}

#[tokio::test]
async fn xx312_m3_hundred_local_drops_leave_nothing_behind() -> Result<()> {
    many_groups_leave_nothing(LeavePath::LocalDrop).await
}

#[tokio::test]
async fn xx312_m3_hundred_self_removals_leave_nothing_behind() -> Result<()> {
    many_groups_leave_nothing(LeavePath::RemovedSelf).await
}

fn non_empty_pages(state: &AppState) -> usize {
    state
        .named_group_test_recorders
        .catchup_responses
        .lock()
        .expect("catch-up recorder")
        .iter()
        .filter_map(|page| serde_json::from_slice::<TreeKemCatchupResponse>(page).ok())
        .filter(|page| !page.events.is_empty())
        .count()
}

#[tokio::test]
async fn xx312_m3_a_cached_add_peer_is_served_until_the_grace_ends() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let id = "a1".repeat(16);
    seat_group(&state, &id, LeavePath::TreeKem).await;
    leave_through(&state, &id, LeavePath::TreeKem).await?;
    let left = clock_now();
    let peer = AgentId([0x44; 32]);
    let request = || TreeKemCatchupRequest {
        message_type: "treekem_catchup_request".to_string(),
        group_id: id.clone(),
        requester_agent_id: hex::encode(peer.as_bytes()),
        from_revision: 0,
        from_treekem_epoch: 0,
        current_state_hash: String::new(),
        missing_prev_state_hash: None,
        target_member_id: None,
        limit: TREEKEM_CATCHUP_RESPONSE_EVENT_CAP,
        rejoin_query: None,
    };
    sweep_after(&state, left, minutes(9)).await;
    handle_treekem_catchup_request(&state, &peer, &MachineId([0x55; 32]), true, request()).await;
    assert_eq!(non_empty_pages(&state), 1, "served 9 minutes after");

    sweep_after(&state, left, minutes(11)).await;
    handle_treekem_catchup_request(&state, &peer, &MachineId([0x55; 32]), true, request()).await;
    assert_eq!(non_empty_pages(&state), 1, "not served after the grace");
    Ok(())
}

#[tokio::test]
async fn xx312_m3_a_treekem_leavers_log_holds_its_own_removal_during_the_grace() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let id = "a2".repeat(16);
    let info = seat_group(&state, &id, LeavePath::TreeKem).await;
    leave_through(&state, &id, LeavePath::TreeKem).await?;
    sweep_after(&state, clock_now(), minutes(9)).await;
    let local = local_hex(&state);
    let logs = state.treekem_event_log.read().await;
    assert!(
        logs[info.stable_group_id()].iter().any(|event| matches!(
            event,
            NamedGroupMetadataEvent::MemberRemoved { agent_id, .. } if *agent_id == local
        )),
        "the log keeps this node's own removal"
    );
    assert!(treekem_catchup_log_path(&state, info.stable_group_id()).exists());
    Ok(())
}

#[tokio::test]
async fn xx312_m3_a_rejoin_during_the_grace_keeps_its_log() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let id = "a3".repeat(16);
    let info = seat_group(&state, &id, LeavePath::Gss).await;
    let stable = info.stable_group_id().to_string();
    leave_through(&state, &id, LeavePath::Gss).await?;
    let left = clock_now();
    sweep_after(&state, left, minutes(5)).await;
    state
        .named_groups
        .write()
        .await
        .insert(id.clone(), info.clone());
    sweep_after(&state, left, minutes(11)).await;
    sweep_after(&state, left, minutes(60)).await;
    assert!(state.treekem_event_log.read().await.contains_key(&stable));
    assert!(treekem_catchup_log_path(&state, &stable).exists());
    Ok(())
}

/// A rejoin and a second leave can both fall between two sweeps, so no
/// sweep sees the record and clears the clock of the first absence.
#[tokio::test]
async fn xx312_m3_a_second_leave_starts_a_full_grace() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let id = "a4".repeat(16);
    let info = seat_group(&state, &id, LeavePath::Gss).await;
    let stable = info.stable_group_id().to_string();
    let first_leave = clock_now();
    for alias in [&id, &stable] {
        state
            .left_group_clock
            .lock()
            .insert(alias.clone(), first_leave);
    }
    leave_through(&state, &id, LeavePath::Gss).await?;
    let second_leave = clock_now();
    sweep_after(&state, first_leave, LEFT_GROUP_GRACE).await;
    assert!(
        state.treekem_event_log.read().await.contains_key(&stable),
        "the first absence has run its grace, the second has not"
    );
    sweep_after(&state, second_leave, LEFT_GROUP_GRACE).await;
    assert_all_empty(&state, "after the grace of the second leave").await;
    Ok(())
}

#[tokio::test]
async fn xx312_m3_a_live_sibling_alias_keeps_the_shared_state() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let stable = "a5".repeat(16);
    let info = seat_group(&state, &stable, LeavePath::Gss).await;
    let left_key = "sibling-key";
    state
        .named_groups
        .write()
        .await
        .insert(left_key.to_string(), info.clone());
    let now = clock_now();
    state
        .treekem_catchup_throttle
        .write()
        .await
        .insert(format!("{left_key}:peer:1:1"), now);

    let aliases = begin_group_leave(&state, left_key, Some(&stable)).await;
    assert!(aliases.contains(left_key) && aliases.contains(&stable));
    persist_named_groups_mutation(&state, |groups| groups.remove(left_key).is_some()).await?;
    clear_left_group_caches(&state, &aliases).await;

    let throttle: Vec<String> = state
        .treekem_catchup_throttle
        .read()
        .await
        .keys()
        .cloned()
        .collect();
    assert_eq!(throttle.len(), 2, "only the sibling's keys: {throttle:?}");
    assert!(throttle.iter().all(|key| key.starts_with(&stable)));
    assert!(state.public_messages.read().await.contains_key(&stable));
    assert!(state
        .public_message_tasks
        .read()
        .await
        .contains_key(&stable));
    assert!(state
        .treekem_pending_events
        .read()
        .await
        .contains_key(&stable));
    sweep_after(&state, now, minutes(1)).await;
    sweep_after(&state, now, minutes(20)).await;
    assert!(state.treekem_event_log.read().await.contains_key(&stable));
    assert!(treekem_catchup_log_path(&state, &stable).exists());
    Ok(())
}

#[tokio::test]
async fn xx312_m3_the_self_leave_rekey_outbox_file_survives() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let id = "a6".repeat(16);
    seat_group(&state, &id, LeavePath::TreeKem).await;
    let path = self_leave_rekey_outbox_path(&state, &id);
    tokio::fs::create_dir_all(path.parent().context("outbox dir")?).await?;
    tokio::fs::write(&path, b"{}").await?;
    leave_through(&state, &id, LeavePath::TreeKem).await?;
    let left = clock_now();
    sweep_after(&state, left, minutes(11)).await;
    assert_all_empty(&state, "after the sweep").await;
    assert_eq!(tokio::fs::read(&path).await?, b"{}");
    Ok(())
}

#[tokio::test]
async fn xx312_m3_a_held_membership_lock_is_not_removed() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let id = "a7".repeat(16);
    let start = clock_now();
    let held = group_membership_lock(&state, &id).await;
    for minute in [0, 11, 12, 23] {
        sweep_after(&state, start, minutes(minute)).await;
        let current = group_membership_lock(&state, &id).await;
        assert!(Arc::ptr_eq(&held, &current), "minute {minute}: same lock");
    }
    drop(held);
    sweep_after(&state, start, minutes(24)).await;
    sweep_after(&state, start, minutes(35)).await;
    assert!(state.group_membership_locks.read().await.is_empty());
    Ok(())
}

#[tokio::test]
async fn xx312_m3_a_live_listener_keeps_its_public_messages() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let id = "a8".repeat(16);
    state
        .public_messages
        .write()
        .await
        .insert(id.clone(), vec![public_message(&id)]);
    state
        .public_message_tasks
        .write()
        .await
        .insert(id.clone(), tokio::spawn(std::future::pending()));
    let start = clock_now();
    for minute in [0, 11, 12] {
        sweep_after(&state, start, minutes(minute)).await;
        assert!(state.public_messages.read().await.contains_key(&id));
    }
    if let Some(listener) = state.public_message_tasks.write().await.remove(&id) {
        listener.abort();
    }
    sweep_after(&state, start, minutes(23)).await;
    assert!(state.public_messages.read().await.is_empty());
    Ok(())
}

/// The leave stops right after the removal is durable, before it clears
/// anything.
#[tokio::test]
async fn xx312_m3_a_leave_cut_after_the_durable_removal_is_still_cleaned() -> Result<()> {
    let _fault_test_lock = fault_test_lock().await;
    let (state, _dir) = secure_endpoint_test_state().await?;
    let id = "a9".repeat(16);
    let info = seat_group(&state, &id, LeavePath::Gss).await;
    let stable = info.stable_group_id().to_string();
    {
        let _fault = set_delete_fault(Some(DeleteFault::CrashAfterAbsence));
        assert!(drop_local_named_group_state(&state, &id, Some(&stable), "cut").await);
    }
    assert!(!state.named_groups.read().await.contains_key(&id));
    assert!(!state.treekem_pending_events.read().await.is_empty());
    listener_lifecycle::retire_unwanted_public_message_listener(&state, &stable).await;
    let left = clock_now();
    sweep_after(&state, left, minutes(1)).await;
    assert!(!state.treekem_event_log.read().await.is_empty());
    sweep_after(&state, left, minutes(11)).await;
    assert_all_empty(&state, "after the sweep").await;
    Ok(())
}

/// The insert has passed its withdrawn check when the withdrawal starts.
/// The withdrawal must wait, so its wipe also removes this entry.
#[tokio::test]
async fn xx312_m3_a_concurrent_withdrawal_cannot_be_followed_by_a_log_entry() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let id = "aa".repeat(16);
    let info = seat_group(&state, &id, LeavePath::Gss).await;
    let (reached, resume) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    *state
        .named_group_test_recorders
        .membership_log_insert_pause
        .lock()
        .expect("log insert pause") = Some((Arc::clone(&reached), Arc::clone(&resume)));
    let late_add = cached_add(&state, &info, &"66".repeat(32));
    let insert = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { remember_treekem_membership_event(&state, &late_add).await })
    };
    reached.notified().await;
    let mut withdrawal = {
        let (state, id) = (Arc::clone(&state), id.clone());
        tokio::spawn(
            async move { retain_withdrawn_group_tombstone(&state, &id, info, "test").await },
        )
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(500), &mut withdrawal)
            .await
            .is_err(),
        "the withdrawal waits for the insert"
    );
    resume.notify_one();
    insert.await?;
    assert!(withdrawal.await?, "the withdrawal is durable");
    assert!(state.treekem_event_log.read().await.is_empty());
    assert!(state.treekem_catchup_throttle.read().await.is_empty());
    assert_eq!(saved_logs(&state), 0);
    Ok(())
}

/// The sweeper refuses no insert, so an entry that lands after the group is
/// gone, or after its log was dropped, gets its own grace and then goes.
#[tokio::test]
async fn xx312_m3_an_entry_logged_after_the_leave_does_not_stay() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let id = "ab".repeat(16);
    let info = seat_group(&state, &id, LeavePath::Gss).await;
    leave_through(&state, &id, LeavePath::Gss).await?;
    let left = clock_now();
    sweep_after(&state, left, minutes(11)).await;
    assert_all_empty(&state, "after the first grace").await;

    let late_add = cached_add(&state, &info, &"66".repeat(32));
    remember_treekem_membership_event(&state, &late_add).await;
    sweep_after(&state, left, minutes(12)).await;
    sweep_after(&state, left, minutes(21)).await;
    assert_eq!(state.treekem_event_log.read().await.len(), 1);
    sweep_after(&state, left, minutes(22)).await;
    assert_all_empty(&state, "after the second grace").await;
    Ok(())
}
