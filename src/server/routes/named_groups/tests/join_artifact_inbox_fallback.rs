//! A08 (amendment of 10 Dec 2026), mootstone: the admin-to-joiner join
//! artifacts take one admitted gossip-inbox publish after a pinned
//! TRANSPORT failure, and never after an admission refusal or a
//! machine-pin mismatch. Also the PR1 low fixes that need no daemon: the
//! staged-Welcome bound and stale-epoch guard, the active-replay notice,
//! the millisecond migration and the typed Welcome failure reasons.

use super::*;

fn admit_all() -> x0x::dm::ArtifactAdmission {
    Arc::new(|| {
        Box::pin(async {
            let seam: x0x::dm::SeamAdmission = Box::new(|| true);
            Some(seam)
        })
    })
}

fn refuse_all() -> x0x::dm::ArtifactAdmission {
    Arc::new(|| Box::pin(async { None }))
}

/// An agent id and a gossip-usable verified advert for it naming `machine`.
fn advertised_recipient(state: &AppState, machine: MachineId) -> AgentId {
    let recipient = AgentId(rand::random());
    let inserted = state.agent.capability_store().insert(
        recipient,
        machine,
        x0x::dm::DmCapabilities::v1_gossip_ready(vec![9u8; 1184]),
        x0x::dm::now_unix_ms(),
    );
    assert!(inserted, "verified advert inserted");
    recipient
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn fallbacks(state: &AppState, group: &str) -> (u64, u64) {
    let snapshot = state.groups_diagnostics.counters_for_testing(group);
    (
        snapshot.join_artifact_inbox_fallbacks,
        snapshot.join_artifact_sends_failed,
    )
}

#[tokio::test(start_paused = true)]
async fn a_pinned_transport_failure_takes_one_admitted_inbox_publish() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    state
        .agent
        .set_pinned_standin_strict_resolution_for_testing(true);
    state.agent.set_inbox_standin_for_testing(true);
    let machine = MachineId([4; 32]);
    let recipient = advertised_recipient(&state, machine);

    let outcome = send_join_artifact(
        &state,
        &recipient,
        b"join-result-frame",
        "g1",
        "join_result",
        admit_all(),
        deadline(),
        JoinArtifactDelivery::PinnedThenAdmittedInbox,
    )
    .await;

    assert_eq!(outcome, Ok(()));
    assert_eq!(
        state.agent.inbox_standin_egress_for_testing(),
        vec![(recipient, machine, b"join-result-frame".to_vec())]
    );
    assert_eq!(fallbacks(&state, "g1"), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn pinned_only_never_takes_the_inbox() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    state
        .agent
        .set_pinned_standin_strict_resolution_for_testing(true);
    state.agent.set_inbox_standin_for_testing(true);
    let recipient = advertised_recipient(&state, MachineId([4; 32]));

    let outcome = send_join_artifact(
        &state,
        &recipient,
        b"secure-share",
        "g2",
        "secure_share",
        admit_all(),
        deadline(),
        JoinArtifactDelivery::PinnedOnly,
    )
    .await;

    assert!(outcome.is_err());
    assert!(state.agent.inbox_standin_egress_for_testing().is_empty());
    assert_eq!(fallbacks(&state, "g2"), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn an_admission_refusal_never_falls_back() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    state.agent.set_inbox_standin_for_testing(true);
    let recipient = advertised_recipient(&state, MachineId([4; 32]));

    let outcome = send_join_artifact(
        &state,
        &recipient,
        b"welcome-chunk",
        "g3",
        "welcome_frame",
        refuse_all(),
        deadline(),
        JoinArtifactDelivery::PinnedThenAdmittedInbox,
    )
    .await;

    let error = outcome.expect_err("refused");
    assert!(error.contains(x0x::dm::PINNED_ADMISSION_REFUSED), "{error}");
    assert!(state.agent.inbox_standin_egress_for_testing().is_empty());
    assert_eq!(fallbacks(&state, "g3"), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_machine_pinned_frame_falls_back_only_to_its_own_machine() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    state.agent.set_inbox_standin_for_testing(true);
    state.agent.script_pinned_standin_transport_for_testing(
        crate::PinnedTransportScript::connected_only(&[], false),
    );
    let advertised = MachineId([4; 32]);
    let recipient = advertised_recipient(&state, advertised);

    let mismatch = send_join_artifact_to_machine(
        &state,
        &recipient,
        MachineId([5; 32]),
        b"chunk",
        "g4",
        "join_result_chunk",
        admit_all(),
        deadline(),
        JoinArtifactDelivery::PinnedThenAdmittedInbox,
    )
    .await;
    let error = mismatch.expect_err("pin mismatch");
    assert!(
        error.contains(x0x::dm::INBOX_FALLBACK_PIN_MISMATCH),
        "{error}"
    );
    assert!(state.agent.inbox_standin_egress_for_testing().is_empty());
    assert_eq!(fallbacks(&state, "g4"), (0, 0));

    let matched = send_join_artifact_to_machine(
        &state,
        &recipient,
        advertised,
        b"chunk",
        "g4",
        "join_result_chunk",
        admit_all(),
        deadline(),
        JoinArtifactDelivery::PinnedThenAdmittedInbox,
    )
    .await;
    assert_eq!(matched, Ok(()));
    assert_eq!(
        state.agent.inbox_standin_egress_for_testing(),
        vec![(recipient, advertised, b"chunk".to_vec())]
    );
}

#[tokio::test(start_paused = true)]
async fn an_inbox_leg_admission_refusal_is_returned_and_not_counted_as_failed() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    state
        .agent
        .set_pinned_standin_strict_resolution_for_testing(true);
    state.agent.set_inbox_standin_for_testing(true);
    let recipient = advertised_recipient(&state, MachineId([4; 32]));
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted_refusal: x0x::dm::ArtifactAdmission = {
        let asked = Arc::clone(&asked);
        Arc::new(move || {
            asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { None })
        })
    };

    let outcome = send_join_artifact(
        &state,
        &recipient,
        b"join-result-frame",
        "g6",
        "join_result",
        counted_refusal,
        deadline(),
        JoinArtifactDelivery::PinnedThenAdmittedInbox,
    )
    .await;

    let error = outcome.expect_err("inbox leg refused");
    assert!(error.contains(x0x::dm::PINNED_ADMISSION_REFUSED), "{error}");
    assert!(state.agent.inbox_standin_egress_for_testing().is_empty());
    assert_eq!(fallbacks(&state, "g6"), (0, 0));
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_inbox_seam_refuses_an_advert_whose_kem_key_changed() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    state.agent.set_inbox_standin_for_testing(true);
    let machine = MachineId([6; 32]);
    let recipient = advertised_recipient(&state, machine);
    let rekeying: x0x::dm::ArtifactAdmission = {
        let state = Arc::clone(&state);
        Arc::new(move || {
            let state = Arc::clone(&state);
            Box::pin(async move {
                assert!(state.agent.capability_store().insert(
                    recipient,
                    machine,
                    x0x::dm::DmCapabilities::v1_gossip_ready(vec![3u8; 1184]),
                    x0x::dm::now_unix_ms() + 1_000,
                ));
                let seam: x0x::dm::SeamAdmission = Box::new(|| true);
                Some(seam)
            })
        })
    };
    let error = state
        .agent
        .send_direct_inbox_admitted(&recipient, None, b"x", &rekeying)
        .await
        .expect_err("rekeyed advert");
    assert!(error
        .to_string()
        .contains(x0x::dm::PINNED_ADMISSION_REFUSED));
    assert!(state.agent.inbox_standin_egress_for_testing().is_empty());
}

#[tokio::test]
async fn the_inbox_leg_reruns_admission_and_refuses_without_an_advert() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    state.agent.set_inbox_standin_for_testing(true);
    let unadvertised = AgentId(rand::random());
    let error = state
        .agent
        .send_direct_inbox_admitted(&unadvertised, None, b"x", &admit_all())
        .await
        .expect_err("no advert");
    assert!(matches!(
        error,
        x0x::dm::DmError::RecipientKeyUnavailable(_)
    ));

    let recipient = advertised_recipient(&state, MachineId([6; 32]));
    let error = state
        .agent
        .send_direct_inbox_admitted(&recipient, None, b"x", &refuse_all())
        .await
        .expect_err("refused");
    assert!(error
        .to_string()
        .contains(x0x::dm::PINNED_ADMISSION_REFUSED));
    assert!(state.agent.inbox_standin_egress_for_testing().is_empty());
}

#[test]
fn only_transport_failures_are_fallback_eligible() {
    use x0x::dm::DmError;
    assert!(join_artifact_failure_is_transport(
        &DmError::RecipientUndiscovered("x".into())
    ));
    assert!(join_artifact_failure_is_transport(
        &DmError::PeerDisconnected { reason: "x".into() }
    ));
    assert!(join_artifact_failure_is_transport(
        &DmError::NoConnectivity("no live connection".into())
    ));
    assert!(!join_artifact_failure_is_transport(
        &DmError::NoConnectivity(x0x::dm::PINNED_ADMISSION_REFUSED.into())
    ));
    assert!(!join_artifact_failure_is_transport(
        &DmError::NoConnectivity(x0x::dm::PINNED_STANDIN_ADMITTED.into())
    ));
    assert!(!join_artifact_failure_is_transport(
        &DmError::EnvelopeConstruction("signing refused".into())
    ));
    assert!(!join_artifact_failure_is_transport(
        &DmError::RecipientMachineRevoked {
            machine: MachineId([1; 32])
        }
    ));
}

fn pending(group: &str, bytes: usize, age_secs: u64) -> PendingWelcome {
    PendingWelcome {
        group_id: group.to_string(),
        joiner_agent: "j".to_string(),
        bytes: vec![0; bytes],
        created_at: Instant::now() - Duration::from_secs(age_secs),
        epoch: 0,
        complete_sent: false,
    }
}

#[test]
fn the_welcome_cache_evicts_oldest_first_at_256_entries() {
    let mut welcomes = HashMap::new();
    for i in 0..PENDING_WELCOME_MAX_ENTRIES {
        welcomes.insert(format!("w{i:03}"), pending("g", 10, 1_000 - i as u64));
    }
    assert_eq!(
        pending_welcome_evictions(&welcomes, "new", 10),
        vec!["w000".to_string()]
    );
    assert!(pending_welcome_evictions(&welcomes, "w100", 10).is_empty());
    welcomes.remove("w000");
    assert!(pending_welcome_evictions(&welcomes, "new", 10).is_empty());
}

#[test]
fn the_welcome_cache_evicts_oldest_first_at_16_mib() {
    let mut welcomes = HashMap::new();
    let six_mib = 6 * 1024 * 1024;
    welcomes.insert("old".to_string(), pending("g", six_mib, 30));
    welcomes.insert("mid".to_string(), pending("g", six_mib, 20));
    assert!(pending_welcome_evictions(&welcomes, "new", 1024).is_empty());
    assert_eq!(
        pending_welcome_evictions(&welcomes, "new", six_mib),
        vec!["old".to_string()]
    );
    assert_eq!(
        pending_welcome_evictions(&welcomes, "new", 2 * six_mib),
        vec!["old".to_string(), "mid".to_string()]
    );
}

#[test]
fn a_welcome_is_stale_past_the_retained_catchup_window() {
    assert!(!welcome_epoch_is_stale(5, 5));
    assert!(!welcome_epoch_is_stale(
        5,
        5 + WELCOME_RETAINED_EPOCH_WINDOW
    ));
    assert!(welcome_epoch_is_stale(5, 6 + WELCOME_RETAINED_EPOCH_WINDOW));
    assert!(!welcome_epoch_is_stale(9, 3));
}

#[tokio::test]
async fn a_stale_epoch_welcome_is_not_admitted() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    let mut info = x0x::groups::GroupInfo::with_policy(
        "g".to_string(),
        String::new(),
        state.agent.agent_id(),
        "ab".repeat(32),
        x0x::groups::GroupPolicy::default(),
    );
    info.secret_epoch = 2 + WELCOME_RETAINED_EPOCH_WINDOW;
    let key = info.mls_group_id.clone();
    state.named_groups.write().await.insert(key.clone(), info);
    assert!(welcome_stale_for_group(&state, &key, 1).await);
    assert!(!welcome_stale_for_group(&state, &key, 2).await);
}

#[test]
fn member_timestamps_in_seconds_are_read_as_milliseconds() {
    let mut info = x0x::groups::GroupInfo::with_policy(
        "g".to_string(),
        String::new(),
        AgentId([1; 32]),
        "cd".repeat(32),
        x0x::groups::GroupPolicy::default(),
    );
    let creator = hex::encode([1u8; 32]);
    let member = info.members_v2.get_mut(&creator).expect("creator row");
    member.joined_at = 1_796_905_280;
    member.updated_at = 1_796_905_281_000;
    let mut groups = HashMap::from([("k".to_string(), info)]);
    assert_eq!(migrate_member_timestamps_to_millis(&mut groups), 1);
    let member = &groups["k"].members_v2[&creator];
    assert_eq!(member.joined_at, 1_796_905_280_000);
    assert_eq!(member.updated_at, 1_796_905_281_000);
    assert_eq!(migrate_member_timestamps_to_millis(&mut groups), 0);
}

#[test]
fn a_welcome_fetch_failure_names_its_cause() {
    assert_eq!(
        welcome_fetch_failure_reason(WELCOME_FETCH_TIMED_OUT),
        "welcome_undeliverable"
    );
    assert_eq!(
        welcome_fetch_failure_reason("TreeKEM Welcome blake3 mismatch"),
        "welcome_fetch_failed"
    );
    assert_eq!(
        display_join_pending_cause(JOIN_PENDING_CAUSE_ALREADY_ACTIVE_KEYS_EXPIRED),
        ("already_active_keys_expired", None)
    );
}

async fn treekem_group(state: &AppState, members: &[&str]) -> (String, x0x::groups::GroupInfo) {
    let mut info = x0x::groups::GroupInfo::with_policy(
        "g".to_string(),
        String::new(),
        state.agent.agent_id(),
        "ef".repeat(32),
        x0x::groups::GroupPolicy::default(),
    );
    for member in members {
        info.add_member(
            (*member).to_string(),
            x0x::groups::GroupRole::Member,
            None,
            None,
        );
    }
    info.genesis = Some(x0x::groups::state_commit::GroupGenesis::with_existing_id(
        "51".repeat(32),
        hex::encode(state.agent.agent_id().as_bytes()),
        info.created_at,
        String::new(),
    ));
    assert_ne!(info.stable_group_id(), info.mls_group_id);
    let key = info.mls_group_id.clone();
    state
        .named_groups
        .write()
        .await
        .insert(key.clone(), info.clone());
    (key, info)
}

fn staged_notice_cause(state: &AppState, group: &str, member: &str) -> Option<&'static str> {
    state
        .pending_join_notices
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&join_refusal_refusal_key(group, member, "attempt-1"))
        .map(|notice| notice.cause)
}

async fn replay(state: &Arc<AppState>, key: &str, info: &x0x::groups::GroupInfo, member: &str) {
    answer_active_member_joined_replay(
        state,
        key,
        info,
        member,
        Some("attempt-1".to_string()),
        None,
    )
    .await;
}

#[tokio::test]
async fn an_active_replay_notifies_a_bit_11_joiner_only() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    let capable = advertised_recipient(&state, MachineId([7; 32]));
    let capable_hex = hex::encode(capable.as_bytes());
    let legacy = AgentId(rand::random());
    let legacy_hex = hex::encode(legacy.as_bytes());
    let (key, info) = treekem_group(&state, &[&capable_hex, &legacy_hex]).await;
    let serving_key = info.stable_group_id();

    replay(&state, &key, &info, &capable_hex).await;
    assert_eq!(
        staged_notice_cause(&state, serving_key, &capable_hex),
        Some("already_active_keys_expired")
    );

    let mut caps = x0x::dm::DmCapabilities::v1_gossip_ready(vec![9u8; 1184]);
    caps.application_registry.bits &= !x0x::dm::CapabilityRegistry::JOIN_PENDING_NOTICE_V1;
    assert!(state.agent.capability_store().insert(
        legacy,
        MachineId([8; 32]),
        caps,
        x0x::dm::now_unix_ms(),
    ));
    replay(&state, &key, &info, &legacy_hex).await;
    assert_eq!(staged_notice_cause(&state, serving_key, &legacy_hex), None);
}

#[tokio::test]
async fn an_active_replay_from_an_ineligible_member_is_dropped_silently() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    let member = advertised_recipient(&state, MachineId([7; 32]));
    let member_hex = hex::encode(member.as_bytes());
    let (key, mut info) = treekem_group(&state, &[&member_hex]).await;
    info.ban_member(&member_hex, None);
    state
        .named_groups
        .write()
        .await
        .insert(key.clone(), info.clone());

    replay(&state, &key, &info, &member_hex).await;
    assert_eq!(
        staged_notice_cause(&state, info.stable_group_id(), &member_hex),
        None
    );
    assert_eq!(staged_notice_cause(&state, &key, &member_hex), None);
}

#[tokio::test]
async fn an_active_replay_with_a_live_staged_welcome_sends_no_notice() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    let member = advertised_recipient(&state, MachineId([7; 32]));
    let member_hex = hex::encode(member.as_bytes());
    let (key, info) = treekem_group(&state, &[&member_hex]).await;
    stage_treekem_welcome(&state, &key, &member_hex, vec![1, 2, 3], 1).await;
    let membership = group_membership_lock_for_known_group(&state, &key)
        .await
        .expect("known group");
    let _apply_section = membership.lock().await;

    replay(&state, &key, &info, &member_hex).await;
    replay(&state, &key, &info, &member_hex).await;
    assert_eq!(
        staged_notice_cause(&state, info.stable_group_id(), &member_hex),
        None
    );
    assert_eq!(state.welcome_fetch_admission.asked_total(), 2);
    assert_eq!(state.welcome_fetch_admission.in_flight(), 1);
}

#[tokio::test]
async fn an_active_replay_after_a_completed_welcome_is_a_no_op() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    let member = advertised_recipient(&state, MachineId([7; 32]));
    let member_hex = hex::encode(member.as_bytes());
    let (key, info) = treekem_group(&state, &[&member_hex]).await;
    let welcome = stage_treekem_welcome(&state, &key, &member_hex, vec![1, 2, 3], 1).await;
    if let Some(pending) = state
        .pending_welcomes
        .write()
        .await
        .get_mut(&welcome.welcome_id)
    {
        pending.complete_sent = true;
    }

    replay(&state, &key, &info, &member_hex).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        staged_notice_cause(&state, info.stable_group_id(), &member_hex),
        None
    );
    assert_eq!(state.welcome_fetch_admission.asked_total(), 0);
    assert!(!state
        .pending_welcome_streams
        .lock()
        .await
        .as_ref()
        .is_some_and(|streams| streams.contains_key(&welcome.welcome_id)));
}

#[tokio::test]
async fn an_active_replay_with_a_stale_epoch_welcome_gets_the_notice() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    let member = advertised_recipient(&state, MachineId([7; 32]));
    let member_hex = hex::encode(member.as_bytes());
    let (key, mut info) = treekem_group(&state, &[&member_hex]).await;
    info.secret_epoch = 2 + WELCOME_RETAINED_EPOCH_WINDOW;
    state
        .named_groups
        .write()
        .await
        .insert(key.clone(), info.clone());
    stage_treekem_welcome(&state, &key, &member_hex, vec![1, 2, 3], 1).await;

    replay(&state, &key, &info, &member_hex).await;
    assert_eq!(
        staged_notice_cause(&state, info.stable_group_id(), &member_hex),
        Some("already_active_keys_expired")
    );
    assert_eq!(state.welcome_fetch_admission.asked_total(), 0);
}

fn counting_transport(
    calls: Arc<std::sync::atomic::AtomicUsize>,
) -> impl FnMut(WelcomeBlobMessage) -> futures::future::Ready<std::result::Result<(), String>>
       + Send
       + 'static {
    move |_| {
        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        futures::future::ready(Ok(()))
    }
}

fn welcome_streaming(state: &AppState, welcome_id: &str) -> bool {
    state
        .pending_welcome_streams
        .try_lock()
        .map(|streams| {
            streams
                .as_ref()
                .is_some_and(|streams| streams.contains_key(welcome_id))
        })
        .unwrap_or(true)
}

#[tokio::test]
async fn a_fetch_that_drops_an_expired_unconfirmed_welcome_counts_the_seat() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    let member = advertised_recipient(&state, MachineId([7; 32]));
    let member_hex = hex::encode(member.as_bytes());
    let (key, _info) = treekem_group(&state, &[&member_hex]).await;
    let welcome = stage_treekem_welcome(&state, &key, &member_hex, vec![1, 2, 3], 1).await;
    if let Some(pending) = state
        .pending_welcomes
        .write()
        .await
        .get_mut(&welcome.welcome_id)
    {
        pending.created_at = Instant::now() - PENDING_WELCOME_TTL - Duration::from_secs(1);
    }
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    handle_welcome_fetch_request_via(
        &state,
        &member,
        key.clone(),
        welcome.welcome_id.clone(),
        None,
        counting_transport(Arc::clone(&calls)),
    )
    .await;

    assert!(!state
        .pending_welcomes
        .read()
        .await
        .contains_key(&welcome.welcome_id));
    assert_eq!(
        state
            .groups_diagnostics
            .counters_for_testing(&key)
            .active_seats_welcome_unconfirmed,
        1
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_stale_epoch_welcome_never_opens_a_stream() {
    let (state, _dir) = secure_endpoint_test_state().await.expect("state");
    let member = advertised_recipient(&state, MachineId([7; 32]));
    let member_hex = hex::encode(member.as_bytes());
    let (key, mut info) = treekem_group(&state, &[&member_hex]).await;
    info.secret_epoch = 2 + WELCOME_RETAINED_EPOCH_WINDOW;
    state.named_groups.write().await.insert(key.clone(), info);
    let welcome = stage_treekem_welcome(&state, &key, &member_hex, vec![1, 2, 3], 1).await;
    let staged_at = state
        .pending_welcomes
        .read()
        .await
        .get(&welcome.welcome_id)
        .map(|pending| pending.created_at)
        .expect("staged");
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    handle_welcome_fetch_request_via(
        &state,
        &member,
        key.clone(),
        welcome.welcome_id.clone(),
        None,
        counting_transport(Arc::clone(&calls)),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert!(!welcome_streaming(&state, &welcome.welcome_id));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(state
        .pending_welcome_acks
        .read()
        .await
        .get(&welcome.welcome_id)
        .is_none());
    assert_eq!(
        welcome_frame_servable(&state, &key, &member_hex, &welcome.welcome_id, staged_at).await,
        Err(WELCOME_STALE_EPOCH.to_string())
    );
}

#[test]
fn an_oversized_welcome_does_not_empty_the_cache() {
    let mut welcomes = HashMap::new();
    welcomes.insert("old".to_string(), pending("g", 1024, 30));
    assert!(pending_welcome_evictions(&welcomes, "huge", PENDING_WELCOME_MAX_BYTES + 1).is_empty());
}
