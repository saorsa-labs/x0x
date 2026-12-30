//! XX-312 M7: withdrawn tombstone compaction to the final withdrawal commit
//! and 48-hour tombstone expiry freeing memory and disk while keeping state
//! sync verification and live groups intact.

use super::*;
use axum::body::Body;
use axum::http::Request;
use axum::routing::{get, post};
use tower::ServiceExt as _;
use x0x::groups::{GroupInfo, GroupPolicyPreset, GroupRole, GroupStateCommit};

const HOUR_MS: u64 = 60 * 60 * 1_000;

fn m7_router(state: &Arc<AppState>) -> axum::Router {
    axum::Router::new()
        .route("/groups/:id", get(get_named_group))
        .route("/groups/:id/state", get(get_group_state))
        .route("/groups/:id/state/commits", get(get_group_state_commits))
        .route("/groups/:id/state/withdraw", post(withdraw_group_state))
        .route("/groups/cards/import", post(import_group_card))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(state),
            crate::server::auth::auth_middleware,
        ))
        .with_state(Arc::clone(state))
}

async fn get_json(
    app: &axum::Router,
    session: &str,
    path: &str,
) -> Result<(StatusCode, serde_json::Value)> {
    let req = Request::get(path)
        .header("authorization", format!("Bearer {session}"))
        .body(Body::empty())?;
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await?;
    let body: serde_json::Value = serde_json::from_slice(&bytes)?;
    Ok((status, body))
}

async fn post_json(
    app: &axum::Router,
    session: &str,
    path: &str,
    payload: serde_json::Value,
) -> Result<(StatusCode, serde_json::Value)> {
    let req = Request::post(path)
        .header("authorization", format!("Bearer {session}"))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload)?))?;
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await?;
    let body: serde_json::Value = serde_json::from_slice(&bytes)?;
    Ok((status, body))
}

async fn insert_named_group(
    state: &Arc<AppState>,
    group_id: &str,
    info: GroupInfo,
) -> Result<AtomicWriteOutcome> {
    let key = group_id.to_string();
    Ok(persist_named_groups_mutation(state, |groups| {
        groups.insert(key.clone(), info.clone());
        true
    })
    .await?)
}

fn build_multi_commit_group(
    owner: &x0x::identity::AgentKeypair,
    tag: &str,
    base_ms: u64,
    extra_commits: usize,
) -> Result<GroupInfo> {
    let mut info = GroupInfo::with_policy(
        format!("Space {tag}"),
        "initial".to_string(),
        owner.agent_id(),
        hex::encode(blake3::hash(tag.as_bytes()).as_bytes()),
        GroupPolicyPreset::PublicRequestSecure.to_policy(),
    );
    info.shared_secret = Some(vec![0x5a; 32]);
    info.seal_commit(owner, base_ms)?;
    for step in 1..=extra_commits {
        info.description = format!("revision-{step}");
        info.seal_commit(owner, base_ms + step as u64 * 1_000)?;
    }
    Ok(info)
}

#[tokio::test]
async fn withdrawn_tombstone_compacts_commit_log_and_preserves_state_and_commits_verification(
) -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner_kp = state.agent.identity().agent_keypair();
    let now_ms = now_millis_u64();

    let mut info = build_multi_commit_group(owner_kp, "m7-compact", now_ms - 60_000, 5)?;
    info.issued_invite_secrets
        .insert("legacy-secret".to_string());
    assert_eq!(info.commit_log.len(), 6);
    assert_eq!(info.state_revision, 6);

    let group_id = info.stable_group_id().to_string();
    assert_eq!(
        insert_named_group(&state, &group_id, info).await?,
        AtomicWriteOutcome::Durable
    );

    let app = m7_router(&state);
    let session = state.sessions.issue();

    let (status, withdraw_body) = post_json(
        &app,
        &session,
        &format!("/groups/{group_id}/state/withdraw"),
        serde_json::json!({}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "withdraw failed: {withdraw_body}");

    let mem = state
        .named_groups
        .read()
        .await
        .get(&group_id)
        .cloned()
        .expect("tombstone present in memory");
    assert!(mem.withdrawn);
    assert!(mem.shared_secret.is_none());
    assert!(mem.join_requests.is_empty());
    assert!(mem.issued_invite_secrets.is_empty());
    assert!(mem.issued_invites.is_empty());
    assert_eq!(
        mem.commit_log.len(),
        1,
        "withdrawn tombstone must retain only the final withdrawal commit"
    );
    let final_retained = &mem.commit_log[0];
    assert!(final_retained.commit.withdrawn);
    assert_eq!(final_retained.commit.revision, mem.state_revision);
    assert_eq!(final_retained.commit.state_hash, mem.state_hash);
    assert_eq!(final_retained.commit.prev_state_hash, mem.prev_state_hash);
    final_retained.commit.verify_structure()?;
    assert!(final_retained.roster_root_consistent());

    let reloaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    let on_disk = reloaded
        .get(&group_id)
        .expect("compacted tombstone persisted on disk");
    assert!(on_disk.withdrawn);
    assert_eq!(on_disk.commit_log.len(), 1);
    assert_eq!(on_disk.commit_log[0].commit, final_retained.commit);

    let (state_status, state_body) =
        get_json(&app, &session, &format!("/groups/{group_id}/state")).await?;
    assert_eq!(state_status, StatusCode::OK, "{state_body}");
    assert_eq!(state_body["withdrawn"], true);
    assert_eq!(state_body["state_revision"], mem.state_revision);
    assert_eq!(state_body["state_hash"], mem.state_hash);
    assert_eq!(
        state_body["prev_state_hash"].as_str(),
        mem.prev_state_hash.as_deref()
    );
    assert_eq!(
        state_body["roster_root"],
        x0x::groups::compute_roster_root(&mem.members_v2)
    );

    let (commits_status, commits_body) =
        get_json(&app, &session, &format!("/groups/{group_id}/state/commits")).await?;
    assert_eq!(commits_status, StatusCode::OK, "{commits_body}");
    assert_eq!(commits_body["withdrawn"], true);
    assert_eq!(commits_body["total_retained"], 1);
    assert_eq!(commits_body["count"], 1);
    assert_eq!(commits_body["first_available_revision"], mem.state_revision);
    assert_eq!(commits_body["latest_retained_revision"], mem.state_revision);
    let served_commits = commits_body["commits"].as_array().expect("commits array");
    assert_eq!(served_commits.len(), 1);
    assert_eq!(served_commits[0]["roster_root_verified"], true);
    let parsed_commit: GroupStateCommit =
        serde_json::from_value(served_commits[0]["commit"].clone())?;
    parsed_commit.verify_structure()?;
    assert!(parsed_commit.withdrawn);
    assert_eq!(parsed_commit.state_hash, mem.state_hash);
    assert_eq!(parsed_commit.revision, mem.state_revision);
    Ok(())
}

#[tokio::test]
async fn offline_peer_learns_of_and_verifies_withdrawal_after_compaction() -> Result<()> {
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (member, _member_dir) = secure_endpoint_test_state().await?;
    let (observer, _observer_dir) = secure_endpoint_test_state().await?;

    let owner_kp = owner.agent.identity().agent_keypair();
    let owner_hex = hex::encode(owner.agent.agent_id().as_bytes());
    let member_hex = hex::encode(member.agent.agent_id().as_bytes());
    let now_ms = now_millis_u64();

    // Build shared multi-commit history on both owner and member before member goes offline.
    let mut group = build_multi_commit_group(owner_kp, "m7-offline", now_ms - 120_000, 3)?;
    group.add_member(
        member_hex.clone(),
        GroupRole::Member,
        Some(owner_hex.clone()),
        None,
    );
    group.seal_commit(owner_kp, now_ms - 30_000)?;
    assert_eq!(group.commit_log.len(), 5);
    let group_id = group.stable_group_id().to_string();

    // Observer holds a pre-withdrawal discovery stub.
    let pre_withdraw_card = group
        .to_signed_group_card_at(owner_kp, now_ms - 30_000)?
        .expect("public card");
    let observer_app = m7_router(&observer);
    let observer_session = observer.sessions.issue();
    let (imp_status, imp_body) = post_json(
        &observer_app,
        &observer_session,
        "/groups/cards/import",
        serde_json::to_value(&pre_withdraw_card)?,
    )
    .await?;
    assert_eq!(imp_status, StatusCode::OK, "stub import: {imp_body}");

    assert_eq!(
        insert_named_group(&owner, &group_id, group.clone()).await?,
        AtomicWriteOutcome::Durable
    );
    assert_eq!(
        insert_named_group(&member, &group_id, group).await?,
        AtomicWriteOutcome::Durable
    );

    // Owner withdraws while member and observer are offline; owner's tombstone is compacted.
    let owner_app = m7_router(&owner);
    let owner_session = owner.sessions.issue();
    let (w_status, w_body) = post_json(
        &owner_app,
        &owner_session,
        &format!("/groups/{group_id}/state/withdraw"),
        serde_json::json!({}),
    )
    .await?;
    assert_eq!(w_status, StatusCode::OK, "withdraw: {w_body}");

    let (commits_status, commits_body) = get_json(
        &owner_app,
        &owner_session,
        &format!("/groups/{group_id}/state/commits"),
    )
    .await?;
    assert_eq!(commits_status, StatusCode::OK);
    assert_eq!(commits_body["total_retained"], 1);
    let terminal_commit: GroupStateCommit =
        serde_json::from_value(commits_body["commits"][0]["commit"].clone())?;
    terminal_commit.verify_structure()?;
    assert!(terminal_commit.withdrawn);

    // Member comes back online and receives the terminal GroupDeleted event carrying
    // the withdrawal commit preserved in the owner's compacted tombstone.
    let event = NamedGroupMetadataEvent::GroupDeleted {
        group_id: group_id.clone(),
        revision: terminal_commit.revision,
        actor: owner_hex.clone(),
        commit: Some(terminal_commit.clone()),
    };
    let result =
        apply_named_group_metadata_event(&member, event, owner.agent.agent_id(), true, None).await;
    assert!(
        result.accepted && result.should_exit,
        "offline member must verify and apply withdrawal from compacted tombstone commit (got {result:?})"
    );

    let member_record = member
        .named_groups
        .read()
        .await
        .get(&group_id)
        .cloned()
        .expect("member retains withdrawn tombstone");
    assert!(member_record.withdrawn);
    assert!(member_record.shared_secret.is_none());
    assert_eq!(member_record.state_hash, terminal_commit.state_hash);
    assert_eq!(member_record.state_revision, terminal_commit.revision);
    assert_eq!(
        member_record.commit_log.len(),
        1,
        "member's own tombstone must also be compacted to the final withdrawal commit"
    );
    assert_eq!(member_record.commit_log[0].commit, terminal_commit);
    assert!(member_record.commit_log[0].roster_root_consistent());

    // Compacted tombstone on owner still signs a valid withdrawn card that supersedes
    // the offline observer's pre-withdrawal stub.
    let withdrawn_card = {
        let owner_groups = owner.named_groups.read().await;
        owner_groups
            .get(&group_id)
            .expect("owner tombstone")
            .to_signed_group_card_at(owner_kp, now_ms)?
            .expect("withdrawn card from compacted tombstone")
    };
    assert!(withdrawn_card.withdrawn);
    withdrawn_card.verify_signature()?;

    let (wimp_status, wimp_body) = post_json(
        &observer_app,
        &observer_session,
        "/groups/cards/import",
        serde_json::to_value(&withdrawn_card)?,
    )
    .await?;
    assert_eq!(
        wimp_status,
        StatusCode::OK,
        "withdrawn card import: {wimp_body}"
    );
    let observer_record = observer
        .named_groups
        .read()
        .await
        .get(&group_id)
        .cloned()
        .expect("observer stub marked withdrawn");
    assert!(observer_record.withdrawn);
    assert!(observer_record.commit_log.is_empty());
    Ok(())
}

#[tokio::test]
async fn expired_tombstones_are_removed_after_48h_freeing_memory_and_disk_while_live_and_fresh_stay(
) -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner_kp = state.agent.identity().agent_keypair();
    let now_ms = now_millis_u64();

    let live = build_multi_commit_group(owner_kp, "m7-live", now_ms - 72 * HOUR_MS, 3)?;
    let live_id = live.stable_group_id().to_string();
    assert_eq!(live.commit_log.len(), 4);

    let mut fresh = build_multi_commit_group(owner_kp, "m7-fresh-48h", now_ms - 50 * HOUR_MS, 2)?;
    fresh.seal_withdrawal(owner_kp, now_ms - 48 * HOUR_MS)?;
    let fresh_id = fresh.stable_group_id().to_string();
    assert_eq!(fresh.commit_log.len(), 1);

    let mut expired =
        build_multi_commit_group(owner_kp, "m7-expired-49h", now_ms - 55 * HOUR_MS, 2)?;
    expired.seal_withdrawal(owner_kp, now_ms - 48 * HOUR_MS - 1)?;
    let expired_id = expired.stable_group_id().to_string();
    let expired_alias = format!("alias-{expired_id}");
    assert_eq!(expired.commit_log.len(), 1);

    let mut expired_held_lock =
        build_multi_commit_group(owner_kp, "m7-expired-held-lock", now_ms - 55 * HOUR_MS, 1)?;
    expired_held_lock.seal_withdrawal(owner_kp, now_ms - 49 * HOUR_MS)?;
    let held_lock_id = expired_held_lock.stable_group_id().to_string();

    let outcome = persist_named_groups_mutation(&state, |groups| {
        groups.insert(live_id.clone(), live.clone());
        groups.insert(fresh_id.clone(), fresh.clone());
        groups.insert(expired_id.clone(), expired.clone());
        groups.insert(expired_alias.clone(), expired.clone());
        groups.insert(held_lock_id.clone(), expired_held_lock.clone());
        true
    })
    .await?;
    assert_eq!(outcome, AtomicWriteOutcome::Durable);

    let expired_card = expired
        .to_signed_group_card_at(owner_kp, now_ms)?
        .expect("card");
    state
        .group_card_cache
        .write()
        .await
        .insert(expired_id.clone(), expired_card);
    let _ = group_membership_lock(&state, &expired_id).await;
    let held_lock = group_membership_lock(&state, &held_lock_id).await;
    let held_guard = held_lock.lock().await;

    let disk_size_before = tokio::fs::metadata(&state.named_groups_path).await?.len();

    let expired_count = expire_withdrawn_group_tombstones_at(&state, now_ms).await;
    assert_eq!(
        expired_count, 1,
        "only the unlocked >48h tombstone expires; the held-lock group is deferred"
    );

    let disk_size_after = tokio::fs::metadata(&state.named_groups_path).await?.len();
    assert!(
        disk_size_after < disk_size_before,
        "named_groups.json must shrink after tombstone expiry ({disk_size_after} < {disk_size_before})"
    );

    {
        let groups = state.named_groups.read().await;
        assert!(!groups.contains_key(&expired_id));
        assert!(!groups.contains_key(&expired_alias));
        assert!(
            groups.contains_key(&held_lock_id),
            "expired tombstone whose membership lock is held must be deferred until unlocked"
        );

        let kept_fresh = groups
            .get(&fresh_id)
            .expect("tombstone at exact 48h boundary must stay");
        assert!(kept_fresh.withdrawn);
        assert_eq!(kept_fresh.commit_log.len(), 1);

        let kept_live = groups
            .get(&live_id)
            .expect("live group must remain untouched");
        assert!(!kept_live.withdrawn);
        assert_eq!(kept_live.commit_log.len(), 4);
        assert_eq!(kept_live.state_hash, live.state_hash);
    }

    assert!(!state
        .group_card_cache
        .read()
        .await
        .contains_key(&expired_id));
    {
        let locks = state.group_membership_locks.read().await;
        assert!(
            !locks.contains_key(&expired_id),
            "idle membership lock for expired tombstone must be pruned"
        );
        assert!(
            !locks.contains_key(&expired_alias),
            "idle membership lock created for non-canonical expired alias must be pruned"
        );
        assert!(
            locks.contains_key(&held_lock_id),
            "held membership lock must remain until released"
        );
    }

    let reloaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(!reloaded.contains_key(&expired_id));
    assert!(!reloaded.contains_key(&expired_alias));
    assert!(reloaded.contains_key(&held_lock_id));
    assert!(reloaded.contains_key(&fresh_id));
    assert_eq!(
        reloaded
            .get(&live_id)
            .expect("live group on disk")
            .commit_log
            .len(),
        4
    );

    drop(held_guard);
    drop(held_lock);

    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, now_ms).await,
        1,
        "deferred tombstone must expire cleanly once its membership lock is released"
    );
    assert!(!state.named_groups.read().await.contains_key(&held_lock_id));
    assert!(!state
        .group_membership_locks
        .read()
        .await
        .contains_key(&held_lock_id));
    let reloaded_after_unlock =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(!reloaded_after_unlock.contains_key(&held_lock_id));

    // Expired tombstone returns 404 on /groups/:id, /state and /state/commits; fresh tombstone still verifies.
    let app = m7_router(&state);
    let session = state.sessions.issue();
    let (exp_group_status, _) = get_json(&app, &session, &format!("/groups/{expired_id}")).await?;
    assert_eq!(exp_group_status, StatusCode::NOT_FOUND);
    let (exp_state_status, _) =
        get_json(&app, &session, &format!("/groups/{expired_id}/state")).await?;
    assert_eq!(exp_state_status, StatusCode::NOT_FOUND);
    let (exp_commits_status, _) = get_json(
        &app,
        &session,
        &format!("/groups/{expired_id}/state/commits"),
    )
    .await?;
    assert_eq!(exp_commits_status, StatusCode::NOT_FOUND);

    let (fresh_commits_status, fresh_commits_body) =
        get_json(&app, &session, &format!("/groups/{fresh_id}/state/commits")).await?;
    assert_eq!(fresh_commits_status, StatusCode::OK);
    assert_eq!(fresh_commits_body["total_retained"], 1);
    assert_eq!(
        fresh_commits_body["commits"][0]["roster_root_verified"],
        true
    );

    // Advancing 1 ms past the 48h window expires `fresh` too, while `live` stays untouched.
    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, now_ms + 1).await,
        1
    );
    assert!(!state.named_groups.read().await.contains_key(&fresh_id));
    assert!(state.named_groups.read().await.contains_key(&live_id));

    // Periodic maintenance tick also expires >48h tombstones automatically.
    let mut tick_expired =
        build_multi_commit_group(owner_kp, "m7-tick-expired", now_ms - 55 * HOUR_MS, 1)?;
    tick_expired.seal_withdrawal(owner_kp, now_ms - 49 * HOUR_MS)?;
    let tick_expired_id = tick_expired.stable_group_id().to_string();
    assert_eq!(
        insert_named_group(&state, &tick_expired_id, tick_expired).await?,
        AtomicWriteOutcome::Durable
    );
    crate::server::run_group_card_republish_and_remint_tick(&state).await;
    assert!(
        !state
            .named_groups
            .read()
            .await
            .contains_key(&tick_expired_id),
        "periodic maintenance tick must expire tombstones older than 48h"
    );
    assert!(state.named_groups.read().await.contains_key(&live_id));
    Ok(())
}

#[test]
fn compact_loaded_withdrawn_tombstones_trims_legacy_tombstones_without_touching_live() -> Result<()>
{
    let owner = x0x::identity::AgentKeypair::generate()?;
    let now_ms = now_millis_u64();

    let live = build_multi_commit_group(&owner, "m7-legacy-live", now_ms - 10_000, 4)?;
    let live_id = live.stable_group_id().to_string();
    assert_eq!(live.commit_log.len(), 5);

    // Simulate a pre-M7 persisted tombstone that retained pre-withdrawal commits alongside
    // the final withdrawal commit.
    let mut legacy_tombstone =
        build_multi_commit_group(&owner, "m7-legacy-withdrawn", now_ms - 10_000, 4)?;
    let pre_withdraw_commits = legacy_tombstone.commit_log.clone();
    let withdrawal_commit = legacy_tombstone.seal_withdrawal(&owner, now_ms)?;
    let final_retained = legacy_tombstone.commit_log[0].clone();
    legacy_tombstone.commit_log = pre_withdraw_commits;
    legacy_tombstone.commit_log.push(final_retained);
    assert_eq!(legacy_tombstone.commit_log.len(), 6);
    let withdrawn_id = legacy_tombstone.stable_group_id().to_string();

    let mut groups = HashMap::from([
        (live_id.clone(), live.clone()),
        (withdrawn_id.clone(), legacy_tombstone),
    ]);

    assert_eq!(compact_loaded_withdrawn_tombstones(&mut groups), 1);
    assert_eq!(
        compact_loaded_withdrawn_tombstones(&mut groups),
        0,
        "compaction is idempotent"
    );

    let compacted = groups.get(&withdrawn_id).expect("withdrawn tombstone");
    assert_eq!(compacted.commit_log.len(), 1);
    assert_eq!(compacted.commit_log[0].commit, withdrawal_commit);
    assert!(compacted.commit_log[0].roster_root_consistent());

    let untouched_live = groups.get(&live_id).expect("live group");
    assert_eq!(untouched_live.commit_log.len(), 5);
    assert_eq!(*untouched_live, live);
    Ok(())
}

#[tokio::test]
async fn downgrade_quarantine_placeholder_older_than_48h_survives_tombstone_expiry() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner_kp = state.agent.identity().agent_keypair();
    let now_ms = now_millis_u64();
    let old_ts = now_ms - 72 * HOUR_MS;

    let mut unsupported = build_multi_commit_group(owner_kp, "m7-issue1604-quarantine", old_ts, 1)?;
    unsupported.updated_at = old_ts;
    let quarantined_id = unsupported.stable_group_id().to_string();

    let mut normal_expired =
        build_multi_commit_group(owner_kp, "m7-normal-expired-alongside-1604", old_ts, 1)?;
    normal_expired.seal_withdrawal(owner_kp, now_ms - 49 * HOUR_MS)?;
    let normal_expired_id = normal_expired.stable_group_id().to_string();

    let mut odd_json = serde_json::to_value(&unsupported)?;
    odd_json["policy"]["read_access"] = "future_read_mode_v99".into();
    let saved = serde_json::json!({
        quarantined_id.clone(): odd_json,
        normal_expired_id.clone(): serde_json::to_value(&normal_expired)?,
    });
    tokio::fs::write(&state.named_groups_path, serde_json::to_vec(&saved)?).await?;

    let mut loaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert_eq!(compact_loaded_withdrawn_tombstones(&mut loaded), 0);
    let placeholder = loaded
        .get(&quarantined_id)
        .expect("#1604 placeholder loaded");
    assert!(placeholder.withdrawn);
    assert!(placeholder.downgrade_quarantined);
    assert_eq!(
        placeholder.updated_at, old_ts,
        "quarantine exemption must not rely on bumping updated_at"
    );

    let outcome = persist_named_groups_mutation(&state, |groups| {
        *groups = loaded.clone();
        true
    })
    .await?;
    assert_eq!(outcome, AtomicWriteOutcome::Durable);

    // Reload after the placeholder itself has been saved (no Unknown variant left on disk)
    // to prove the persisted downgrade_quarantined marker still exempts it across restarts.
    let reloaded_before_expiry =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(
        reloaded_before_expiry
            .get(&quarantined_id)
            .expect("persisted placeholder")
            .downgrade_quarantined
    );
    {
        let mut groups = state.named_groups.write().await;
        *groups = reloaded_before_expiry;
    }

    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, now_ms).await,
        1,
        "only the ordinary >48h withdrawn tombstone expires; the #1604 placeholder survives"
    );

    let mem = state.named_groups.read().await;
    assert!(!mem.contains_key(&normal_expired_id));
    let kept = mem
        .get(&quarantined_id)
        .expect("#1604 placeholder must survive tombstone expiry");
    assert!(kept.withdrawn);
    assert!(kept.downgrade_quarantined);
    assert_eq!(kept.updated_at, old_ts);
    drop(mem);

    let reloaded_after_expiry =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(!reloaded_after_expiry.contains_key(&normal_expired_id));
    let disk_kept = reloaded_after_expiry
        .get(&quarantined_id)
        .expect("#1604 placeholder must stay on disk after expiry");
    assert!(disk_kept.withdrawn);
    assert!(disk_kept.downgrade_quarantined);

    let app = m7_router(&state);
    let session = state.sessions.issue();
    let pre_downgrade_card = unsupported
        .to_signed_group_card_at(owner_kp, now_ms)?
        .expect("public card");
    let (imp_status, _) = post_json(
        &app,
        &session,
        "/groups/cards/import",
        serde_json::to_value(&pre_downgrade_card)?,
    )
    .await?;
    assert_eq!(
        imp_status,
        StatusCode::CONFLICT,
        "surviving #1604 placeholder must keep blocking card reinstall"
    );
    Ok(())
}

#[tokio::test]
async fn legacy_unmarked_downgrade_quarantine_placeholder_survives_upgrade_reload_and_expiry(
) -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner_kp = state.agent.identity().agent_keypair();
    let now_ms = now_millis_u64();
    let old_ts = now_ms - 72 * HOUR_MS;

    // Simulate a #1604 placeholder saved by v0.49.0–v0.73.0: default policy,
    // empty commit_log, withdrawn = true, no downgrade_quarantined marker, and
    // no Unknown variants remaining on disk.
    let mut original_live =
        build_multi_commit_group(owner_kp, "m7-legacy-unmarked-1604", old_ts, 2)?;
    original_live.updated_at = old_ts;
    let legacy_id = original_live.stable_group_id().to_string();
    let mut unmarked_placeholder = legacy_safe_placeholder(&original_live);
    unmarked_placeholder.withdrawn = true;
    unmarked_placeholder.downgrade_quarantined = false;

    let placeholder_json = serde_json::to_value(&unmarked_placeholder)?;
    assert!(
        placeholder_json.get("downgrade_quarantined").is_none(),
        "pre-M7 saved placeholder must have no downgrade_quarantined field on disk"
    );

    // An ordinary PrivateSecure (GroupPolicy::default()) withdrawn tombstone has
    // a withdrawn commit in commit_log, so it must NOT be backfilled and must expire.
    let mut ordinary_hidden = GroupInfo::with_policy(
        "Ordinary Hidden".to_string(),
        "hidden".to_string(),
        owner_kp.agent_id(),
        hex::encode(blake3::hash(b"m7-ordinary-hidden-expired").as_bytes()),
        x0x::groups::GroupPolicy::default(),
    );
    ordinary_hidden.seal_commit(owner_kp, old_ts)?;
    ordinary_hidden.seal_withdrawal(owner_kp, now_ms - 49 * HOUR_MS)?;
    let ordinary_hidden_id = ordinary_hidden.stable_group_id().to_string();

    // A public card-only withdrawal stub has no commit_log but non-default policy,
    // so it must NOT be backfilled and must expire.
    let mut card_stub = build_multi_commit_group(owner_kp, "m7-card-stub-expired", old_ts, 0)?;
    card_stub.withdrawn = true;
    card_stub.commit_log.clear();
    card_stub.shared_secret = None;
    card_stub.updated_at = now_ms - 49 * HOUR_MS;
    let card_stub_id = card_stub.stable_group_id().to_string();

    let saved = serde_json::json!({
        legacy_id.clone(): placeholder_json,
        ordinary_hidden_id.clone(): serde_json::to_value(&ordinary_hidden)?,
        card_stub_id.clone(): serde_json::to_value(&card_stub)?,
    });
    tokio::fs::write(&state.named_groups_path, serde_json::to_vec(&saved)?).await?;

    let mut loaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert_eq!(compact_loaded_withdrawn_tombstones(&mut loaded), 0);

    let backfilled = loaded
        .get(&legacy_id)
        .expect("legacy unmarked #1604 placeholder loaded");
    assert!(backfilled.withdrawn);
    assert!(
        backfilled.downgrade_quarantined,
        "load must backfill downgrade_quarantined on unmarked v0.49–v0.73 placeholders"
    );
    assert_eq!(backfilled.updated_at, old_ts);
    assert_eq!(backfilled.state_hash, original_live.state_hash);
    assert!(
        !loaded[&ordinary_hidden_id].downgrade_quarantined,
        "ordinary PrivateSecure tombstone with withdrawal commit must not be marked"
    );
    assert!(
        !loaded[&card_stub_id].downgrade_quarantined,
        "public card-only withdrawal stub must not be marked"
    );

    {
        let mut groups = state.named_groups.write().await;
        *groups = loaded;
    }

    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, now_ms).await,
        2,
        "ordinary hidden tombstone and public card stub expire; legacy #1604 placeholder survives"
    );

    {
        let groups = state.named_groups.read().await;
        assert!(!groups.contains_key(&ordinary_hidden_id));
        assert!(!groups.contains_key(&card_stub_id));
        let kept = groups
            .get(&legacy_id)
            .expect("legacy #1604 placeholder must survive expiry");
        assert!(kept.withdrawn);
        assert!(kept.downgrade_quarantined);
        assert_eq!(kept.updated_at, old_ts);
        assert_eq!(kept.state_hash, original_live.state_hash);
    }

    let reloaded_after_expiry =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(!reloaded_after_expiry.contains_key(&ordinary_hidden_id));
    assert!(!reloaded_after_expiry.contains_key(&card_stub_id));
    let disk_kept = reloaded_after_expiry
        .get(&legacy_id)
        .expect("legacy #1604 placeholder must remain on disk after expiry");
    assert!(disk_kept.withdrawn);
    assert!(disk_kept.downgrade_quarantined);
    assert_eq!(disk_kept.updated_at, old_ts);

    let app = m7_router(&state);
    let session = state.sessions.issue();
    let pre_downgrade_card = original_live
        .to_signed_group_card_at(owner_kp, now_ms)?
        .expect("public card");
    let (imp_status, _) = post_json(
        &app,
        &session,
        "/groups/cards/import",
        serde_json::to_value(&pre_downgrade_card)?,
    )
    .await?;
    assert_eq!(
        imp_status,
        StatusCode::CONFLICT,
        "surviving legacy #1604 placeholder must keep blocking card reinstall"
    );
    Ok(())
}

#[tokio::test]
async fn default_policy_withdrawn_tombstone_with_only_pre_withdrawal_commits_compacts_and_expires(
) -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner_kp = state.agent.identity().agent_keypair();
    let now_ms = now_millis_u64();
    let old_ts = now_ms - 55 * HOUR_MS;

    // A GroupPolicy::default() (PrivateSecure) withdrawn record holding only
    // pre-withdrawal commits plus non-terminal caches must NOT be marked
    // downgrade_quarantined; it must compact and expire after 48h.
    let mut pre_commit_tombstone = GroupInfo::with_policy(
        "Pre-Commit Tombstone".to_string(),
        "initial".to_string(),
        owner_kp.agent_id(),
        hex::encode(blake3::hash(b"m7-default-pre-withdrawal-commits").as_bytes()),
        x0x::groups::GroupPolicy::default(),
    );
    pre_commit_tombstone.shared_secret = Some(vec![0x7c; 32]);
    pre_commit_tombstone.seal_commit(owner_kp, old_ts)?;
    pre_commit_tombstone.description = "rev-2".to_string();
    pre_commit_tombstone.seal_commit(owner_kp, old_ts + 1_000)?;
    let tombstone_id = pre_commit_tombstone.stable_group_id().to_string();

    let req = x0x::groups::JoinRequest::new(
        tombstone_id.clone(),
        hex::encode(blake3::hash(b"requester").as_bytes()),
        Some("let me in".to_string()),
        old_ts + 2_000,
    );
    pre_commit_tombstone
        .join_requests
        .insert(req.request_id.clone(), req);
    pre_commit_tombstone
        .issued_invite_secrets
        .insert("legacy-invite-secret".to_string());
    pre_commit_tombstone.record_issued_invite(
        "structured-invite-secret".to_string(),
        old_ts / 1_000,
        (old_ts + HOUR_MS) / 1_000,
        GroupRole::Member,
    );
    pre_commit_tombstone.withdrawn = true;
    pre_commit_tombstone.updated_at = now_ms - 49 * HOUR_MS;
    assert_eq!(pre_commit_tombstone.commit_log.len(), 2);
    assert!(pre_commit_tombstone
        .commit_log
        .iter()
        .all(|rc| !rc.commit.withdrawn));

    let saved = serde_json::json!({
        tombstone_id.clone(): serde_json::to_value(&pre_commit_tombstone)?,
    });
    tokio::fs::write(&state.named_groups_path, serde_json::to_vec(&saved)?).await?;

    let mut loaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    let loaded_entry = loaded.get_mut(&tombstone_id).expect("tombstone loaded");
    assert!(
        !loaded_entry.downgrade_quarantined,
        "default-policy tombstone with only pre-withdrawal commits must not be backfilled"
    );
    let user_kp = x0x::identity::UserKeypair::generate()?;
    let cert = x0x::identity::AgentCertificate::issue(&user_kp, owner_kp)?;
    loaded_entry.displaced_certificates.insert(
        "displaced-digest".to_string(),
        x0x::groups::cert_rebind::RetainedCertificate {
            certificate: cert,
            retained_seq: 1,
        },
    );

    assert_eq!(
        compact_loaded_withdrawn_tombstones(&mut loaded),
        1,
        "default-policy tombstone with pre-withdrawal commits must compact"
    );
    let compacted = loaded.get(&tombstone_id).expect("compacted tombstone");
    assert!(compacted.commit_log.is_empty());
    assert!(compacted.shared_secret.is_none());
    assert!(compacted.join_requests.is_empty());
    assert!(compacted.issued_invite_secrets.is_empty());
    assert!(compacted.issued_invites.is_empty());
    assert!(compacted.displaced_certificates.is_empty());
    assert!(!compacted.downgrade_quarantined);

    // Persisting the now-commitless compacted tombstone and reloading across a
    // restart must STILL keep it unmarked so it expires after 48h.
    let outcome = persist_named_groups_mutation(&state, |groups| {
        *groups = loaded.clone();
        true
    })
    .await?;
    assert_eq!(outcome, AtomicWriteOutcome::Durable);

    let reloaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    let after_restart = reloaded
        .get(&tombstone_id)
        .expect("reloaded compacted tombstone");
    assert!(after_restart.withdrawn);
    assert!(after_restart.commit_log.is_empty());
    assert!(
        !after_restart.downgrade_quarantined,
        "compacted default-policy tombstone must not flip to downgrade_quarantined on restart"
    );

    {
        let mut groups = state.named_groups.write().await;
        *groups = reloaded;
    }
    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, now_ms).await,
        1,
        "default-policy tombstone with only pre-withdrawal commits must expire after 48h"
    );
    assert!(!state.named_groups.read().await.contains_key(&tombstone_id));
    let on_disk =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(!on_disk.contains_key(&tombstone_id));
    Ok(())
}

#[tokio::test]
async fn post_m7_commitless_default_policy_tombstone_stays_unmarked_across_restart_and_expires(
) -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner_kp = state.agent.identity().agent_keypair();
    let now_ms = now_millis_u64();
    let expired_ts = now_ms - 49 * HOUR_MS;

    // 1) Post-M7 GSS default-policy tombstone retained without any commit in commit_log.
    let mut gss_commitless = GroupInfo::with_policy(
        "Commitless GSS".to_string(),
        "desc".to_string(),
        owner_kp.agent_id(),
        hex::encode(blake3::hash(b"m7-post-commitless-gss").as_bytes()),
        x0x::groups::GroupPolicy::default(),
    );
    gss_commitless.updated_at = expired_ts;
    let gss_id = gss_commitless.stable_group_id().to_string();
    assert!(
        retain_withdrawn_group_tombstone(&state, &gss_id, gss_commitless, "test_commitless_gss")
            .await
    );

    // 2) Post-M7 TreeKEM default-policy tombstone retained without any commit in commit_log.
    let mut treekem_commitless = GroupInfo::with_policy(
        "Commitless TreeKEM".to_string(),
        "desc".to_string(),
        owner_kp.agent_id(),
        hex::encode(blake3::hash(b"m7-post-commitless-treekem").as_bytes()),
        x0x::groups::GroupPolicy::default(),
    );
    treekem_commitless.secure_plane = x0x::mls::SecureGroupPlane::TreeKem;
    treekem_commitless.security_binding = Some("treekem:epoch=0".to_string());
    treekem_commitless.updated_at = expired_ts;
    let treekem_id = treekem_commitless.stable_group_id().to_string();
    assert!(
        retain_withdrawn_group_tombstone(
            &state,
            &treekem_id,
            treekem_commitless,
            "test_commitless_treekem",
        )
        .await
    );

    // 3) Post-M7 default-policy tombstone populated via apply_withdrawn_group_card_to_group_info
    // (empty commit_log, non-empty roster with owner).
    let mut card_source = GroupInfo::with_policy(
        "Commitless Card".to_string(),
        "desc".to_string(),
        owner_kp.agent_id(),
        hex::encode(blake3::hash(b"m7-post-commitless-card").as_bytes()),
        x0x::groups::GroupPolicy::default(),
    );
    card_source.withdrawn = true;
    card_source.state_revision = 2;
    card_source.updated_at = expired_ts;
    let card = card_source
        .to_signed_group_card_at(owner_kp, expired_ts)?
        .expect("withdrawn card");
    let mut card_target = GroupInfo::with_policy(
        "Commitless Card".to_string(),
        "old".to_string(),
        owner_kp.agent_id(),
        card_source.mls_group_id.clone(),
        x0x::groups::GroupPolicy::default(),
    );
    card_target.state_revision = 1;
    card_target.updated_at = expired_ts - HOUR_MS;
    assert!(apply_withdrawn_group_card_to_group_info(
        &mut card_target,
        &card
    ));
    let card_id = card_target.stable_group_id().to_string();
    assert!(
        retain_withdrawn_group_tombstone(&state, &card_id, card_target, "test_commitless_card")
            .await
    );

    // Simulate daemon restart: none of these post-M7 commitless default-policy
    // tombstones may be promoted to downgrade_quarantined.
    let reloaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    for id in [&gss_id, &treekem_id, &card_id] {
        let info = reloaded.get(id).expect("post-M7 tombstone persisted");
        assert!(info.withdrawn);
        assert!(info.commit_log.is_empty());
        assert!(
            !info.downgrade_quarantined,
            "post-M7 commitless default-policy tombstone {id} must not be marked downgrade_quarantined on restart"
        );
    }

    {
        let mut groups = state.named_groups.write().await;
        *groups = reloaded;
    }
    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, now_ms).await,
        3,
        "all three post-M7 commitless default-policy tombstones must expire after 48h"
    );
    let on_disk =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    for id in [&gss_id, &treekem_id, &card_id] {
        assert!(!state.named_groups.read().await.contains_key(id));
        assert!(!on_disk.contains_key(id));
    }
    Ok(())
}

#[tokio::test]
async fn legacy_restarted_downgrade_quarantine_placeholder_with_backup_survives_upgrade_and_expiry(
) -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner_kp = state.agent.identity().agent_keypair();
    let now_ms = now_millis_u64();
    let old_ts = now_ms - 72 * HOUR_MS;

    // Simulate a v0.49.0-v0.73.0 install that:
    // 1) quarantined an unsupported group and wrote *.unsupported-1604-*.bak,
    // 2) saved the placeholder, then restarted on v0.49.0-v0.73.0 (so
    //    migrate_from_v1 populated the synthetic creator-only roster and
    //    gss:epoch=0 binding) and saved named_groups.json again before M7 upgrade.
    let mut original_live =
        build_multi_commit_group(owner_kp, "m7-legacy-restarted-1604", old_ts, 1)?;
    original_live.updated_at = old_ts;
    let legacy_id = original_live.stable_group_id().to_string();

    let mut backup_entry = serde_json::to_value(&original_live)?;
    backup_entry["policy"]["read_access"] = "future_read_mode_v99".into();
    let backup_bytes = serde_json::to_vec(&serde_json::json!({
        legacy_id.clone(): backup_entry,
    }))?;
    let backup_path = unsupported_backup_path(&state.named_groups_path, &backup_bytes);
    tokio::fs::write(&backup_path, &backup_bytes).await?;

    let mut resaved_placeholder = legacy_safe_placeholder(&original_live);
    resaved_placeholder.withdrawn = true;
    resaved_placeholder.downgrade_quarantined = false;
    resaved_placeholder.migrate_from_v1();

    // An unrelated post-M7 commitless default-policy tombstone alongside it
    // (not in the #1604 backup) must still remain unmarked and expire.
    let mut unrelated = GroupInfo::with_policy(
        "Unrelated Commitless".to_string(),
        "desc".to_string(),
        owner_kp.agent_id(),
        hex::encode(blake3::hash(b"m7-unrelated-commitless-beside-bak").as_bytes()),
        x0x::groups::GroupPolicy::default(),
    );
    unrelated.withdrawn = true;
    unrelated.shared_secret = None;
    unrelated.updated_at = now_ms - 49 * HOUR_MS;
    let unrelated_id = unrelated.stable_group_id().to_string();

    let saved = serde_json::json!({
        legacy_id.clone(): serde_json::to_value(&resaved_placeholder)?,
        unrelated_id.clone(): serde_json::to_value(&unrelated)?,
    });
    tokio::fs::write(&state.named_groups_path, serde_json::to_vec(&saved)?).await?;

    let loaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(
        loaded[&legacy_id].downgrade_quarantined,
        "restarted/resaved legacy #1604 placeholder backed by *.unsupported-1604-*.bak must be backfilled"
    );
    assert!(
        !loaded[&unrelated_id].downgrade_quarantined,
        "unrelated commitless tombstone absent from #1604 backup must not be backfilled"
    );

    {
        let mut groups = state.named_groups.write().await;
        *groups = loaded;
    }
    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, now_ms).await,
        1
    );
    assert!(state.named_groups.read().await.contains_key(&legacy_id));
    assert!(!state.named_groups.read().await.contains_key(&unrelated_id));
    Ok(())
}

#[tokio::test]
async fn healthy_bystander_in_1604_backup_still_expires_after_becoming_commitless_tombstone(
) -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner_kp = state.agent.identity().agent_keypair();
    let now_ms = now_millis_u64();
    let old_ts = now_ms - 72 * HOUR_MS;
    let default_policy = x0x::groups::GroupPolicy::default();

    let mut unsupported =
        build_multi_commit_group(owner_kp, "m7-bystander-1604-unsupported", old_ts, 1)?;
    unsupported.updated_at = old_ts;
    let unsupported_id = unsupported.stable_group_id().to_string();

    let mut healthy_bystander = GroupInfo::with_policy(
        "Healthy Bystander".to_string(),
        "desc".to_string(),
        owner_kp.agent_id(),
        hex::encode(blake3::hash(b"m7-healthy-bystander-in-1604-bak").as_bytes()),
        default_policy.clone(),
    );
    healthy_bystander.migrate_from_v1();
    healthy_bystander.updated_at = old_ts;
    let healthy_bystander_id = healthy_bystander.stable_group_id().to_string();

    let mut commits_bystander = GroupInfo::with_policy(
        "Commits Bystander".to_string(),
        "desc".to_string(),
        owner_kp.agent_id(),
        hex::encode(blake3::hash(b"m7-commits-bystander-in-1604-bak").as_bytes()),
        default_policy.clone(),
    );
    commits_bystander.migrate_from_v1();
    commits_bystander.seal_commit(owner_kp, old_ts)?;
    commits_bystander.withdrawn = true;
    commits_bystander.shared_secret = None;
    commits_bystander.updated_at = now_ms - 49 * HOUR_MS;
    let commits_bystander_id = commits_bystander.stable_group_id().to_string();

    let mut unsupported_json = serde_json::to_value(&unsupported)?;
    unsupported_json["policy"]["read_access"] = "future_read_mode_v99".into();
    let backup_bytes = serde_json::to_vec(&serde_json::json!({
        unsupported_id.clone(): unsupported_json,
        healthy_bystander_id.clone(): serde_json::to_value(&healthy_bystander)?,
        commits_bystander_id.clone(): serde_json::to_value(&commits_bystander)?,
    }))?;
    let backup_path = unsupported_backup_path(&state.named_groups_path, &backup_bytes);
    tokio::fs::write(&backup_path, &backup_bytes).await?;

    let mut resaved_placeholder = legacy_safe_placeholder(&unsupported);
    resaved_placeholder.withdrawn = true;
    resaved_placeholder.downgrade_quarantined = false;
    resaved_placeholder.migrate_from_v1();

    let mut healthy_later_tombstone = healthy_bystander.clone();
    healthy_later_tombstone.withdrawn = true;
    healthy_later_tombstone.shared_secret = None;
    healthy_later_tombstone.updated_at = now_ms - 49 * HOUR_MS;
    assert!(
        is_post_migrate_legacy_downgrade_quarantine_candidate(
            &healthy_later_tombstone,
            &default_policy,
        ),
        "healthy bystander must match post-migration candidate shape once it becomes a commitless tombstone"
    );

    let mut commits_later_tombstone = commits_bystander.clone();
    commits_later_tombstone.compact_withdrawn_tombstone();
    assert!(
        is_post_migrate_legacy_downgrade_quarantine_candidate(
            &commits_later_tombstone,
            &default_policy,
        ),
        "withdrawn bystander compacted from pre-withdrawal commits must match post-migration candidate shape"
    );

    let saved = serde_json::json!({
        unsupported_id.clone(): serde_json::to_value(&resaved_placeholder)?,
        healthy_bystander_id.clone(): serde_json::to_value(&healthy_later_tombstone)?,
        commits_bystander_id.clone(): serde_json::to_value(&commits_later_tombstone)?,
    });
    tokio::fs::write(&state.named_groups_path, serde_json::to_vec(&saved)?).await?;

    let loaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(
        loaded[&unsupported_id].downgrade_quarantined,
        "actual unsupported group from #1604 backup must still be backfilled"
    );
    assert!(
        !loaded[&healthy_bystander_id].downgrade_quarantined,
        "healthy creator-only default-policy bystander in #1604 backup must not be marked downgrade_quarantined"
    );
    assert!(
        !loaded[&commits_bystander_id].downgrade_quarantined,
        "withdrawn bystander with commits in #1604 backup must not be marked downgrade_quarantined"
    );

    {
        let mut groups = state.named_groups.write().await;
        *groups = loaded;
    }
    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, now_ms).await,
        2,
        "both bystander tombstones must expire after 48h while the real #1604 placeholder survives"
    );
    assert!(state
        .named_groups
        .read()
        .await
        .contains_key(&unsupported_id));
    assert!(!state
        .named_groups
        .read()
        .await
        .contains_key(&healthy_bystander_id));
    assert!(!state
        .named_groups
        .read()
        .await
        .contains_key(&commits_bystander_id));

    let on_disk =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(on_disk.contains_key(&unsupported_id));
    assert!(!on_disk.contains_key(&healthy_bystander_id));
    assert!(!on_disk.contains_key(&commits_bystander_id));
    Ok(())
}

#[tokio::test]
async fn tombstone_expiry_removes_treekem_journals_before_persisting_absence() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner_kp = state.agent.identity().agent_keypair();
    let now_ms = now_millis_u64();

    let mut clean = build_multi_commit_group(
        owner_kp,
        "m7-journal-clean-expire",
        now_ms - 55 * HOUR_MS,
        1,
    )?;
    clean.seal_withdrawal(owner_kp, now_ms - 49 * HOUR_MS)?;
    let clean_id = clean.stable_group_id().to_string();

    let mut blocked =
        build_multi_commit_group(owner_kp, "m7-journal-blocked", now_ms - 55 * HOUR_MS, 1)?;
    blocked.seal_withdrawal(owner_kp, now_ms - 49 * HOUR_MS)?;
    let blocked_id = blocked.stable_group_id().to_string();

    let outcome = persist_named_groups_mutation(&state, |groups| {
        groups.insert(clean_id.clone(), clean.clone());
        groups.insert(blocked_id.clone(), blocked.clone());
        true
    })
    .await?;
    assert_eq!(outcome, AtomicWriteOutcome::Durable);

    let clean_journal = state.treekem_dir.join(format!("{clean_id}.journal"));
    let clean_hsjournal = state.treekem_dir.join(format!("{clean_id}.hsjournal"));
    tokio::fs::write(&clean_journal, b"stale-journal").await?;
    tokio::fs::write(&clean_hsjournal, b"stale-hsjournal").await?;

    // A non-empty directory at the journal path makes unlink fail, proving
    // expiry refuses to persist absence while a journal cannot be removed.
    let blocked_journal = state.treekem_dir.join(format!("{blocked_id}.journal"));
    tokio::fs::create_dir_all(blocked_journal.join("nonempty")).await?;

    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, now_ms).await,
        1,
        "only the group whose TreeKEM journals unlinked cleanly may expire"
    );
    assert!(!state.named_groups.read().await.contains_key(&clean_id));
    assert!(!tokio::fs::try_exists(&clean_journal).await?);
    assert!(!tokio::fs::try_exists(&clean_hsjournal).await?);
    assert!(
        state.named_groups.read().await.contains_key(&blocked_id),
        "tombstone with unremovable journal must stay present in memory"
    );
    let reloaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(!reloaded.contains_key(&clean_id));
    assert!(
        reloaded.contains_key(&blocked_id),
        "tombstone with unremovable journal must stay present on disk"
    );

    // Once the journal can be unlinked, the next expiry pass removes it and expires the tombstone.
    tokio::fs::remove_dir_all(&blocked_journal).await?;
    tokio::fs::write(&blocked_journal, b"stale-journal-now-removable").await?;
    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, now_ms).await,
        1
    );
    assert!(!tokio::fs::try_exists(&blocked_journal).await?);
    assert!(!state.named_groups.read().await.contains_key(&blocked_id));
    Ok(())
}

#[tokio::test]
async fn retired_advertised_home_tombstone_survives_expiry_until_replacement_pointer_supersedes_it(
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = crate::server::routes::home::tests::owned_state(dir.path(), [0x67; 32]).await?;
    let owner_kp = state
        .agent
        .identity()
        .user_keypair()
        .expect("owned state has user key");
    let owner_id = owner_kp.user_id();
    let sync = state.owner_sync.as_ref().expect("owned state wires sync");
    crate::server::routes::sync::DaemonView::attach(sync, &state).await;

    crate::server::routes::home::provision_home(&state).await;
    let (advertised, _) = crate::server::routes::home::find_home(&state, &owner_id)
        .await
        .expect("initial Home provisioned");

    sync.store()
        .mint(
            crate::owner_sync::SyncKind::HomePointer,
            crate::owner_sync::HOME_POINTER_KEY,
            &crate::owner_sync::SyncValue::HomePointer {
                group_id: advertised.clone(),
                policy: crate::server::routes::home::home_policy(&owner_id),
                roster: vec![],
                primary_agent: hex::encode(state.agent.agent_id().as_bytes()),
                provisioned_at_ms: 1,
            },
            owner_kp,
            state.agent.machine_id(),
        )
        .await?;

    let app = m7_router(&state);
    let (w_status, w_body) = post_json(
        &app,
        &state.api_token,
        &format!("/groups/{advertised}/state/withdraw"),
        serde_json::json!({}),
    )
    .await?;
    assert_eq!(w_status, StatusCode::OK, "Home withdraw failed: {w_body}");

    let withdrawn_at = state
        .named_groups
        .read()
        .await
        .get(&advertised)
        .expect("withdrawn Home tombstone present")
        .updated_at;

    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, withdrawn_at + 49 * HOUR_MS).await,
        0,
        "retired Home tombstone must not expire while stored Home pointer still names it"
    );
    assert!(
        state
            .named_groups
            .read()
            .await
            .get(&advertised)
            .is_some_and(|info| info.withdrawn),
        "retired Home tombstone must remain in memory"
    );
    assert!(
        crate::server::routes::home::effective_canonical_home(&state)
            .await
            .is_none(),
        "stored pointer to retired Home must stay overridden after expiry pass"
    );

    crate::server::routes::home::provision_home(&state).await;
    let (replacement, replacement_info) = crate::server::routes::home::find_home(&state, &owner_id)
        .await
        .expect("replacement Home must be provisioned after expiry pass");
    assert_ne!(replacement, advertised);
    assert!(!replacement_info.withdrawn);

    let replacement_pointer = crate::owner_sync::SyncValue::HomePointer {
        group_id: replacement.clone(),
        policy: replacement_info.policy.clone(),
        roster: vec![],
        primary_agent: hex::encode(state.agent.agent_id().as_bytes()),
        provisioned_at_ms: withdrawn_at + 50 * HOUR_MS,
    };
    assert!(
        sync.should_mint_home_pointer(&replacement_pointer).await,
        "replacement Home pointer must be mintable over the older retired Home pointer"
    );

    sync.store()
        .mint(
            crate::owner_sync::SyncKind::HomePointer,
            crate::owner_sync::HOME_POINTER_KEY,
            &replacement_pointer,
            owner_kp,
            state.agent.machine_id(),
        )
        .await?;
    assert_eq!(
        sync.canonical_home()
            .await
            .map(|home| home.group_id)
            .as_deref(),
        Some(replacement.as_str())
    );

    assert_eq!(
        expire_withdrawn_group_tombstones_at(&state, withdrawn_at + 49 * HOUR_MS).await,
        1,
        "once superseded by the replacement Home pointer, the old retired Home tombstone expires"
    );
    assert!(!state.named_groups.read().await.contains_key(&advertised));
    assert!(state.named_groups.read().await.contains_key(&replacement));
    let on_disk =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(!on_disk.contains_key(&advertised));
    assert!(on_disk.contains_key(&replacement));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tombstone_expiry_linearizes_home_pointer_commits_via_canonical_home_gate() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = crate::server::routes::home::tests::owned_state(dir.path(), [0x68; 32]).await?;
    let owner_id = state
        .agent
        .identity()
        .user_keypair()
        .expect("owned state has user key")
        .user_id();
    let sync = state.owner_sync.as_ref().expect("owned state wires sync");
    crate::server::routes::sync::DaemonView::attach(sync, &state).await;

    crate::server::routes::home::provision_home(&state).await;
    let (home_id, _) = crate::server::routes::home::find_home(&state, &owner_id)
        .await
        .expect("initial Home provisioned");

    let app = m7_router(&state);
    let (w_status, w_body) = post_json(
        &app,
        &state.api_token,
        &format!("/groups/{home_id}/state/withdraw"),
        serde_json::json!({}),
    )
    .await?;
    assert_eq!(w_status, StatusCode::OK, "Home withdraw failed: {w_body}");

    let withdrawn_at = state
        .named_groups
        .read()
        .await
        .get(&home_id)
        .expect("withdrawn Home tombstone present")
        .updated_at;

    // Park expiry inside `persist_named_groups_mutation` after it has acquired
    // `canonical_home_gate_read()`, the candidate membership lock, and
    // `named_groups_persistence_lock`. Polling `named_groups_persistence_lock`
    // (which persistence acquires blocking) avoids racing with expiry's
    // non-blocking `try_lock_owned()` on the membership lock.
    let gss_guard = state.gss_publication_gate.write().await;
    let membership_lock = group_membership_lock(&state, &home_id).await;

    let expiry_state = Arc::clone(&state);
    let expiry_task = tokio::spawn(async move {
        expire_withdrawn_group_tombstones_at(&expiry_state, withdrawn_at + 49 * HOUR_MS).await
    });

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while state.named_groups_persistence_lock.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("expiry should enter persist_named_groups_mutation and park on gss_publication_gate");
    assert!(
        membership_lock.try_lock().is_err(),
        "expiry must hold the candidate membership lock while persisting"
    );

    let mint_state = Arc::clone(&state);
    let mint_home_id = home_id.clone();
    let mut mint_task = tokio::spawn(async move {
        let owner_kp = mint_state
            .agent
            .identity()
            .user_keypair()
            .expect("owned state has user key");
        let owner_id = owner_kp.user_id();
        mint_state
            .owner_sync
            .as_ref()
            .expect("owned state wires sync")
            .store()
            .mint(
                crate::owner_sync::SyncKind::HomePointer,
                crate::owner_sync::HOME_POINTER_KEY,
                &crate::owner_sync::SyncValue::HomePointer {
                    group_id: mint_home_id,
                    policy: crate::server::routes::home::home_policy(&owner_id),
                    roster: vec![],
                    primary_agent: hex::encode(mint_state.agent.agent_id().as_bytes()),
                    provisioned_at_ms: 1,
                },
                owner_kp,
                mint_state.agent.machine_id(),
            )
            .await
    });

    let landed = tokio::time::timeout(std::time::Duration::from_millis(500), &mut mint_task).await;
    assert!(
        landed.is_err(),
        "HomePointer commit must wait on canonical_home_gate while expiry holds it across persist: {landed:?}"
    );
    assert!(
        sync.canonical_home().await.is_none(),
        "HomePointer register must remain empty while expiry holds canonical_home_gate"
    );

    drop(gss_guard);

    let expired = tokio::time::timeout(std::time::Duration::from_secs(5), expiry_task)
        .await
        .expect("expiry finishes once gss_publication_gate is released")?;
    assert_eq!(expired, 1);

    tokio::time::timeout(std::time::Duration::from_secs(5), mint_task)
        .await
        .expect("HomePointer commit unblocks once expiry drops canonical_home_gate")??;
    assert!(!state.named_groups.read().await.contains_key(&home_id));
    assert_eq!(
        sync.canonical_home()
            .await
            .map(|home| home.group_id)
            .as_deref(),
        Some(home_id.as_str())
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tombstone_expiry_waits_for_inflight_home_pointer_commit_before_locking_membership(
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = crate::server::routes::home::tests::owned_state(dir.path(), [0x69; 32]).await?;
    let owner_id = state
        .agent
        .identity()
        .user_keypair()
        .expect("owned state has user key")
        .user_id();
    let sync = state.owner_sync.as_ref().expect("owned state wires sync");
    crate::server::routes::sync::DaemonView::attach(sync, &state).await;

    crate::server::routes::home::provision_home(&state).await;
    let (home_id, _) = crate::server::routes::home::find_home(&state, &owner_id)
        .await
        .expect("initial Home provisioned");

    let app = m7_router(&state);
    let (w_status, w_body) = post_json(
        &app,
        &state.api_token,
        &format!("/groups/{home_id}/state/withdraw"),
        serde_json::json!({}),
    )
    .await?;
    assert_eq!(w_status, StatusCode::OK, "Home withdraw failed: {w_body}");

    let withdrawn_at = state
        .named_groups
        .read()
        .await
        .get(&home_id)
        .expect("withdrawn Home tombstone present")
        .updated_at;
    let membership_lock = group_membership_lock(&state, &home_id).await;

    let records_path = dir
        .path()
        .join(x0x_api::owner_quarantine::OWNER_SYNC_SUBDIR)
        .join("records.json");
    let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    crate::profile::journal_faults::pause_next_rename(&records_path, reached_tx, release_rx);

    let mint_state = Arc::clone(&state);
    let mint_home_id = home_id.clone();
    let mint_task = tokio::spawn(async move {
        let owner_kp = mint_state
            .agent
            .identity()
            .user_keypair()
            .expect("owned state has user key");
        let owner_id = owner_kp.user_id();
        mint_state
            .owner_sync
            .as_ref()
            .expect("owned state wires sync")
            .store()
            .mint(
                crate::owner_sync::SyncKind::HomePointer,
                crate::owner_sync::HOME_POINTER_KEY,
                &crate::owner_sync::SyncValue::HomePointer {
                    group_id: mint_home_id,
                    policy: crate::server::routes::home::home_policy(&owner_id),
                    roster: vec![],
                    primary_agent: hex::encode(mint_state.agent.agent_id().as_bytes()),
                    provisioned_at_ms: 1,
                },
                owner_kp,
                mint_state.agent.machine_id(),
            )
            .await
    });

    tokio::time::timeout(std::time::Duration::from_secs(5), reached_rx)
        .await
        .expect("HomePointer commit reaches records rename")
        .expect("rename pause signaled");

    let expiry_state = Arc::clone(&state);
    let mut expiry_task = tokio::spawn(async move {
        expire_withdrawn_group_tombstones_at(&expiry_state, withdrawn_at + 49 * HOUR_MS).await
    });

    let finished_early =
        tokio::time::timeout(std::time::Duration::from_millis(150), &mut expiry_task).await;
    assert!(
        finished_early.is_err(),
        "expiry must wait while a HomePointer commit holds canonical_home_gate: {finished_early:?}"
    );
    assert!(
        membership_lock.try_lock().is_ok(),
        "expiry must not take per-group membership locks while blocked behind canonical_home_gate"
    );

    let _ = release_tx.send(());
    tokio::time::timeout(std::time::Duration::from_secs(5), mint_task)
        .await
        .expect("HomePointer commit completes")??;
    let expired = tokio::time::timeout(std::time::Duration::from_secs(5), expiry_task)
        .await
        .expect("expiry finishes after HomePointer commit")?;
    assert_eq!(
        expired, 0,
        "expiry must observe the committed HomePointer and keep the retired Home tombstone"
    );
    assert!(
        state
            .named_groups
            .read()
            .await
            .get(&home_id)
            .is_some_and(|info| info.withdrawn),
        "retired Home tombstone must remain in memory"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tombstone_expiry_inserts_locks_and_prunes_missing_non_canonical_alias_lock() -> Result<()>
{
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner_kp = state.agent.identity().agent_keypair();
    let now_ms = now_millis_u64();

    let mut expired =
        build_multi_commit_group(owner_kp, "m7-alias-lock-expire", now_ms - 55 * HOUR_MS, 1)?;
    expired.seal_withdrawal(owner_kp, now_ms - 49 * HOUR_MS)?;
    let stable_id = expired.stable_group_id().to_string();
    let alias_id = format!("alias-{stable_id}");

    let outcome = persist_named_groups_mutation(&state, |groups| {
        groups.insert(stable_id.clone(), expired.clone());
        groups.insert(alias_id.clone(), expired.clone());
        true
    })
    .await?;
    assert_eq!(outcome, AtomicWriteOutcome::Durable);

    {
        let locks = state.group_membership_locks.read().await;
        assert!(!locks.contains_key(&stable_id));
        assert!(!locks.contains_key(&alias_id));
    }

    let gss_guard = state.gss_publication_gate.write().await;
    let expiry_state = Arc::clone(&state);
    let expiry_task =
        tokio::spawn(
            async move { expire_withdrawn_group_tombstones_at(&expiry_state, now_ms).await },
        );

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while state.named_groups_persistence_lock.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("expiry should park in persist_named_groups_mutation");

    let alias_lock = group_membership_lock(&state, &alias_id).await;
    assert!(
        alias_lock.try_lock().is_err(),
        "expiry must insert and hold missing non-canonical alias lock during expiry"
    );
    drop(alias_lock);
    drop(gss_guard);

    let expired_count = tokio::time::timeout(std::time::Duration::from_secs(5), expiry_task)
        .await
        .expect("expiry completes after releasing gss_publication_gate")?;
    assert_eq!(expired_count, 1);

    let locks = state.group_membership_locks.read().await;
    assert!(!locks.contains_key(&stable_id));
    assert!(!locks.contains_key(&alias_id));
    Ok(())
}
