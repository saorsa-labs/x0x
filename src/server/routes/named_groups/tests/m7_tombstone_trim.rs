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

    // In-memory tombstone is compacted to the single final withdrawal commit.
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

    // Persisted disk state matches the compacted tombstone.
    let reloaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    let on_disk = reloaded
        .get(&group_id)
        .expect("compacted tombstone persisted on disk");
    assert!(on_disk.withdrawn);
    assert_eq!(on_disk.commit_log.len(), 1);
    assert_eq!(on_disk.commit_log[0].commit, final_retained.commit);

    // GET /groups/:id/state still reports the exact verified terminal state.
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

    // GET /groups/:id/state/commits serves only the final withdrawal commit and verifies it.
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

    // 1. Live group untouched even when its updated_at is older than 48h.
    let live = build_multi_commit_group(owner_kp, "m7-live", now_ms - 72 * HOUR_MS, 3)?;
    let live_id = live.stable_group_id().to_string();
    assert_eq!(live.commit_log.len(), 4);

    // 2. Withdrawn tombstone right at the 48h boundary (must NOT expire yet).
    let mut fresh = build_multi_commit_group(owner_kp, "m7-fresh-48h", now_ms - 50 * HOUR_MS, 2)?;
    fresh.seal_withdrawal(owner_kp, now_ms - 48 * HOUR_MS)?;
    let fresh_id = fresh.stable_group_id().to_string();
    assert_eq!(fresh.commit_log.len(), 1);

    // 3. Withdrawn tombstone older than 48h (stored under two aliases + card cache + lock).
    let mut expired =
        build_multi_commit_group(owner_kp, "m7-expired-49h", now_ms - 55 * HOUR_MS, 2)?;
    expired.seal_withdrawal(owner_kp, now_ms - 48 * HOUR_MS - 1)?;
    let expired_id = expired.stable_group_id().to_string();
    let expired_alias = format!("alias-{expired_id}");
    assert_eq!(expired.commit_log.len(), 1);

    // 4. Another expired tombstone whose membership lock is actively held (lock must not be pruned).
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

    // Seed card cache and membership locks for expired groups.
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

    let disk_size_before = tokio::fs::metadata(&state.named_groups_path).await?.len();

    let expired_count = expire_withdrawn_group_tombstones_at(&state, now_ms).await;
    assert_eq!(expired_count, 2, "only the two >48h tombstones expire");

    let disk_size_after = tokio::fs::metadata(&state.named_groups_path).await?.len();
    assert!(
        disk_size_after < disk_size_before,
        "named_groups.json must shrink after tombstone expiry ({disk_size_after} < {disk_size_before})"
    );

    // Memory checks.
    {
        let groups = state.named_groups.read().await;
        assert!(!groups.contains_key(&expired_id));
        assert!(!groups.contains_key(&expired_alias));
        assert!(!groups.contains_key(&held_lock_id));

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

    // Auxiliary cache and lock cleanup checks.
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
            locks.contains_key(&held_lock_id),
            "held membership lock (strong_count > 1) must not be pruned"
        );
    }
    drop(held_lock);

    // Disk persistence consistency check.
    let reloaded =
        load_named_groups_merged(&state.named_groups_path, &state.home_suite_groups_path).await?;
    assert!(!reloaded.contains_key(&expired_id));
    assert!(!reloaded.contains_key(&expired_alias));
    assert!(!reloaded.contains_key(&held_lock_id));
    assert!(reloaded.contains_key(&fresh_id));
    assert_eq!(
        reloaded
            .get(&live_id)
            .expect("live group on disk")
            .commit_log
            .len(),
        4
    );

    // Expired tombstone returns 404 on /state and /state/commits; fresh tombstone still verifies.
    let app = m7_router(&state);
    let session = state.sessions.issue();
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
