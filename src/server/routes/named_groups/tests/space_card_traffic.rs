//! v0.68 public Space card traffic: who publishes a card, how often, and
//! when a card or a deletion stops being announced.

use super::*;
use x0x::groups::{CardDelegation, DirectoryMessage, GroupInfo, GroupRole, ShardKind};
use x0x::identity::AgentKeypair;

const HOUR_MS: u64 = 60 * 60 * 1_000;

fn public_space(owner: &AgentKeypair, tag: &str) -> GroupInfo {
    let mut info = GroupInfo::with_policy(
        "Card traffic".to_string(),
        "fixture".to_string(),
        owner.agent_id(),
        hex::encode(blake3::hash(tag.as_bytes()).as_bytes()),
        x0x::groups::GroupPolicyPreset::PublicRequestSecure.to_policy(),
    );
    info.seal_commit(owner, now_millis_u64())
        .expect("seal the first head");
    info
}

fn card_at(info: &GroupInfo, signer: &AgentKeypair, now_ms: u64) -> x0x::groups::GroupCard {
    info.to_signed_group_card_at(signer, now_ms)
        .expect("sign card")
        .expect("listable card")
}

fn join_local(info: &mut GroupInfo, state: &AppState, role: GroupRole) {
    info.add_member(
        hex::encode(state.agent.agent_id().as_bytes()),
        role,
        Some(hex::encode(info.creator.as_bytes())),
        None,
    );
}

fn delegate_to_local(info: &mut GroupInfo, state: &AppState, owner: &AgentKeypair) {
    info.card_delegation = Some(
        CardDelegation::mint(
            owner,
            info.stable_group_id(),
            &hex::encode(state.agent.agent_id().as_bytes()),
            info.state_revision,
            now_millis_u64(),
            HOUR_MS,
        )
        .expect("mint delegation"),
    );
}

async fn hold(state: &AppState, info: &GroupInfo) -> String {
    let key = info.stable_group_id().to_string();
    state
        .named_groups
        .write()
        .await
        .insert(key.clone(), info.clone());
    key
}

async fn published(state: &AppState, id: &str) -> bool {
    state.directory_cache.read().await.get(id).is_some()
}

fn count(counter: &std::sync::atomic::AtomicU64) -> u64 {
    counter.load(std::sync::atomic::Ordering::Relaxed)
}

async fn networked_state(plane: &str) -> Result<(Arc<AppState>, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let agent = crate::server::push_bridges::tests::loopback_agent(dir.path(), plane).await;
    let state = secure_endpoint_test_state_at(dir.path(), Arc::new(agent)).await?;
    Ok((state, dir))
}

async fn next_message(subscription: &mut x0x::gossip::Subscription) -> Option<DirectoryMessage> {
    let message = tokio::time::timeout(Duration::from_secs(2), subscription.recv())
        .await
        .ok()??;
    DirectoryMessage::decode(&message.payload).ok()
}

#[tokio::test]
async fn an_expired_card_is_refused_on_every_ingest_path() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let info = public_space(&owner, "expired");
    let id = info.stable_group_id().to_string();
    let now = now_millis_u64();
    let expired = card_at(&info, &owner, now - 24 * HOUR_MS - 16 * 60_000);
    assert!(expired.is_expired_at(now));

    let verdict = admit_remote_group_card_for_state(
        &state,
        id.clone(),
        expired.clone(),
        None,
        "discovery",
        now,
    )
    .await;
    assert!(matches!(
        verdict.replacement,
        x0x::groups::directory::CardReplacement::Refused(
            x0x::groups::directory::CardRefusal::Expired
        )
    ));

    let shard = x0x::groups::shard_of(ShardKind::Id, &id);
    let message = |card: &x0x::groups::GroupCard| {
        DirectoryMessage::Card {
            card: Box::new(card.clone()),
        }
        .encode()
    };
    handle_directory_message(&state, ShardKind::Id, shard, &message(&expired), None).await;
    assert!(!published(&state, &id).await);

    let (status, body) = response_json(
        import_group_card(State(Arc::clone(&state)), Json(expired))
            .await
            .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.to_string().contains("card_expired"), "{body}");
    assert!(!state.named_groups.read().await.contains_key(&id));
    assert_eq!(
        count(&crate::bandwidth_stats::stats().card_refused_expired),
        3
    );

    let inside_allowance = card_at(&info, &owner, now - 24 * HOUR_MS - 5 * 60_000);
    handle_directory_message(
        &state,
        ShardKind::Id,
        shard,
        &message(&inside_allowance),
        None,
    )
    .await;
    assert!(
        published(&state, &id).await,
        "15 minutes of clock difference are allowed"
    );
    Ok(())
}

#[tokio::test]
async fn an_expired_card_leaves_the_listings_and_the_counts_show_it() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let now = now_millis_u64();
    let live = public_space(&owner, "live");
    let stale = public_space(&owner, "stale");
    {
        let mut cache = state.directory_cache.write().await;
        for (info, signed_at) in [(&live, now), (&stale, now - 25 * HOUR_MS)] {
            let card = card_at(info, &owner, signed_at);
            let shard = x0x::groups::shard_of(ShardKind::Id, &card.group_id);
            cache.insert_with_verified_trust(
                ShardKind::Id,
                shard,
                card.clone(),
                x0x::groups::CachedCardTrust::inferred_without_delegation(&card),
            );
        }
    }
    {
        let cached = state.directory_cache.read().await;
        assert!(cached.get(stale.stable_group_id()).is_some());
    }

    let (_, discover) = response_json(
        discover_groups(State(Arc::clone(&state)), Query(Vec::new()))
            .await
            .into_response(),
    )
    .await?;
    let (_, nearby) = response_json(
        discover_groups_nearby(State(Arc::clone(&state)))
            .await
            .into_response(),
    )
    .await?;
    for body in [discover.to_string(), nearby.to_string()] {
        assert!(body.contains(live.stable_group_id()), "{body}");
        assert!(!body.contains(stale.stable_group_id()), "{body}");
    }
    assert_eq!(space_card_gauges(&state).await["expired_cards_cached"], 1);

    let shard = x0x::groups::shard_of(ShardKind::Id, stale.stable_group_id());
    emit_shard_digest(&state, ShardKind::Id, shard).await;
    assert!(
        !published(&state, stale.stable_group_id()).await,
        "the digest pass drops an expired card"
    );
    Ok(())
}

#[tokio::test]
async fn gossip_diagnostics_add_the_bandwidth_object() -> Result<()> {
    let (state, _dir) = networked_state("card-diagnostics").await?;
    crate::bandwidth_stats::bump(&crate::bandwidth_stats::stats().outbox_retries);
    let (status, body) = response_json(
        crate::server::routes::network::gossip_diagnostics(
            State(Arc::clone(&state)),
            axum::extract::Query(Default::default()),
        )
        .await
        .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let bandwidth = &body["bandwidth"];
    assert!(bandwidth["outbound_bytes_by_class"].is_object());
    assert_eq!(bandwidth["bootstrap_outbox"]["retries"], 1);
    assert_eq!(bandwidth["bootstrap_outbox"]["pending"], 0);
    assert_eq!(bandwidth["spaces"]["withdrawn"], 0);
    assert!(body["pubsub_stages"].is_object(), "older fields stay");
    Ok(())
}

#[tokio::test]
async fn an_expired_digest_entry_is_not_pulled() -> Result<()> {
    let (state, _dir) = networked_state("card-digest").await?;
    let shard = 7;
    let mut topic = state
        .agent
        .subscribe(&x0x::groups::topic_for(ShardKind::Id, shard))
        .await?;
    let now = now_millis_u64();
    let entry = |id: &str, expires_at| x0x::groups::DigestEntry {
        group_id: id.repeat(32),
        revision: 1,
        state_hash: "00".repeat(32),
        expires_at,
        proven: false,
    };
    let digest = DirectoryMessage::Digest {
        shard,
        kind: ShardKind::Id,
        entries: vec![entry("aa", now - HOUR_MS), entry("bb", now + HOUR_MS)],
    };
    handle_directory_message(&state, ShardKind::Id, shard, &digest.encode(), None).await;
    match next_message(&mut topic).await {
        Some(DirectoryMessage::Pull { group_ids, .. }) => {
            assert_eq!(group_ids, vec!["bb".repeat(32)]);
        }
        other => panic!("expected a pull, got {other:?}"),
    }
    Ok(())
}

#[tokio::test]
async fn only_the_owner_and_a_delegated_admin_publish_a_card() -> Result<()> {
    let (state, _dir) = secure_endpoint_test_state().await?;
    let owner = AgentKeypair::generate()?;
    let stats = crate::bandwidth_stats::stats();

    let import_stub = public_space(&owner, "stub");
    let mut member = public_space(&owner, "member");
    join_local(&mut member, &state, GroupRole::Member);
    let mut undelegated = public_space(&owner, "undelegated");
    join_local(&mut undelegated, &state, GroupRole::Admin);
    for (info, withheld) in [
        (&import_stub, &stats.card_withheld_non_member),
        (&member, &stats.card_withheld_member),
        (&undelegated, &stats.card_withheld_undelegated_admin),
    ] {
        let key = hold(&state, info).await;
        publish_group_card_to_discovery(&state, &key).await;
        assert!(!published(&state, &key).await);
        assert_eq!(count(withheld), 1);
    }

    let mut delegated = public_space(&owner, "delegated");
    join_local(&mut delegated, &state, GroupRole::Admin);
    delegate_to_local(&mut delegated, &state, &owner);
    let own = public_space(state.agent.identity().agent_keypair(), "own");
    for (info, counter) in [
        (&delegated, &stats.card_published_delegated_admin),
        (&own, &stats.card_published_owner),
    ] {
        let key = hold(&state, info).await;
        publish_group_card_to_discovery(&state, &key).await;
        assert!(published(&state, &key).await);
        assert_eq!(count(counter), 1);
    }
    Ok(())
}

#[tokio::test]
async fn a_member_answers_a_pull_with_the_owners_card_or_not_at_all() -> Result<()> {
    let (state, _dir) = networked_state("card-pull").await?;
    let owner = AgentKeypair::generate()?;
    let owner_hex = hex::encode(owner.agent_id().as_bytes());
    let mut info = public_space(&owner, "pull");
    join_local(&mut info, &state, GroupRole::Member);
    let key = hold(&state, &info).await;
    let shard = x0x::groups::shard_of(ShardKind::Id, &key);
    let mut topic = state
        .agent
        .subscribe(&x0x::groups::topic_for(ShardKind::Id, shard))
        .await?;
    let ids = [key.clone()];

    respond_to_pull(&state, ShardKind::Id, shard, &ids, None).await;
    assert!(next_message(&mut topic).await.is_none());

    let owner_card = card_at(&info, &owner, now_millis_u64());
    state
        .directory_cache
        .write()
        .await
        .insert_with_verified_trust(
            ShardKind::Id,
            shard,
            owner_card.clone(),
            x0x::groups::CachedCardTrust::inferred_without_delegation(&owner_card),
        );
    respond_to_pull(&state, ShardKind::Id, shard, &ids, None).await;
    match next_message(&mut topic).await {
        Some(DirectoryMessage::Card { card }) => assert_eq!(card.authority_agent_id, owner_hex),
        other => panic!("expected the owner's card, got {other:?}"),
    }

    info.set_member_role(
        &hex::encode(state.agent.agent_id().as_bytes()),
        GroupRole::Admin,
    );
    info.state_revision = info.state_revision.saturating_add(1);
    delegate_to_local(&mut info, &state, &owner);
    hold(&state, &info).await;
    respond_to_pull(&state, ShardKind::Id, shard, &ids, None).await;
    match next_message(&mut topic).await {
        Some(DirectoryMessage::Card { card }) => {
            assert_eq!(
                card.authority_agent_id,
                hex::encode(state.agent.agent_id().as_bytes())
            );
            assert!(card.delegation.is_some());
        }
        other => panic!("expected a delegated card, got {other:?}"),
    }
    Ok(())
}

#[test]
fn a_space_held_under_aliases_is_published_once() {
    let owner = AgentKeypair::generate().expect("keygen");
    let now = now_millis_u64();
    let live = public_space(&owner, "aliased");
    let mut deleted = public_space(&owner, "deleted alias");
    deleted.seal_withdrawal(&owner, now).expect("withdraw");
    let stable = live.stable_group_id().to_string();
    let deleted_stable = deleted.stable_group_id().to_string();
    let mut older = live.clone();
    older.state_revision = 0;

    let groups = HashMap::from([
        ("alias-a".to_string(), live.clone()),
        ("alias-b".to_string(), older),
        (stable.clone(), live),
        ("deleted-alias".to_string(), deleted.clone()),
        (deleted_stable.clone(), deleted),
    ]);
    let mut keys = group_keys_for_card_republish(&groups, now);
    keys.sort();
    let mut expected = vec![stable, deleted_stable];
    expected.sort();
    assert_eq!(keys, expected);
}

#[tokio::test]
async fn a_deleted_space_is_announced_for_48_hours_and_its_tombstone_stays() -> Result<()> {
    let (state, _dir) = networked_state("card-tombstone").await?;
    let local = state.agent.identity().agent_keypair();
    let now = now_millis_u64();
    let mut info = public_space(local, "tombstone");
    info.seal_withdrawal(local, now)?;
    let key = info.stable_group_id().to_string();

    let groups = HashMap::from([(key.clone(), info.clone())]);
    assert_eq!(
        group_keys_for_card_republish(&groups, now + 48 * HOUR_MS),
        vec![key.clone()]
    );
    assert!(group_keys_for_card_republish(&groups, now + 48 * HOUR_MS + 1).is_empty());
    assert_eq!(
        count(&crate::bandwidth_stats::stats().card_withheld_withdrawn_cutoff),
        1
    );

    let shard = x0x::groups::shard_of(ShardKind::Id, &key);
    let mut topic = state
        .agent
        .subscribe(&x0x::groups::topic_for(ShardKind::Id, shard))
        .await?;
    hold(&state, &info).await;
    let ids = [key.clone()];
    respond_to_pull(&state, ShardKind::Id, shard, &ids, None).await;
    assert!(matches!(
        next_message(&mut topic).await,
        Some(DirectoryMessage::Card { card }) if card.withdrawn
    ));

    info.updated_at = now - 49 * HOUR_MS;
    hold(&state, &info).await;
    respond_to_pull(&state, ShardKind::Id, shard, &ids, None).await;
    assert!(next_message(&mut topic).await.is_none());

    let gauges = space_card_gauges(&state).await;
    assert_eq!(gauges["withdrawn"], 1);
    assert_eq!(gauges["withdrawn_past_cutoff"], 1);
    assert!(state.named_groups.read().await[&key].withdrawn);
    Ok(())
}
