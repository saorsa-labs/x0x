use super::*;
use crate::identity::AgentKeypair;
use axum::http::HeaderMap;

async fn daemon_state() -> anyhow::Result<(Arc<AppState>, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let agent = Arc::new(
        Agent::builder()
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key(AgentKeypair::generate()?)
            .with_peer_cache_disabled()
            .with_contact_store_path(dir.path().join("contacts.json"))
            .build()
            .await?,
    );
    let state = secure_endpoint_test_state_at(dir.path(), agent).await?;
    Ok((state, dir))
}

#[test]
fn issue2508_invite_join_stub_preserves_public_meta_and_applies_member_added() -> anyhow::Result<()>
{
    let creator_kp = AgentKeypair::generate()?;
    let joiner_kp = AgentKeypair::generate()?;
    let creator_hex = hex::encode(creator_kp.agent_id().as_bytes());
    let joiner_hex = hex::encode(joiner_kp.agent_id().as_bytes());
    let group_id = "25".repeat(32);

    let mut base = x0x::groups::GroupInfo::with_policy(
        "tagged-room".to_string(),
        "room with tags, avatar, banner".to_string(),
        creator_kp.agent_id(),
        group_id.clone(),
        x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
    );
    base.tags = vec!["alpha".to_string(), "beta".to_string()];
    base.avatar_url = Some("https://example.com/avatar.png".to_string());
    base.banner_url = Some("https://example.com/banner.png".to_string());
    base.recompute_state_hash();

    let mut invite = x0x::groups::invite::SignedInvite::new(
        base.mls_group_id.clone(),
        base.name.clone(),
        &creator_kp.agent_id(),
        3_600,
    );
    super::super::super::identity::populate_invite_base_state(&mut invite, &base, None);
    invite
        .sign_v4(&creator_kp, None)
        .map_err(|e| anyhow::anyhow!("sign v4 invite: {e}"))?;

    let expected_base_hash = invite
        .base_state_hash
        .clone()
        .ok_or_else(|| anyhow::anyhow!("v4 invite missing base_state_hash"))?;

    let display_name = Some("joiner".to_string());
    let stub = invite_join_group_info(
        &invite,
        creator_kp.agent_id(),
        &creator_hex,
        &group_id,
        &joiner_hex,
        display_name.clone(),
        None,
        None,
    );

    assert_eq!(stub.tags, vec!["alpha".to_string(), "beta".to_string()]);
    assert_eq!(
        stub.avatar_url.as_deref(),
        Some("https://example.com/avatar.png")
    );
    assert_eq!(
        stub.banner_url.as_deref(),
        Some("https://example.com/banner.png")
    );

    let mut recomputed = stub.clone();
    recomputed.recompute_state_hash();
    assert_eq!(
        recomputed.state_hash, expected_base_hash,
        "invite stub recompute_state_hash() must equal invite.base_state_hash"
    );

    let mut authority_after = base.clone();
    authority_after.roster_revision = authority_after.roster_revision.saturating_add(1);
    authority_after.add_member(
        joiner_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(creator_hex.clone()),
        display_name.clone(),
    );
    let revision = authority_after.roster_revision;
    let member_added = authority_after
        .seal_commit(&creator_kp, 2_000)
        .map_err(|e| anyhow::anyhow!("seal MemberAdded: {e}"))?;

    let joiner_after = apply_stateful_event_to_group(
        &stub,
        &member_added,
        x0x::groups::ActionKind::AdminOrHigher,
        |next| {
            next.roster_revision = adopt_roster_revision(next.roster_revision, revision);
            next.add_member(
                joiner_hex.clone(),
                x0x::groups::GroupRole::Member,
                Some(creator_hex.clone()),
                display_name.clone(),
            );
        },
    )
    .map_err(|e| anyhow::anyhow!("apply MemberAdded to tagged stub failed: {e}"))?;

    assert!(joiner_after.has_active_member(&joiner_hex));
    assert_eq!(
        joiner_after.members_v2.get(&joiner_hex).map(|m| m.state),
        Some(x0x::groups::GroupMemberState::Active)
    );
    assert_eq!(joiner_after.state_hash, authority_after.state_hash);
    assert_eq!(
        joiner_after.tags,
        vec!["alpha".to_string(), "beta".to_string()]
    );
    assert_eq!(
        joiner_after.avatar_url.as_deref(),
        Some("https://example.com/avatar.png")
    );
    assert_eq!(
        joiner_after.banner_url.as_deref(),
        Some("https://example.com/banner.png")
    );

    Ok(())
}

#[test]
fn issue2508_import_card_into_groups_preserves_public_meta_on_insert_and_update(
) -> anyhow::Result<()> {
    let owner_kp = AgentKeypair::generate()?;
    let local_kp = AgentKeypair::generate()?;
    let local_hex = hex::encode(local_kp.agent_id().as_bytes());
    let group_id = "26".repeat(32);

    let mut info = x0x::groups::GroupInfo::with_policy(
        "discoverable-room".to_string(),
        "public room".to_string(),
        owner_kp.agent_id(),
        group_id.clone(),
        x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
    );
    info.tags = vec!["alpha".to_string(), "beta".to_string()];
    info.avatar_url = Some("https://example.com/avatar-v1.png".to_string());
    info.banner_url = Some("https://example.com/banner-v1.png".to_string());
    info.recompute_state_hash();

    let card_v1 = info
        .to_signed_group_card(&owner_kp)
        .map_err(|e| anyhow::anyhow!("sign card v1: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("expected discoverable card v1"))?;

    let mut groups = HashMap::new();
    let inserted = import_card_into_groups(
        &mut groups,
        &card_v1,
        owner_kp.agent_id(),
        &info.policy,
        &local_hex,
        true,
        None,
    )
    .map_err(|e| anyhow::anyhow!("card v1 import refused: {e:?}"))?;
    assert!(inserted);

    let stub_v1 = groups
        .get(&group_id)
        .ok_or_else(|| anyhow::anyhow!("missing inserted stub"))?;
    assert_eq!(stub_v1.tags, vec!["alpha".to_string(), "beta".to_string()]);
    assert_eq!(
        stub_v1.avatar_url.as_deref(),
        Some("https://example.com/avatar-v1.png")
    );
    assert_eq!(
        stub_v1.banner_url.as_deref(),
        Some("https://example.com/banner-v1.png")
    );
    let mut check_v1 = stub_v1.clone();
    check_v1.recompute_state_hash();
    assert_eq!(check_v1.state_hash, card_v1.state_hash);

    info.tags = vec!["gamma".to_string(), "delta".to_string()];
    info.avatar_url = Some("https://example.com/avatar-v2.png".to_string());
    info.banner_url = Some("https://example.com/banner-v2.png".to_string());
    info.updated_at = info.updated_at.saturating_add(1_000);
    info.roster_revision = info.roster_revision.saturating_add(1);
    info.seal_commit(&owner_kp, 3_000)
        .map_err(|e| anyhow::anyhow!("seal card v2: {e}"))?;

    let card_v2 = info
        .to_signed_group_card(&owner_kp)
        .map_err(|e| anyhow::anyhow!("sign card v2: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("expected discoverable card v2"))?;

    let updated = import_card_into_groups(
        &mut groups,
        &card_v2,
        owner_kp.agent_id(),
        &info.policy,
        &local_hex,
        true,
        None,
    )
    .map_err(|e| anyhow::anyhow!("card v2 import refused: {e:?}"))?;
    assert!(updated);

    let stub_v2 = groups
        .get(&group_id)
        .ok_or_else(|| anyhow::anyhow!("missing updated stub"))?;
    assert_eq!(stub_v2.tags, vec!["gamma".to_string(), "delta".to_string()]);
    assert_eq!(
        stub_v2.avatar_url.as_deref(),
        Some("https://example.com/avatar-v2.png")
    );
    assert_eq!(
        stub_v2.banner_url.as_deref(),
        Some("https://example.com/banner-v2.png")
    );
    let mut check_v2 = stub_v2.clone();
    check_v2.recompute_state_hash();
    assert_eq!(check_v2.state_hash, card_v2.state_hash);

    Ok(())
}

#[tokio::test]
async fn issue2508_two_daemon_in_process_invite_join_tagged_room_converges() -> anyhow::Result<()> {
    let (authority, _auth_dir) = daemon_state().await?;
    let (joiner, _joiner_dir) = daemon_state().await?;
    let authority_id = authority.agent.agent_id();
    let joiner_id = joiner.agent.agent_id();
    let joiner_hex = hex::encode(joiner_id.as_bytes());

    let create_resp = create_named_group(
        State(Arc::clone(&authority)),
        Json(CreateGroupRequest {
            name: "tagged-public-room".to_string(),
            description: "issue 2508 tagged room".to_string(),
            display_name: Some("authority".to_string()),
            preset: Some("public_open".to_string()),
            policy: None,
            tags: vec!["alpha".to_string(), "beta".to_string()],
        }),
    )
    .await
    .into_response();
    let (create_status, create_body) = response_json(create_resp).await?;
    assert_eq!(
        create_status,
        StatusCode::CREATED,
        "create_named_group failed: {create_body}"
    );
    let group_id = create_body["group_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing group_id in create response: {create_body}"))?
        .to_string();

    let invite_resp = create_group_invite(
        State(Arc::clone(&authority)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(group_id.clone()),
        HeaderMap::new(),
        axum::body::Bytes::new(),
    )
    .await
    .into_response();
    let (invite_status, invite_body) = response_json(invite_resp).await?;
    assert_eq!(
        invite_status,
        StatusCode::OK,
        "create_group_invite failed: {invite_body}"
    );
    let invite_link = invite_body["invite_link"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing invite_link: {invite_body}"))?
        .to_string();

    let join_resp = join_group_via_invite(
        State(Arc::clone(&joiner)),
        Json(JoinGroupRequest {
            invite: invite_link,
            display_name: Some("joiner".to_string()),
            mode: None,
            expected_owner_user_id: None,
        }),
    )
    .await
    .into_response();
    let (join_status, join_body) = response_json(join_resp).await?;
    assert_eq!(
        join_status,
        StatusCode::OK,
        "join_group_via_invite failed: {join_body}"
    );
    assert_eq!(join_body["join_state"], "pending_authority_commit");

    let key = join_result_key(&group_id, &joiner_hex);
    let member_joined_event = {
        let attempts = joiner
            .pending_join_attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        attempts
            .get(&key)
            .and_then(|attempt| attempt.stored_resend.as_ref())
            .map(|resend| resend.event.clone())
            .ok_or_else(|| anyhow::anyhow!("missing stored MemberJoined event on joiner"))?
    };

    let auth_apply =
        apply_named_group_metadata_event(&authority, member_joined_event, joiner_id, true, None)
            .await;
    assert!(
        auth_apply.accepted,
        "authority must accept MemberJoined from invite joiner"
    );

    let member_added_event = {
        let results = authority.pending_join_results.read().await;
        results
            .get(&key)
            .map(|pending| pending.event.clone())
            .ok_or_else(|| anyhow::anyhow!("authority did not stage MemberAdded join result"))?
    };

    let joiner_apply =
        apply_named_group_metadata_event(&joiner, member_added_event, authority_id, true, None)
            .await;
    assert!(
        joiner_apply.accepted,
        "joiner must accept MemberAdded for tagged invite room"
    );

    let authority_info = authority
        .named_groups
        .read()
        .await
        .get(&group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("missing group on authority"))?;
    let joiner_info = joiner
        .named_groups
        .read()
        .await
        .get(&group_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("missing group on joiner"))?;

    assert!(joiner_info.has_active_member(&joiner_hex));
    assert_eq!(
        joiner_info.members_v2.get(&joiner_hex).map(|m| m.state),
        Some(x0x::groups::GroupMemberState::Active)
    );
    assert_eq!(joiner_info.state_hash, authority_info.state_hash);
    assert_eq!(
        joiner_info.tags,
        vec!["alpha".to_string(), "beta".to_string()]
    );

    authority.shutdown_started.cancel();
    joiner.shutdown_started.cancel();
    Ok(())
}
