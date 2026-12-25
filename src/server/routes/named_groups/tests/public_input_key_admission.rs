#![cfg(test)]
//! A daemon refuses to author the admission of a member whose TreeKEM key can
//! be computed from public ids, and still applies commits other admins signed.

use super::*;
use crate::server::rider_auth::ActorContext;

fn public_input_package(member: AgentId, group_id: &str) -> Result<String> {
    let input = format!(
        "x0x.harness.tk|{}|{group_id}",
        hex::encode(member.as_bytes())
    );
    let seed = *blake3::hash(input.as_bytes()).as_bytes();
    let prepared = x0x::mls::TreeKemMlsGroup::prepare_member(member, &seed)?;
    Ok(BASE64.encode(prepared.key_package_bytes()))
}

fn healthy_package(member: AgentId) -> Result<String> {
    let prepared = x0x::mls::TreeKemMlsGroup::prepare_member(member, &[0x5a; 32])?;
    Ok(BASE64.encode(prepared.key_package_bytes()))
}

fn add_request(member: AgentId, package: &str) -> AddNamedGroupMemberRequest {
    AddNamedGroupMemberRequest {
        agent_id: hex::encode(member.as_bytes()),
        display_name: None,
        treekem_key_package_b64: Some(package.to_string()),
    }
}

async fn add_by_route(
    fixture: &MemberJoinedTreeKemFixture,
    member: AgentId,
    package: &str,
) -> Result<(StatusCode, serde_json::Value)> {
    let response = add_named_group_member(
        State(Arc::clone(&fixture.state)),
        Extension(ActorContext::Owner { durable: true }),
        Path(fixture.group_id.clone()),
        Json(add_request(member, package)),
    )
    .await
    .into_response();
    response_json(response).await
}

async fn approve(
    fixture: &MemberJoinedTreeKemFixture,
    requester: AgentId,
    package: &str,
) -> Result<(StatusCode, serde_json::Value)> {
    let mut request = x0x::groups::JoinRequest::new(
        fixture.group_id.clone(),
        hex::encode(requester.as_bytes()),
        None,
        now_millis_u64(),
    );
    request.treekem_key_package_b64 = Some(package.to_string());
    let request_id = request.request_id.clone();
    fixture
        .state
        .named_groups
        .write()
        .await
        .get_mut(&fixture.group_id)
        .context("group")?
        .join_requests
        .insert(request_id.clone(), request);
    let response = approve_join_request(
        State(Arc::clone(&fixture.state)),
        Extension(ActorContext::Owner { durable: true }),
        Path((fixture.group_id.clone(), request_id)),
    )
    .await
    .into_response();
    response_json(response).await
}

/// The fixture's invite, redeemed by its joiner with `package`.
fn join_event(
    fixture: &MemberJoinedTreeKemFixture,
    package: &str,
) -> Result<NamedGroupMetadataEvent> {
    let mut event = without_recovery_attestation(fixture.event.clone());
    let NamedGroupMetadataEvent::MemberJoined {
        member_public_key_b64,
        inviter_agent_id,
        invite_secret,
        ts_ms,
        treekem_key_package_b64,
        signature_b64,
        ..
    } = &mut event
    else {
        anyhow::bail!("fixture event is not MemberJoined");
    };
    *treekem_key_package_b64 = Some(package.to_string());
    let canonical = canonical_member_joined_bytes(
        &fixture.group_id,
        Some(&fixture.stable_group_id),
        &fixture.member_hex,
        member_public_key_b64,
        x0x::groups::GroupRole::Member,
        None,
        inviter_agent_id,
        invite_secret,
        *ts_ms,
        Some(package),
    );
    let signature = ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(
        fixture.member_keypair.secret_key(),
        &canonical,
    )
    .map_err(|e| anyhow::anyhow!("sign: {e:?}"))?;
    *signature_b64 = BASE64.encode(signature.as_bytes());
    Ok(event)
}

async fn redeem(fixture: &MemberJoinedTreeKemFixture, package: &str) -> Result<()> {
    let event = join_event(fixture, package)?;
    apply_named_group_metadata_event(&fixture.state, event, fixture.member_id, true, None).await;
    Ok(())
}

async fn is_seated(state: &AppState, group_id: &str, member: AgentId) -> bool {
    let groups = state.named_groups.read().await;
    groups
        .get(group_id)
        .is_some_and(|info| info.has_active_member(&hex::encode(member.as_bytes())))
}

#[tokio::test]
async fn member_route_refuses_a_public_input_key_for_every_id_of_the_group() -> Result<()> {
    let fixture = member_joined_treekem_fixture(0x31, 0x32).await?;
    let member = x0x::identity::AgentKeypair::generate()?.agent_id();
    for id in [&fixture.group_id, &fixture.stable_group_id] {
        let (status, body) =
            add_by_route(&fixture, member, &public_input_package(member, id)?).await?;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let error = body["error"].as_str().unwrap_or_default();
        assert!(
            error.contains("public ids") && error.contains("0.67.2"),
            "{body}"
        );
        assert_member_joined_treekem_did_not_install(&fixture).await?;
        assert!(!is_seated(&fixture.state, &fixture.group_id, member).await);
    }

    let (status, body) = add_by_route(&fixture, member, &healthy_package(member)?).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(is_seated(&fixture.state, &fixture.group_id, member).await);
    Ok(())
}

#[tokio::test]
async fn join_request_approval_refuses_a_public_input_key() -> Result<()> {
    let fixture = member_joined_treekem_fixture(0x33, 0x34).await?;
    let requester = x0x::identity::AgentKeypair::generate()?.agent_id();
    let legacy = public_input_package(requester, &fixture.group_id)?;
    let (status, body) = approve(&fixture, requester, &legacy).await?;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_member_joined_treekem_did_not_install(&fixture).await?;
    assert!(!is_seated(&fixture.state, &fixture.group_id, requester).await);

    let (status, body) = approve(&fixture, requester, &healthy_package(requester)?).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(is_seated(&fixture.state, &fixture.group_id, requester).await);
    Ok(())
}

#[tokio::test]
async fn inviter_refuses_a_public_input_key_and_keeps_the_invite() -> Result<()> {
    let fixture = member_joined_treekem_fixture(0x35, 0x36).await?;
    let member = fixture.member_id;
    redeem(&fixture, &public_input_package(member, &fixture.group_id)?).await?;
    assert_member_joined_treekem_did_not_install(&fixture).await?;

    redeem(&fixture, &healthy_package(member)?).await?;
    assert!(is_seated(&fixture.state, &fixture.group_id, member).await);
    Ok(())
}

#[tokio::test]
async fn another_admins_commit_that_seats_a_public_input_key_still_applies() -> Result<()> {
    let fixture = member_joined_treekem_fixture(0x37, 0x38).await?;
    let (witness, _witness_dir) = secure_endpoint_test_state().await?;
    add_active_witness_to_treekem_fixture(&fixture, &witness).await?;
    let member = x0x::identity::AgentKeypair::generate()?.agent_id();
    let member_hex = hex::encode(member.as_bytes());
    let package = public_input_package(member, &fixture.group_id)?;

    // The admin runs an x0xd from before the admission check.
    let (status, Json(body)) = add_treekem_named_group_member(
        Arc::clone(&fixture.state),
        fixture.group_id.clone(),
        member,
        add_request(member, &package),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let added = {
        let logs = fixture.state.treekem_event_log.read().await;
        logs.get(&fixture.stable_group_id)
            .and_then(|events| {
                events
                    .iter()
                    .rev()
                    .find(|event| matches!(event, NamedGroupMetadataEvent::MemberAdded { .. }))
            })
            .cloned()
            .context("logged MemberAdded")?
    };
    let recovery = fixture
        .state
        .treekem_member_key_packages
        .get(&join_result_key(&fixture.group_id, &member_hex))
        .await
        .context("recovery record")?;

    let admin = fixture.state.agent.agent_id();
    let applied = apply_named_group_metadata_event(&witness, added, admin, true, None).await;
    assert!(applied.accepted);
    assert!(apply_recovered_member_key_package(&witness, &recovery).await);

    let (admin_groups, witness_groups) = (
        fixture.state.named_groups.read().await,
        witness.named_groups.read().await,
    );
    let (ours, theirs) = (
        witness_groups.get(&fixture.group_id).context("witness")?,
        admin_groups.get(&fixture.group_id).context("admin")?,
    );
    assert_eq!(ours.state_hash, theirs.state_hash);
    assert_eq!(
        ours.members_v2[&member_hex].treekem_key_package_b64,
        Some(package)
    );
    let (ours, theirs) = (
        witness.treekem_groups.read().await[&fixture.group_id].clone(),
        fixture.group.clone(),
    );
    assert_eq!(ours.lock().await.epoch(), theirs.lock().await.epoch());
    Ok(())
}
