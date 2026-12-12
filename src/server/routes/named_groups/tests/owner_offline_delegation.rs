#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn agent_hex(state: &AppState) -> String {
    hex::encode(state.agent.agent_id().as_bytes())
}

async fn install_request_access_group(
    owner: &Arc<AppState>,
    tag: &[u8],
    members: &[String],
) -> String {
    let group_id = hex::encode(blake3::hash(tag).as_bytes());
    let mut info = x0x::groups::GroupInfo::with_policy(
        "Owner Offline Test".to_string(),
        "desc".to_string(),
        owner.agent.agent_id(),
        group_id.clone(),
        x0x::groups::GroupPolicyPreset::PublicRequestSecure.to_policy(),
    );
    let owner_hex = agent_hex(owner);
    for member_hex in members {
        info.add_member(
            member_hex.clone(),
            x0x::groups::GroupRole::Member,
            Some(owner_hex.clone()),
            None,
        );
    }
    info.seal_commit(owner.agent.identity().agent_keypair(), now_millis_u64())
        .expect("seal initial head");
    let key = info.stable_group_id().to_string();
    owner.named_groups.write().await.insert(key.clone(), info);
    assert_eq!(
        save_named_groups_checked(owner).await.expect("save"),
        AtomicWriteOutcome::Durable
    );
    key
}

async fn signed_card_from(state: &Arc<AppState>, key: &str) -> x0x::groups::GroupCard {
    let groups = state.named_groups.read().await;
    groups
        .get(key)
        .expect("group exists")
        .to_signed_group_card(state.agent.identity().agent_keypair())
        .expect("sign card")
        .expect("listable card")
}

async fn import_card_response(
    state: &Arc<AppState>,
    card: x0x::groups::GroupCard,
) -> (StatusCode, serde_json::Value) {
    response_json(
        import_group_card(State(Arc::clone(state)), Json(card))
            .await
            .into_response(),
    )
    .await
    .expect("json response")
}

fn discovery_event_bytes(card: &x0x::groups::GroupCard) -> Vec<u8> {
    serde_json::to_vec(&NamedGroupMetadataEvent::GroupCardPublished {
        group_id: card.group_id.clone(),
        card: card.clone(),
    })
    .expect("discovery event json")
}

fn build_signed_approval_for_stub(
    stub: &x0x::groups::GroupInfo,
    approver_kp: &x0x::identity::AgentKeypair,
    request_id: &str,
    requester_hex: &str,
    now_ms: u64,
) -> NamedGroupMetadataEvent {
    let actor = hex::encode(approver_kp.agent_id().as_bytes());
    let mut next = stub.clone();
    {
        let req = next
            .join_requests
            .get_mut(request_id)
            .expect("pending request in stub");
        req.status = x0x::groups::JoinRequestStatus::Approved;
        req.reviewed_by = Some(actor.clone());
        req.reviewed_at = Some(now_ms);
    }
    next.add_member(
        requester_hex.to_string(),
        x0x::groups::GroupRole::Member,
        Some(actor.clone()),
        None,
    );
    next.roster_revision = next.roster_revision.saturating_add(1);
    let commit = next
        .seal_commit(approver_kp, now_ms)
        .expect("seal approval commit");
    NamedGroupMetadataEvent::JoinRequestApproved {
        group_id: stub.stable_group_id().to_string(),
        request_id: request_id.to_string(),
        revision: next.roster_revision,
        actor,
        requester_agent_id: requester_hex.to_string(),
        treekem_commit_b64: None,
        treekem_welcome_b64: None,
        welcome_ref: None,
        treekem_epoch: None,
        treekem_key_package_hash: None,
        commit: Some(commit),
    }
}

#[tokio::test]
async fn owner_offline_delegation_stub_genesis_owner_gate_and_empty_cache_bootstrap() -> Result<()>
{
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (stranger, _stranger_dir) = secure_endpoint_test_state().await?;
    let (visitor, _visitor_dir) = secure_endpoint_test_state().await?;

    let gid = install_request_access_group(&owner, b"stub-genesis-gate", &[]).await;
    let owner_hex = agent_hex(&owner);
    let stranger_hex = agent_hex(&stranger);
    let owner_card = signed_card_from(&owner, &gid).await;

    let (status, body) = import_card_response(&visitor, owner_card.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Simulate 24h card-cache pruning while B still holds the pending stub.
    visitor.group_card_cache.write().await.clear();
    visitor.group_card_trust.write().await.clear();

    let mut fake_owner_card = owner_card.clone();
    fake_owner_card.name = "Hijacked Group".to_string();
    fake_owner_card.owner_agent_id = stranger_hex.clone();
    fake_owner_card.revision = 5;
    fake_owner_card.delegation_floor = Some(5);
    fake_owner_card.issued_at = now_millis_u64();
    fake_owner_card.expires_at = fake_owner_card.issued_at + 86_400_000;
    fake_owner_card.sign(stranger.agent.identity().agent_keypair())?;

    // Path 1: gossip delivery into empty cache admits the card to cache,
    // writes only (G, stranger) floor, and leaves the existing stub untouched.
    apply_global_discovery_payload(&visitor, &discovery_event_bytes(&fake_owner_card)).await;
    {
        let groups = visitor.named_groups.read().await;
        let stub = groups.get(&gid).expect("stub preserved");
        assert_eq!(stub.name, owner_card.name);
        assert!(stub.members_v2.contains_key(&owner_hex));
        assert!(!stub.members_v2.contains_key(&stranger_hex));
        assert!(stub.stub_delegated_authority.is_none());
    }
    {
        let floors = visitor.delegation_floors.read().await;
        assert_eq!(floors.get(&gid, &owner_hex), None);
        assert_eq!(floors.get(&gid, &stranger_hex), Some(5));
    }

    // Path 2: direct HTTP import into empty cache also leaves the stub untouched.
    visitor.group_card_cache.write().await.clear();
    visitor.group_card_trust.write().await.clear();
    fake_owner_card.revision = 6;
    fake_owner_card.delegation_floor = Some(6);
    fake_owner_card.sign(stranger.agent.identity().agent_keypair())?;

    let (status, body) = import_card_response(&visitor, fake_owner_card).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    {
        let groups = visitor.named_groups.read().await;
        let stub = groups.get(&gid).expect("stub preserved");
        assert_eq!(stub.name, owner_card.name);
        assert!(stub.members_v2.contains_key(&owner_hex));
        assert!(!stub.members_v2.contains_key(&stranger_hex));
        assert!(stub.stub_delegated_authority.is_none());
    }
    assert_eq!(
        visitor.delegation_floors.read().await.get(&gid, &owner_hex),
        None
    );
    Ok(())
}

#[tokio::test]
async fn owner_offline_delegation_import_409_detail_values() -> Result<()> {
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (admin, _admin_dir) = secure_endpoint_test_state().await?;
    let (visitor, _visitor_dir) = secure_endpoint_test_state().await?;

    let owner_hex = agent_hex(&owner);
    let admin_hex = agent_hex(&admin);
    let gid =
        install_request_access_group(&owner, b"409-details", std::slice::from_ref(&admin_hex))
            .await;
    let now_ms = now_millis_u64();

    let mut owner_card = signed_card_from(&owner, &gid).await;
    owner_card.revision = 2;
    owner_card.issued_at = now_ms;
    owner_card.expires_at = now_ms + 86_400_000;
    owner_card.sign(owner.agent.identity().agent_keypair())?;
    let (status, _) = import_card_response(&visitor, owner_card.clone()).await;
    assert_eq!(status, StatusCode::OK);

    // 1. No delegation => authority_unknown
    let mut no_del_card = owner_card.clone();
    no_del_card.revision = 3;
    no_del_card.issued_at = now_ms + 1;
    no_del_card.sign(admin.agent.identity().agent_keypair())?;
    let (status, body) = import_card_response(&visitor, no_del_card.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], GROUP_CARD_AUTHORITY_CONFLICT);
    assert_eq!(body["detail"], "authority_unknown");
    assert!(body["hint"].as_str().is_some_and(|h| !h.is_empty()));

    // 2. Invalid delegation => delegation_invalid
    let mut bad_del = x0x::groups::CardDelegation::mint(
        owner.agent.identity().agent_keypair(),
        &gid,
        &admin_hex,
        2,
        now_ms,
        x0x::groups::DEFAULT_DELEGATION_VALIDITY_MS,
    )?;
    bad_del.signature = "00".repeat(3_309);
    let mut invalid_del_card = no_del_card.clone();
    invalid_del_card.delegation = Some(bad_del);
    let (status, body) = import_card_response(&visitor, invalid_del_card).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], GROUP_CARD_AUTHORITY_CONFLICT);
    assert_eq!(body["detail"], "delegation_invalid");

    // 3. Expired delegation => delegation_expired
    let expired_del = x0x::groups::CardDelegation::mint(
        owner.agent.identity().agent_keypair(),
        &gid,
        &admin_hex,
        2,
        now_ms.saturating_sub(10_000),
        1_000,
    )?;
    let mut expired_card = no_del_card.clone();
    expired_card.delegation = Some(expired_del);
    let (status, body) = import_card_response(&visitor, expired_card).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], GROUP_CARD_AUTHORITY_CONFLICT);
    assert_eq!(body["detail"], "delegation_expired");

    // 4. Floored owner card => delegation_floored
    let mut floored_owner = owner_card.clone();
    floored_owner.revision = 5;
    floored_owner.delegation_floor = Some(5);
    floored_owner.issued_at = now_ms + 5;
    floored_owner.sign(owner.agent.identity().agent_keypair())?;
    let (status, body) = import_card_response(&visitor, floored_owner).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let pre_floor_del = x0x::groups::CardDelegation::mint(
        owner.agent.identity().agent_keypair(),
        &gid,
        &admin_hex,
        2,
        now_ms,
        x0x::groups::DEFAULT_DELEGATION_VALIDITY_MS,
    )?;
    let mut floored_admin_card = owner_card;
    floored_admin_card.revision = 6;
    floored_admin_card.issued_at = now_ms + 6;
    floored_admin_card.delegation = Some(pre_floor_del);
    floored_admin_card.sign(admin.agent.identity().agent_keypair())?;

    let (status, body) = import_card_response(&visitor, floored_admin_card.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], GROUP_CARD_AUTHORITY_CONFLICT);
    assert_eq!(body["detail"], "delegation_floored");

    // 5. Post-pruning floored-bootstrap refusal (§4.5 row 3 & §4.7)
    visitor.group_card_cache.write().await.clear();
    visitor.group_card_trust.write().await.clear();
    assert_eq!(
        visitor.delegation_floors.read().await.get(&gid, &owner_hex),
        Some(5)
    );

    let (status, body) = import_card_response(&visitor, floored_admin_card).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "delegation_floored");

    let (status, body) = import_card_response(&visitor, no_del_card).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "authority_unknown");
    Ok(())
}

#[tokio::test]
async fn owner_offline_delegation_full_lifecycle_promote_offline_admit_demote_remint_and_floor(
) -> Result<()> {
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (admin_a, _a_dir) = secure_endpoint_test_state().await?;
    let (admin_c, _c_dir) = secure_endpoint_test_state().await?;
    let (visitor_b, _b_dir) = secure_endpoint_test_state().await?;
    let (visitor_b2, _b2_dir) = secure_endpoint_test_state().await?;
    let (visitor_b3, _b3_dir) = secure_endpoint_test_state().await?;

    let owner_hex = agent_hex(&owner);
    let a_hex = agent_hex(&admin_a);
    let c_hex = agent_hex(&admin_c);
    let b_hex = agent_hex(&visitor_b);

    let gid = install_request_access_group(
        &owner,
        b"owner-offline-full-lifecycle",
        &[a_hex.clone(), c_hex.clone()],
    )
    .await;

    // Seed A and C with the initial group state so they can apply owner role updates.
    let initial_info = owner.named_groups.read().await.get(&gid).unwrap().clone();
    for peer in [&admin_a, &admin_c] {
        peer.named_groups
            .write()
            .await
            .insert(gid.clone(), initial_info.clone());
        assert_eq!(
            save_named_groups_checked(peer).await?,
            AtomicWriteOutcome::Durable
        );
    }

    let owner_initial_card = signed_card_from(&owner, &gid).await;

    // Owner promotes A and C to Admin (delegations minted and persisted).
    for target in [&a_hex, &c_hex] {
        let (status, body) = response_json(
            update_member_role(
                State(Arc::clone(&owner)),
                axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                    durable: true,
                }),
                Path((gid.clone(), target.clone())),
                Json(UpdateMemberRoleRequest {
                    role: "admin".to_string(),
                }),
            )
            .await
            .into_response(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    let pre_demote_watermark = {
        let reloaded = load_named_groups(&owner.named_groups_path).await?;
        let info = reloaded.get(&gid).expect("owner group persisted");
        assert!(info.minted_delegations.contains_key(&a_hex));
        assert!(info.minted_delegations.contains_key(&c_hex));
        info.max_minted_delegation_expires_at
            .expect("owner watermark persisted at mint")
    };

    // Deliver the promotion events to A and C and verify persistence across reload.
    let promote_events: Vec<NamedGroupMetadataEvent> = owner
        .treekem_event_log
        .read()
        .await
        .get(&gid)
        .expect("event log")
        .iter()
        .cloned()
        .collect();
    assert_eq!(promote_events.len(), 2);
    for event in &promote_events {
        let res_a = apply_named_group_metadata_event(
            &admin_a,
            event.clone(),
            owner.agent.agent_id(),
            true,
            None,
        )
        .await;
        assert!(res_a.accepted, "admin A applies promotion");
        let res_c = apply_named_group_metadata_event(
            &admin_c,
            event.clone(),
            owner.agent.agent_id(),
            true,
            None,
        )
        .await;
        assert!(res_c.accepted, "admin C applies promotion");
    }
    let a_reloaded = load_named_groups(&admin_a.named_groups_path).await?;
    assert!(
        a_reloaded.get(&gid).unwrap().card_delegation.is_some(),
        "admin A persisted its CardDelegation"
    );
    let c_reloaded = load_named_groups(&admin_c.named_groups_path).await?;
    assert!(
        c_reloaded.get(&gid).unwrap().card_delegation.is_some(),
        "admin C persisted its CardDelegation"
    );

    // Owner is now offline. Admin A produces a delegated card at a newer revision.
    {
        let mut groups = admin_a.named_groups.write().await;
        let info_a = groups.get_mut(&gid).unwrap();
        info_a.description = "updated by admin A while owner offline".to_string();
        info_a.seal_commit(admin_a.agent.identity().agent_keypair(), now_millis_u64())?;
    }
    let a_delegated_card = signed_card_from(&admin_a, &gid).await;
    assert!(a_delegated_card.delegation.is_some());
    assert!(a_delegated_card.revision > owner_initial_card.revision);

    // Fresh visitor B imports owner card then A's delegated card (no 409).
    let (status, body) = import_card_response(&visitor_b, owner_initial_card.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = import_card_response(&visitor_b, a_delegated_card.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    {
        let trust = visitor_b.group_card_trust.read().await;
        assert!(matches!(
            trust.get(&gid),
            Some(x0x::groups::CachedCardTrust::Delegated { delegate, .. }) if delegate == &a_hex
        ));
        let groups = visitor_b.named_groups.read().await;
        let stub = groups.get(&gid).unwrap();
        assert!(stub.members_v2.contains_key(&owner_hex));
        assert!(stub.members_v2.contains_key(&a_hex));
        assert_eq!(
            stub.stub_delegated_authority
                .as_ref()
                .map(|p| p.delegate_agent_id.as_str()),
            Some(a_hex.as_str())
        );
    }

    // Visitor B submits a join request and B's stub accepts A as approver.
    visitor_b
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = response_json(
        create_join_request(State(Arc::clone(&visitor_b)), Path(gid.clone()), None)
            .await
            .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let request_id = body["request_id"].as_str().unwrap().to_string();
    let stub_snapshot = visitor_b
        .named_groups
        .read()
        .await
        .get(&gid)
        .unwrap()
        .clone();
    let approval_event = build_signed_approval_for_stub(
        &stub_snapshot,
        admin_a.agent.identity().agent_keypair(),
        &request_id,
        &b_hex,
        now_millis_u64(),
    );
    let applied = apply_named_group_metadata_event(
        &visitor_b,
        approval_event,
        admin_a.agent.agent_id(),
        true,
        None,
    )
    .await;
    assert!(applied.accepted, "B's stub accepts A as delegated approver");
    {
        let groups = visitor_b.named_groups.read().await;
        let joined = groups.get(&gid).unwrap();
        assert!(joined.has_active_member(&b_hex));
        assert!(joined.stub_delegated_authority.is_none());
    }

    // Owner returns and demotes A -> floor set from pre-remint watermark, survivor C re-minted.
    let events_before_demote = owner
        .treekem_event_log
        .read()
        .await
        .get(&gid)
        .map_or(0, |l| l.len());
    let (status, body) = response_json(
        update_member_role(
            State(Arc::clone(&owner)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Path((gid.clone(), a_hex.clone())),
            Json(UpdateMemberRoleRequest {
                role: "member".to_string(),
            }),
        )
        .await
        .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    let r_demote = {
        let groups = owner.named_groups.read().await;
        let info = groups.get(&gid).unwrap();
        let floor = info
            .delegation_floor
            .expect("delegation_floor set on demotion");
        assert!(floor > 0);
        assert_eq!(
            info.delegation_floor_until,
            Some(pre_demote_watermark),
            "delegation_floor_until must come from pre-remint watermark"
        );
        assert!(!info.minted_delegations.contains_key(&a_hex));
        let c_remint = info
            .minted_delegations
            .get(&c_hex)
            .expect("survivor C re-minted on demotion");
        assert_eq!(c_remint.granted_at_revision, floor);
        floor
    };

    // Deliver demotion + survivor re-mint events to C.
    let demote_and_remint: Vec<NamedGroupMetadataEvent> = owner
        .treekem_event_log
        .read()
        .await
        .get(&gid)
        .unwrap()
        .iter()
        .skip(events_before_demote)
        .cloned()
        .collect();
    assert_eq!(demote_and_remint.len(), 2);
    for event in &demote_and_remint {
        let res_c = apply_named_group_metadata_event(
            &admin_c,
            event.clone(),
            owner.agent.agent_id(),
            true,
            None,
        )
        .await;
        assert!(res_c.accepted, "survivor C applies demote/remint event");
    }
    assert_eq!(
        admin_c
            .named_groups
            .read()
            .await
            .get(&gid)
            .unwrap()
            .card_delegation
            .as_ref()
            .map(|d| d.granted_at_revision),
        Some(r_demote)
    );

    // Fresh B2 imports floored owner card -> refuses A's later delegated card with delegation_floored,
    // while accepting survivor C's re-minted delegated card.
    let floored_owner_card = signed_card_from(&owner, &gid).await;
    assert_eq!(floored_owner_card.delegation_floor, Some(r_demote));

    let (status, body) = import_card_response(&visitor_b2, floored_owner_card.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let mut a_later_card = a_delegated_card.clone();
    a_later_card.revision = floored_owner_card.revision + 1;
    a_later_card.issued_at = floored_owner_card.issued_at + 10;
    a_later_card.sign(admin_a.agent.identity().agent_keypair())?;
    let (status, body) = import_card_response(&visitor_b2, a_later_card.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "delegation_floored");

    {
        let mut groups = admin_c.named_groups.write().await;
        let info_c = groups.get_mut(&gid).unwrap();
        info_c.description = "survivor C active after demotion".to_string();
        info_c.seal_commit(admin_c.agent.identity().agent_keypair(), now_millis_u64())?;
    }
    let c_card = signed_card_from(&admin_c, &gid).await;
    assert_eq!(
        c_card.delegation.as_ref().map(|d| d.granted_at_revision),
        Some(r_demote)
    );
    let (status, body) = import_card_response(&visitor_b2, c_card).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Design §9 integration test 2 final step: prune B2's card cache, then
    // demoted A retries both with and without its pre-floor delegation.
    visitor_b2.group_card_cache.write().await.clear();
    visitor_b2.group_card_trust.write().await.clear();
    let (status, body) = import_card_response(&visitor_b2, a_later_card.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "delegation_floored");
    let mut a_without_del = a_later_card;
    a_without_del.delegation = None;
    a_without_del.sign(admin_a.agent.identity().agent_keypair())?;
    let (status, body) = import_card_response(&visitor_b2, a_without_del).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "authority_unknown");

    // Event-time stub provenance re-check + gossip rebuild on B3.
    let (status, _) = import_card_response(&visitor_b3, owner_initial_card).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = import_card_response(&visitor_b3, a_delegated_card).await;
    assert_eq!(status, StatusCode::OK);
    visitor_b3
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = response_json(
        create_join_request(State(Arc::clone(&visitor_b3)), Path(gid.clone()), None)
            .await
            .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let req_b3 = body["request_id"].as_str().unwrap().to_string();
    let b3_stub = visitor_b3
        .named_groups
        .read()
        .await
        .get(&gid)
        .unwrap()
        .clone();
    let b3_approval = build_signed_approval_for_stub(
        &b3_stub,
        admin_a.agent.identity().agent_keypair(),
        &req_b3,
        &agent_hex(&visitor_b3),
        now_millis_u64(),
    );

    // Record floor before stub rebuild -> event-time provenance check rejects A's approval.
    visitor_b3.delegation_floors.write().await.record(
        &gid,
        &owner_hex,
        r_demote,
        now_millis_u64(),
        |_, _| true,
    );
    let rejected = apply_named_group_metadata_event(
        &visitor_b3,
        b3_approval,
        admin_a.agent.agent_id(),
        true,
        None,
    )
    .await;
    assert!(
        !rejected.accepted,
        "seeded stub must reject delegate event once floor invalidates provenance"
    );

    // Gossip delivery of floored owner card rebuilds B3's stub and drops A.
    apply_global_discovery_payload(&visitor_b3, &discovery_event_bytes(&floored_owner_card)).await;
    {
        let groups = visitor_b3.named_groups.read().await;
        let stub = groups.get(&gid).unwrap();
        assert!(stub.members_v2.contains_key(&owner_hex));
        assert!(!stub.members_v2.contains_key(&a_hex));
        assert!(stub.stub_delegated_authority.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn owner_offline_delegation_rogue_reclaim_resets_inflated_cache() -> Result<()> {
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (rogue_a, _a_dir) = secure_endpoint_test_state().await?;
    let (visitor_b3, _b3_dir) = secure_endpoint_test_state().await?;

    let owner_hex = agent_hex(&owner);
    let a_hex = agent_hex(&rogue_a);
    let gid =
        install_request_access_group(&owner, b"rogue-reclaim", std::slice::from_ref(&a_hex)).await;
    let now_ms = now_millis_u64();

    let mut owner_r2 = signed_card_from(&owner, &gid).await;
    owner_r2.revision = 2;
    owner_r2.issued_at = now_ms;
    owner_r2.expires_at = now_ms + 86_400_000;
    owner_r2.sign(owner.agent.identity().agent_keypair())?;
    let (status, _) = import_card_response(&visitor_b3, owner_r2.clone()).await;
    assert_eq!(status, StatusCode::OK);

    let rogue_del = x0x::groups::CardDelegation::mint(
        owner.agent.identity().agent_keypair(),
        &gid,
        &a_hex,
        2,
        now_ms,
        x0x::groups::DEFAULT_DELEGATION_VALIDITY_MS,
    )?;

    // Rogue A inflates B3's cache far above the owner's true revision via max-step jumps.
    let mut rev = 2u64;
    for step in 1..=3u64 {
        rev += x0x::groups::directory::MAX_CARD_REVISION_STEP;
        let mut jump = owner_r2.clone();
        jump.revision = rev;
        jump.issued_at = now_ms + step;
        jump.expires_at = now_ms + 86_400_000;
        jump.delegation = Some(rogue_del.clone());
        jump.sign(rogue_a.agent.identity().agent_keypair())?;
        let (status, body) = import_card_response(&visitor_b3, jump).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let r_big = rev;
    assert_eq!(
        visitor_b3
            .group_card_cache
            .read()
            .await
            .get(&gid)
            .unwrap()
            .revision,
        r_big
    );

    // While A's delegation is still live, an unfloored owner card at rev 5 is Stale.
    let mut unfloored_owner = owner_r2.clone();
    unfloored_owner.revision = 5;
    unfloored_owner.issued_at = now_ms + 10;
    unfloored_owner.sign(owner.agent.identity().agent_keypair())?;
    let (status, _) = import_card_response(&visitor_b3, unfloored_owner).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        visitor_b3
            .group_card_cache
            .read()
            .await
            .get(&gid)
            .unwrap()
            .revision,
        r_big
    );

    // Owner publishes floored card at rev 5 -> unconditional reclaim resets B3's cache to rev 5.
    let mut floored_owner = owner_r2.clone();
    floored_owner.revision = 5;
    floored_owner.delegation_floor = Some(5);
    floored_owner.issued_at = now_ms + 11;
    floored_owner.sign(owner.agent.identity().agent_keypair())?;
    let (status, body) = import_card_response(&visitor_b3, floored_owner).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    {
        let cache = visitor_b3.group_card_cache.read().await;
        let cached = cache.get(&gid).unwrap();
        assert_eq!(cached.revision, 5);
        assert_eq!(cached.authority_agent_id, owner_hex);
        assert_eq!(
            visitor_b3.group_card_trust.read().await.get(&gid),
            Some(&x0x::groups::CachedCardTrust::OwnerSigned)
        );
        assert_eq!(
            visitor_b3
                .delegation_floors
                .read()
                .await
                .get(&gid, &owner_hex),
            Some(5)
        );
        let stub = visitor_b3
            .named_groups
            .read()
            .await
            .get(&gid)
            .unwrap()
            .clone();
        assert!(!stub.members_v2.contains_key(&a_hex));
        assert!(stub.stub_delegated_authority.is_none());
    }

    // Rogue A's replay at R_big + 1 is refused with delegation_floored.
    let mut replay = owner_r2;
    replay.revision = r_big + 1;
    replay.issued_at = now_ms + 12;
    replay.delegation = Some(rogue_del);
    replay.sign(rogue_a.agent.identity().agent_keypair())?;
    let (status, body) = import_card_response(&visitor_b3, replay).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "delegation_floored");
    Ok(())
}

#[tokio::test]
async fn owner_offline_delegation_auto_remint_and_owner_certified_excluded() -> Result<()> {
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (admin_a, _a_dir) = secure_endpoint_test_state().await?;
    let a_hex = agent_hex(&admin_a);

    let gid =
        install_request_access_group(&owner, b"auto-remint", std::slice::from_ref(&a_hex)).await;
    let (status, body) = response_json(
        update_member_role(
            State(Arc::clone(&owner)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Path((gid.clone(), a_hex.clone())),
            Json(UpdateMemberRoleRequest {
                role: "admin".to_string(),
            }),
        )
        .await
        .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    let first_del = owner
        .named_groups
        .read()
        .await
        .get(&gid)
        .unwrap()
        .minted_delegations
        .get(&a_hex)
        .cloned()
        .expect("minted at promotion");
    let life = first_del.expires_at - first_del.issued_at;

    // 40% elapsed (60% remaining) -> must not re-mint.
    remint_expiring_card_delegations_at(&owner, &gid, first_del.issued_at + (life * 2 / 5)).await;
    let after_early = owner
        .named_groups
        .read()
        .await
        .get(&gid)
        .unwrap()
        .minted_delegations
        .get(&a_hex)
        .cloned()
        .unwrap();
    assert_eq!(after_early.expires_at, first_del.expires_at);

    // 60% elapsed (40% remaining < 50%) -> must re-mint and advance watermark.
    let late_now = first_del.issued_at + (life * 3 / 5);
    remint_expiring_card_delegations_at(&owner, &gid, late_now).await;
    let (after_late, watermark) = {
        let groups = owner.named_groups.read().await;
        let info = groups.get(&gid).unwrap();
        (
            info.minted_delegations.get(&a_hex).cloned().unwrap(),
            info.max_minted_delegation_expires_at,
        )
    };
    assert!(after_late.expires_at > first_del.expires_at);
    assert_eq!(watermark, Some(after_late.expires_at));

    // Pre-upgrade admin (active Admin with no entry in minted_delegations) must be treated as due.
    {
        let mut groups = owner.named_groups.write().await;
        let info = groups.get_mut(&gid).unwrap();
        info.minted_delegations.remove(&a_hex);
    }
    assert_eq!(
        save_named_groups_checked(&owner).await?,
        AtomicWriteOutcome::Durable
    );
    remint_expiring_card_delegations_at(&owner, &gid, late_now + 10).await;
    assert!(
        owner
            .named_groups
            .read()
            .await
            .get(&gid)
            .unwrap()
            .minted_delegations
            .contains_key(&a_hex),
        "active admin promoted before upgrade (missing minted_delegations entry) must be minted"
    );

    // OwnerCertified / Home group must never mint a card delegation.
    let owner_user = x0x::identity::UserKeypair::generate()?;
    let owner_cert = x0x::identity::AgentCertificate::issue(
        &owner_user,
        owner.agent.identity().agent_keypair(),
    )?;
    let admin_a_cert = x0x::identity::AgentCertificate::issue(
        &owner_user,
        admin_a.agent.identity().agent_keypair(),
    )?;
    let owner_hex = agent_hex(&owner);
    let home_gid = hex::encode(blake3::hash(b"owner-certified-excluded").as_bytes());
    let mut home_policy = x0x::groups::GroupPolicyPreset::PublicRequestSecure.to_policy();
    home_policy.admission = x0x::groups::GroupAdmission::OwnerCertified(owner_user.user_id());
    let mut home_info = x0x::groups::GroupInfo::with_policy(
        "Home".to_string(),
        String::new(),
        owner.agent.agent_id(),
        home_gid.clone(),
        home_policy,
    );
    home_info
        .set_member_certificate(&owner_hex, owner_cert)
        .expect("bind owner cert");
    home_info.add_member(
        a_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(owner_hex),
        None,
    );
    home_info
        .set_member_certificate(&a_hex, admin_a_cert)
        .expect("bind admin_a cert");
    let now_ms = now_millis_u64();
    let verdict = home_info.owner_cert_verdict(&x0x::groups::owner_cert::OwnerCertEvidence::new(
        now_ms / 1000,
    ));
    home_info.seal_commit_with_owner_certs(
        owner.agent.identity().agent_keypair(),
        now_ms,
        &verdict,
    )?;
    let home_key = home_info.stable_group_id().to_string();
    owner
        .named_groups
        .write()
        .await
        .insert(home_key.clone(), home_info);
    assert_eq!(
        save_named_groups_checked(&owner).await?,
        AtomicWriteOutcome::Durable
    );

    let (status, body) = response_json(
        update_member_role(
            State(Arc::clone(&owner)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Path((home_key.clone(), a_hex)),
            Json(UpdateMemberRoleRequest {
                role: "admin".to_string(),
            }),
        )
        .await
        .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let home_after = owner
        .named_groups
        .read()
        .await
        .get(&home_key)
        .unwrap()
        .clone();
    assert!(home_after.minted_delegations.is_empty());
    assert!(home_after.max_minted_delegation_expires_at.is_none());
    Ok(())
}

async fn promote_admin_for_test(owner: &Arc<AppState>, gid: &str, target_hex: &str) -> Result<()> {
    let (status, body) = response_json(
        update_member_role(
            State(Arc::clone(owner)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Path((gid.to_string(), target_hex.to_string())),
            Json(UpdateMemberRoleRequest {
                role: "admin".to_string(),
            }),
        )
        .await
        .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(())
}

#[tokio::test]
async fn owner_offline_delegation_ban_remove_and_self_leave_raise_floor_and_remint_survivors(
) -> Result<()> {
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (admin_a, _a_dir) = secure_endpoint_test_state().await?;
    let (admin_b, _b_dir) = secure_endpoint_test_state().await?;
    let (survivor_c, _c_dir) = secure_endpoint_test_state().await?;
    let (visitor, _v_dir) = secure_endpoint_test_state().await?;

    let a_hex = agent_hex(&admin_a);
    let b_hex = agent_hex(&admin_b);
    let c_hex = agent_hex(&survivor_c);

    // 1. Ban of an admin raises floor, preserves pre-remint watermark, drops admin, re-mints survivor.
    let ban_gid =
        install_request_access_group(&owner, b"admin-ban-floor", &[a_hex.clone(), c_hex.clone()])
            .await;
    promote_admin_for_test(&owner, &ban_gid, &a_hex).await?;
    promote_admin_for_test(&owner, &ban_gid, &c_hex).await?;
    let (a_old_del, pre_ban_watermark) = {
        let groups = owner.named_groups.read().await;
        let info = groups.get(&ban_gid).unwrap();
        (
            info.minted_delegations.get(&a_hex).cloned().unwrap(),
            info.max_minted_delegation_expires_at.unwrap(),
        )
    };
    let (status, body) = response_json(
        ban_group_member(
            State(Arc::clone(&owner)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Path((ban_gid.clone(), a_hex.clone())),
        )
        .await
        .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ban_floor = {
        let groups = owner.named_groups.read().await;
        let info = groups.get(&ban_gid).unwrap();
        let floor = info
            .delegation_floor
            .expect("ban must set delegation_floor");
        assert_eq!(
            info.delegation_floor_until,
            Some(pre_ban_watermark),
            "ban floor_until must come from pre-remint watermark"
        );
        assert!(!info.minted_delegations.contains_key(&a_hex));
        let c_remint = info
            .minted_delegations
            .get(&c_hex)
            .expect("survivor C must be re-minted on ban");
        assert_eq!(c_remint.granted_at_revision, floor);
        floor
    };
    let owner_ban_card = signed_card_from(&owner, &ban_gid).await;
    assert_eq!(owner_ban_card.delegation_floor, Some(ban_floor));
    let (status, body) = import_card_response(&visitor, owner_ban_card.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut a_post_ban_card = owner_ban_card.clone();
    a_post_ban_card.revision += 1;
    a_post_ban_card.issued_at += 5;
    a_post_ban_card.delegation_floor = None;
    a_post_ban_card.delegation = Some(a_old_del);
    a_post_ban_card.sign(admin_a.agent.identity().agent_keypair())?;
    let (status, body) = import_card_response(&visitor, a_post_ban_card).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "delegation_floored");

    // 2. Remove of an admin runs the exact same shared step.
    let remove_gid = install_request_access_group(
        &owner,
        b"admin-remove-floor",
        &[b_hex.clone(), c_hex.clone()],
    )
    .await;
    {
        let mut groups = owner.named_groups.write().await;
        let info = groups.get_mut(&remove_gid).unwrap();
        let c_kem_b64 = BASE64.encode(&survivor_c.agent_kem_keypair.public_bytes);
        info.members_v2.get_mut(&c_hex).unwrap().kem_public_key_b64 = Some(c_kem_b64);
    }
    assert_eq!(
        save_named_groups_checked(&owner).await?,
        AtomicWriteOutcome::Durable
    );
    promote_admin_for_test(&owner, &remove_gid, &b_hex).await?;
    promote_admin_for_test(&owner, &remove_gid, &c_hex).await?;
    let pre_remove_watermark = owner
        .named_groups
        .read()
        .await
        .get(&remove_gid)
        .unwrap()
        .max_minted_delegation_expires_at
        .unwrap();
    let (status, body) = response_json(
        remove_named_group_member(
            State(Arc::clone(&owner)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Path((remove_gid.clone(), b_hex.clone())),
        )
        .await
        .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    {
        let groups = owner.named_groups.read().await;
        let info = groups.get(&remove_gid).unwrap();
        let floor = info
            .delegation_floor
            .expect("remove must set delegation_floor");
        assert_eq!(info.delegation_floor_until, Some(pre_remove_watermark));
        assert!(!info.minted_delegations.contains_key(&b_hex));
        let c_remint = info
            .minted_delegations
            .get(&c_hex)
            .expect("survivor C must be re-minted on remove");
        assert_eq!(c_remint.granted_at_revision, floor);
    }

    // 3. Self-leave of an admin (as seen by the owner) runs the exact same shared step.
    let leave_gid = install_request_access_group(
        &owner,
        b"admin-self-leave-floor",
        &[a_hex.clone(), c_hex.clone()],
    )
    .await;
    promote_admin_for_test(&owner, &leave_gid, &a_hex).await?;
    promote_admin_for_test(&owner, &leave_gid, &c_hex).await?;
    let (leave_info_snapshot, pre_leave_watermark) = {
        let groups = owner.named_groups.read().await;
        let info = groups.get(&leave_gid).unwrap();
        (info.clone(), info.max_minted_delegation_expires_at.unwrap())
    };
    let mut leaver_next = leave_info_snapshot;
    leaver_next.roster_revision = leaver_next.roster_revision.saturating_add(1);
    let leave_rev = leaver_next.roster_revision;
    leaver_next.remove_member(&a_hex, Some(a_hex.clone()));
    let leave_commit =
        leaver_next.seal_commit(admin_a.agent.identity().agent_keypair(), now_millis_u64())?;
    let self_leave_event = NamedGroupMetadataEvent::MemberRemoved {
        target_key_package_b64: None,
        group_id: leave_gid.clone(),
        revision: leave_rev,
        actor: a_hex.clone(),
        agent_id: a_hex.clone(),
        treekem_commit_b64: None,
        treekem_epoch: None,
        secret_epoch: None,
        commit: Some(leave_commit),
    };
    let applied = apply_named_group_metadata_event(
        &owner,
        self_leave_event,
        admin_a.agent.agent_id(),
        true,
        None,
    )
    .await;
    assert!(applied.accepted, "owner accepts admin self-leave");
    {
        let groups = owner.named_groups.read().await;
        let info = groups.get(&leave_gid).unwrap();
        let floor = info
            .delegation_floor
            .expect("self-leave of admin must set delegation_floor");
        assert_eq!(info.delegation_floor_until, Some(pre_leave_watermark));
        assert!(!info.minted_delegations.contains_key(&a_hex));
        let c_remint = info
            .minted_delegations
            .get(&c_hex)
            .expect("survivor C must be re-minted on admin self-leave");
        assert_eq!(c_remint.granted_at_revision, floor);
    }
    Ok(())
}

#[tokio::test]
async fn owner_offline_delegation_floor_persists_across_restart_and_corrupt_file_fails_closed(
) -> Result<()> {
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (admin, _admin_dir) = secure_endpoint_test_state().await?;
    let owner_hex = agent_hex(&owner);
    let admin_hex = agent_hex(&admin);
    let gid =
        install_request_access_group(&owner, b"floor-restart", std::slice::from_ref(&admin_hex))
            .await;
    let now_ms = now_millis_u64();

    // Part 1: Floor register survives a restart through the real server/mod.rs load path.
    let visitor_dir = tempfile::tempdir()?;
    let visitor_agent = Arc::new(
        Agent::builder()
            .with_network_config(x0x::network::NetworkConfig::default())
            .build()
            .await?,
    );
    let visitor_before =
        secure_endpoint_test_state_at(visitor_dir.path(), Arc::clone(&visitor_agent)).await?;

    let mut floored_owner = signed_card_from(&owner, &gid).await;
    floored_owner.revision = 5;
    floored_owner.delegation_floor = Some(5);
    floored_owner.issued_at = now_ms;
    floored_owner.expires_at = now_ms + 86_400_000;
    floored_owner.sign(owner.agent.identity().agent_keypair())?;

    let (status, body) = import_card_response(&visitor_before, floored_owner.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(visitor_dir.path().join("delegation-floors.json").exists());
    drop(visitor_before);

    // Restart with a fresh AppState on the same data_dir (empty card cache, real server load path).
    let visitor_after =
        secure_endpoint_test_state_at(visitor_dir.path(), Arc::clone(&visitor_agent)).await?;
    assert!(visitor_after.group_card_cache.read().await.is_empty());
    assert_eq!(
        visitor_after
            .delegation_floors
            .read()
            .await
            .get(&gid, &owner_hex),
        Some(5)
    );

    let pre_floor_del = x0x::groups::CardDelegation::mint(
        owner.agent.identity().agent_keypair(),
        &gid,
        &admin_hex,
        2,
        now_ms,
        x0x::groups::DEFAULT_DELEGATION_VALIDITY_MS,
    )?;
    let mut stale_del_card = floored_owner.clone();
    stale_del_card.revision = 6;
    stale_del_card.delegation_floor = None;
    stale_del_card.delegation = Some(pre_floor_del);
    stale_del_card.issued_at = now_ms + 5;
    stale_del_card.sign(admin.agent.identity().agent_keypair())?;

    let (status, body) = import_card_response(&visitor_after, stale_del_card).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "delegation_floored");

    // Part 2: Concurrent floor persists coalesce cleanly without corruption or rollback.
    let mut tasks = Vec::new();
    for idx in 0..8u8 {
        let mut extra_card = floored_owner.clone();
        extra_card.group_id = hex::encode(blake3::hash(&[0x50, idx]).as_bytes());
        extra_card.revision = 10 + u64::from(idx);
        extra_card.delegation_floor = Some(10 + u64::from(idx));
        extra_card.issued_at = now_ms + 10 + u64::from(idx);
        extra_card.sign(owner.agent.identity().agent_keypair())?;
        let state = Arc::clone(&visitor_after);
        tasks.push(tokio::spawn(async move {
            import_card_response(&state, extra_card).await
        }));
    }
    for task in tasks {
        let (status, body) = task.await?;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (_, reloaded_concurrent) =
        crate::server::load_delegation_floors_for_data_dir(visitor_dir.path()).await;
    assert!(!reloaded_concurrent.is_fail_closed());
    for idx in 0..8u8 {
        let g = hex::encode(blake3::hash(&[0x50, idx]).as_bytes());
        assert_eq!(
            reloaded_concurrent.get(&g, &owner_hex),
            Some(10 + u64::from(idx))
        );
    }

    // Part 3: Corrupt delegation-floors.json is set aside and fails closed until owner re-seeds.
    let corrupt_dir = tempfile::tempdir()?;
    let corrupt_path = corrupt_dir.path().join("delegation-floors.json");
    tokio::fs::write(&corrupt_path, b"{not valid json!!!").await?;

    let corrupt_visitor =
        secure_endpoint_test_state_at(corrupt_dir.path(), Arc::clone(&visitor_agent)).await?;
    assert!(
        corrupt_visitor
            .delegation_floors
            .read()
            .await
            .is_fail_closed(),
        "corrupt floor file must enter fail-closed mode"
    );
    let mut found_corrupt_backup = false;
    let mut rd = tokio::fs::read_dir(corrupt_dir.path()).await?;
    while let Some(entry) = rd.next_entry().await? {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("delegation-floors.json.corrupt.")
        {
            found_corrupt_backup = true;
            break;
        }
    }
    assert!(
        found_corrupt_backup,
        "corrupt floor file must be set aside, not silently discarded"
    );

    let live_del = x0x::groups::CardDelegation::mint(
        owner.agent.identity().agent_keypair(),
        &gid,
        &admin_hex,
        2,
        now_ms,
        x0x::groups::DEFAULT_DELEGATION_VALIDITY_MS,
    )?;
    let mut del_card = signed_card_from(&owner, &gid).await;
    del_card.revision = 3;
    del_card.delegation_floor = None;
    del_card.delegation = Some(live_del);
    del_card.issued_at = now_ms + 2;
    del_card.expires_at = now_ms + 86_400_000;
    del_card.sign(admin.agent.identity().agent_keypair())?;

    // Delegated card refused fail-closed before owner card re-seeds this (group, owner).
    let (status, body) = import_card_response(&corrupt_visitor, del_card.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "delegation_floored");

    // Second restart still stays fail-closed for unseeded groups.
    drop(corrupt_visitor);
    let corrupt_visitor_2 =
        secure_endpoint_test_state_at(corrupt_dir.path(), Arc::clone(&visitor_agent)).await?;
    assert!(corrupt_visitor_2
        .delegation_floors
        .read()
        .await
        .is_fail_closed());
    let (status, body) = import_card_response(&corrupt_visitor_2, del_card.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "delegation_floored");

    // Replayed pre-corruption unfloored owner card (issued_at <= fail_closed_since_ms)
    // must NOT re-seed (gid, owner_hex), so the delegated card stays refused.
    let fail_closed_since = corrupt_visitor_2
        .delegation_floors
        .read()
        .await
        .fail_closed_since_ms()
        .expect("fail-closed timestamp recorded");
    let mut pre_corrupt_owner = signed_card_from(&owner, &gid).await;
    pre_corrupt_owner.revision = 2;
    pre_corrupt_owner.delegation_floor = None;
    pre_corrupt_owner.issued_at = fail_closed_since.saturating_sub(1_000);
    pre_corrupt_owner.expires_at = fail_closed_since + 86_400_000;
    pre_corrupt_owner.sign(owner.agent.identity().agent_keypair())?;
    let (status, body) = import_card_response(&corrupt_visitor_2, pre_corrupt_owner).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = import_card_response(&corrupt_visitor_2, del_card.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "delegation_floored");

    // Post-corruption verified owner card (issued_at > fail_closed_since_ms)
    // re-seeds (gid, owner_hex).
    let mut owner_reseed = signed_card_from(&owner, &gid).await;
    owner_reseed.revision = 2;
    owner_reseed.delegation_floor = None;
    owner_reseed.issued_at = fail_closed_since.saturating_add(1);
    owner_reseed.expires_at = fail_closed_since + 86_400_000;
    owner_reseed.sign(owner.agent.identity().agent_keypair())?;
    let (status, body) = import_card_response(&corrupt_visitor_2, owner_reseed).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Now the valid delegated card for (gid, owner_hex) is admitted.
    let (status, body) = import_card_response(&corrupt_visitor_2, del_card).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(())
}

#[tokio::test]
async fn owner_offline_delegation_stranger_discovery_flood_capped_and_debounced() -> Result<()> {
    let (honest_owner, _honest_dir) = secure_endpoint_test_state().await?;
    let (pinned_owner, _pinned_dir) = secure_endpoint_test_state().await?;
    let (stranger, _stranger_dir) = secure_endpoint_test_state().await?;
    let (visitor, _visitor_dir) = secure_endpoint_test_state().await?;

    let honest_hex = agent_hex(&honest_owner);
    let pinned_hex = agent_hex(&pinned_owner);
    let stranger_hex = agent_hex(&stranger);
    let now_ms = now_millis_u64();

    // Visitor imports pinned_owner's floored card (creating a pinned stub in named_groups).
    let pinned_gid = install_request_access_group(&pinned_owner, b"pinned-floor", &[]).await;
    let mut pinned_card = signed_card_from(&pinned_owner, &pinned_gid).await;
    pinned_card.revision = 4;
    pinned_card.delegation_floor = Some(4);
    pinned_card.issued_at = now_ms;
    pinned_card.expires_at = now_ms + 86_400_000;
    pinned_card.sign(pinned_owner.agent.identity().agent_keypair())?;
    let (status, body) = import_card_response(&visitor, pinned_card).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Visitor also learns one unpinned floor from honest_owner via global discovery.
    let honest_gid = install_request_access_group(&honest_owner, b"honest-unpinned", &[]).await;
    let mut honest_card = signed_card_from(&honest_owner, &honest_gid).await;
    honest_card.revision = 3;
    honest_card.delegation_floor = Some(3);
    honest_card.issued_at = now_ms;
    honest_card.expires_at = now_ms + 86_400_000;
    honest_card.sign(honest_owner.agent.identity().agent_keypair())?;
    apply_global_discovery_payload(&visitor, &discovery_event_bytes(&honest_card)).await;

    // Stranger floods self-signed floored cards for fresh group IDs over global discovery.
    let flood_count = x0x::groups::DEFAULT_FLOOR_REGISTER_PER_OWNER_CAP + 20;
    for idx in 0..flood_count {
        let mut card = honest_card.clone();
        card.group_id =
            hex::encode(blake3::hash(&format!("stranger-flood-{idx}").into_bytes()).as_bytes());
        card.owner_agent_id = stranger_hex.clone();
        card.revision = 1;
        card.delegation_floor = Some(1);
        card.issued_at = now_ms + 10 + idx as u64;
        card.expires_at = now_ms + 86_400_000;
        card.sign(stranger.agent.identity().agent_keypair())?;
        apply_global_discovery_payload(&visitor, &discovery_event_bytes(&card)).await;
    }

    {
        let floors = visitor.delegation_floors.read().await;
        assert_eq!(
            floors.owner_entry_count(&stranger_hex),
            x0x::groups::DEFAULT_FLOOR_REGISTER_PER_OWNER_CAP,
            "stranger cards cached only in group_card_cache must count against the per-owner unpinned cap"
        );
        assert_eq!(
            floors.get(&pinned_gid, &pinned_hex),
            Some(4),
            "pinned group's floor must survive stranger flood"
        );
        assert_eq!(
            floors.get(&honest_gid, &honest_hex),
            Some(3),
            "stranger flood must only churn its own per-owner quota"
        );
    }

    // Unpinned burst writes were debounced (disk lags in-memory mutation_gen);
    // explicit flush persists the latest capped snapshot.
    let gen_before_flush = visitor.delegation_floors.read().await.mutation_gen();
    let persisted_before_flush = visitor
        .delegation_floors_persistence_lock
        .lock()
        .await
        .persisted_gen;
    assert!(
        persisted_before_flush < gen_before_flush,
        "burst of unpinned stranger discovery cards must be debounced instead of fsyncing every card"
    );

    flush_delegation_floors_if_dirty(&visitor).await;
    let persisted_after_flush = visitor
        .delegation_floors_persistence_lock
        .lock()
        .await
        .persisted_gen;
    assert_eq!(persisted_after_flush, gen_before_flush);
    let reloaded =
        x0x::groups::DelegationFloorRegister::load_from(&visitor.delegation_floors_path).await;
    assert_eq!(
        reloaded.owner_entry_count(&stranger_hex),
        x0x::groups::DEFAULT_FLOOR_REGISTER_PER_OWNER_CAP
    );
    assert_eq!(reloaded.get(&pinned_gid, &pinned_hex), Some(4));
    Ok(())
}

#[tokio::test]
async fn owner_offline_delegation_periodic_remint_tick_mints_pre_upgrade_admins() -> Result<()> {
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (other_owner, _other_dir) = secure_endpoint_test_state().await?;
    let (admin_a, _a_dir) = secure_endpoint_test_state().await?;
    let (member_m, _m_dir) = secure_endpoint_test_state().await?;

    let owner_hex = agent_hex(&owner);
    let a_hex = agent_hex(&admin_a);
    let m_hex = agent_hex(&member_m);
    let now_ms = now_millis_u64();

    // 1. Pre-upgrade owner-held RequestAccess group: active non-owner Admin with
    //    EMPTY minted_delegations (the Willie/keeper scenario).
    let pre_upgrade_gid =
        install_request_access_group(&owner, b"pre-upgrade-willie", std::slice::from_ref(&a_hex))
            .await;
    {
        let mut groups = owner.named_groups.write().await;
        let info = groups.get_mut(&pre_upgrade_gid).unwrap();
        info.set_member_role(&a_hex, x0x::groups::GroupRole::Admin);
        assert!(info.minted_delegations.is_empty());
    }

    // 2. Owner-held OwnerCertified (Home) group with active non-owner Admin -> excluded.
    let owner_user = x0x::identity::UserKeypair::generate()?;
    let owner_cert = x0x::identity::AgentCertificate::issue(
        &owner_user,
        owner.agent.identity().agent_keypair(),
    )?;
    let admin_cert = x0x::identity::AgentCertificate::issue(
        &owner_user,
        admin_a.agent.identity().agent_keypair(),
    )?;
    let home_gid = hex::encode(blake3::hash(b"tick-home-excluded").as_bytes());
    let mut home_policy = x0x::groups::GroupPolicyPreset::PublicRequestSecure.to_policy();
    home_policy.admission = x0x::groups::GroupAdmission::OwnerCertified(owner_user.user_id());
    let mut home_info = x0x::groups::GroupInfo::with_policy(
        "Home".to_string(),
        String::new(),
        owner.agent.agent_id(),
        home_gid.clone(),
        home_policy,
    );
    home_info
        .set_member_certificate(&owner_hex, owner_cert)
        .expect("bind owner cert");
    home_info.add_member(
        a_hex.clone(),
        x0x::groups::GroupRole::Admin,
        Some(owner_hex.clone()),
        None,
    );
    home_info
        .set_member_certificate(&a_hex, admin_cert)
        .expect("bind admin cert");
    let home_verdict = home_info.owner_cert_verdict(
        &x0x::groups::owner_cert::OwnerCertEvidence::new(now_ms / 1000),
    );
    home_info.seal_commit_with_owner_certs(
        owner.agent.identity().agent_keypair(),
        now_ms,
        &home_verdict,
    )?;
    owner
        .named_groups
        .write()
        .await
        .insert(home_gid.clone(), home_info);

    // 3. Withdrawn owner-held RequestAccess group with active non-owner Admin -> excluded.
    let withdrawn_gid =
        install_request_access_group(&owner, b"tick-withdrawn", std::slice::from_ref(&a_hex)).await;
    {
        let mut groups = owner.named_groups.write().await;
        let info = groups.get_mut(&withdrawn_gid).unwrap();
        info.set_member_role(&a_hex, x0x::groups::GroupRole::Admin);
        info.withdrawn = true;
    }

    // 4. Owner-held RequestAccess group with only regular Members -> excluded.
    let member_only_gid =
        install_request_access_group(&owner, b"tick-member-only", std::slice::from_ref(&m_hex))
            .await;

    // 5. Non-owner RequestAccess group (this node is Admin, not Owner) -> excluded.
    let non_owner_gid = hex::encode(blake3::hash(b"tick-non-owner").as_bytes());
    let mut non_owner_info = x0x::groups::GroupInfo::with_policy(
        "Not Mine".to_string(),
        String::new(),
        other_owner.agent.agent_id(),
        non_owner_gid.clone(),
        x0x::groups::GroupPolicyPreset::PublicRequestSecure.to_policy(),
    );
    non_owner_info.add_member(
        owner_hex.clone(),
        x0x::groups::GroupRole::Admin,
        Some(agent_hex(&other_owner)),
        None,
    );
    non_owner_info.add_member(
        a_hex.clone(),
        x0x::groups::GroupRole::Admin,
        Some(agent_hex(&other_owner)),
        None,
    );
    non_owner_info.seal_commit(other_owner.agent.identity().agent_keypair(), now_ms)?;
    owner
        .named_groups
        .write()
        .await
        .insert(non_owner_gid.clone(), non_owner_info);

    assert_eq!(
        save_named_groups_checked(&owner).await?,
        AtomicWriteOutcome::Durable
    );

    // Verify the production selection filter directly AND drive the production tick.
    {
        let groups = owner.named_groups.read().await;
        let selected = group_ids_eligible_for_card_delegation_remint(&groups, &owner_hex);
        assert_eq!(selected, vec![pre_upgrade_gid.clone()]);
    }

    crate::server::run_group_card_republish_and_remint_tick(&owner).await;

    let groups = owner.named_groups.read().await;
    let minted = groups
        .get(&pre_upgrade_gid)
        .unwrap()
        .minted_delegations
        .get(&a_hex)
        .expect("production periodic tick must mint delegation for pre-upgrade admin");
    assert_eq!(minted.delegate_agent_id, a_hex);
    assert_eq!(minted.owner_agent_id, owner_hex);
    assert!(groups.get(&home_gid).unwrap().minted_delegations.is_empty());
    assert!(groups
        .get(&withdrawn_gid)
        .unwrap()
        .minted_delegations
        .is_empty());
    assert!(groups
        .get(&member_only_gid)
        .unwrap()
        .minted_delegations
        .is_empty());
    assert!(groups
        .get(&non_owner_gid)
        .unwrap()
        .minted_delegations
        .is_empty());
    Ok(())
}

#[tokio::test]
async fn owner_offline_delegation_stub_withdrawal_requires_genesis_owner_signer() -> Result<()> {
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (rogue, _rogue_dir) = secure_endpoint_test_state().await?;
    let (visitor, _visitor_dir) = secure_endpoint_test_state().await?;

    let gid = install_request_access_group(&owner, b"stub-withdrawal-gate", &[]).await;
    let owner_hex = agent_hex(&owner);
    let owner_card = signed_card_from(&owner, &gid).await;

    let (status, body) = import_card_response(&visitor, owner_card.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let initial_stub_rev = visitor
        .named_groups
        .read()
        .await
        .get(&gid)
        .expect("stub exists")
        .state_revision;

    visitor.group_card_cache.write().await.clear();
    visitor.group_card_trust.write().await.clear();
    assert_eq!(
        visitor.delegation_floors.read().await.get(&gid, &owner_hex),
        None
    );

    let now_ms = now_millis_u64();
    let mut rogue_withdrawn = owner_card.clone();
    rogue_withdrawn.owner_agent_id = owner_hex.clone();
    rogue_withdrawn.withdrawn = true;
    rogue_withdrawn.delegation = None;
    rogue_withdrawn.revision = initial_stub_rev.saturating_add(1);
    rogue_withdrawn.issued_at = now_ms;
    rogue_withdrawn.expires_at = now_ms + 86_400_000;
    rogue_withdrawn.sign(rogue.agent.identity().agent_keypair())?;

    let _ = import_card_response(&visitor, rogue_withdrawn).await;
    {
        let groups = visitor.named_groups.read().await;
        let stub = groups.get(&gid).expect("stub preserved");
        assert!(!stub.withdrawn);
        assert_eq!(stub.state_revision, initial_stub_rev);
    }

    let mut owner_withdrawn = owner_card;
    owner_withdrawn.owner_agent_id = owner_hex;
    owner_withdrawn.withdrawn = true;
    owner_withdrawn.delegation = None;
    owner_withdrawn.revision = initial_stub_rev.saturating_add(1);
    owner_withdrawn.issued_at = now_ms + 1;
    owner_withdrawn.expires_at = now_ms + 86_400_000;
    owner_withdrawn.sign(owner.agent.identity().agent_keypair())?;

    let (status, body) = import_card_response(&visitor, owner_withdrawn).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    {
        let groups = visitor.named_groups.read().await;
        let stub = groups.get(&gid).expect("tombstone retained");
        assert!(stub.withdrawn);
        assert_eq!(stub.state_revision, initial_stub_rev.saturating_add(1));
    }
    Ok(())
}

#[tokio::test]
async fn owner_offline_delegation_live_cache_pin_survives_multi_key_global_flood() -> Result<()> {
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (admin_a, _a_dir) = secure_endpoint_test_state().await?;
    let (admin_c, _c_dir) = secure_endpoint_test_state().await?;
    let (visitor, _visitor_dir) = secure_endpoint_test_state().await?;

    let global_cap = 8;
    let per_owner_cap = 4;
    *visitor.delegation_floors.write().await =
        x0x::groups::DelegationFloorRegister::new(global_cap, per_owner_cap);

    let owner_hex = agent_hex(&owner);
    let a_hex = agent_hex(&admin_a);
    let c_hex = agent_hex(&admin_c);
    let gid = install_request_access_group(
        &owner,
        b"live-cache-global-pin",
        &[a_hex.clone(), c_hex.clone()],
    )
    .await;
    let now_ms = now_millis_u64();

    let del_a = x0x::groups::CardDelegation::mint(
        owner.agent.identity().agent_keypair(),
        &gid,
        &a_hex,
        1,
        now_ms,
        x0x::groups::DEFAULT_DELEGATION_VALIDITY_MS,
    )?;
    let del_c = x0x::groups::CardDelegation::mint(
        owner.agent.identity().agent_keypair(),
        &gid,
        &c_hex,
        3,
        now_ms + 2,
        x0x::groups::DEFAULT_DELEGATION_VALIDITY_MS,
    )?;

    let mut owner_floored = signed_card_from(&owner, &gid).await;
    owner_floored.revision = 3;
    owner_floored.delegation_floor = Some(3);
    owner_floored.issued_at = now_ms + 1;
    owner_floored.expires_at = now_ms + 86_400_000;
    owner_floored.sign(owner.agent.identity().agent_keypair())?;
    apply_global_discovery_payload(&visitor, &discovery_event_bytes(&owner_floored)).await;

    let mut c_card = owner_floored.clone();
    c_card.revision = 4;
    c_card.delegation_floor = None;
    c_card.delegation = Some(del_c);
    c_card.issued_at = now_ms + 3;
    c_card.expires_at = now_ms + 86_400_000;
    c_card.sign(admin_c.agent.identity().agent_keypair())?;
    apply_global_discovery_payload(&visitor, &discovery_event_bytes(&c_card)).await;

    assert!(visitor.named_groups.read().await.get(&gid).is_none());

    let expired_gid = hex::encode(blake3::hash(b"expired-cache-entry").as_bytes());
    let mut expired_card = owner_floored.clone();
    expired_card.group_id = expired_gid.clone();
    expired_card.issued_at = now_ms.saturating_sub(100_000);
    expired_card.expires_at = now_ms.saturating_sub(1_000);
    let unproven_gid = hex::encode(blake3::hash(b"unproven-cache-entry").as_bytes());
    let mut unproven_card = owner_floored.clone();
    unproven_card.group_id = unproven_gid.clone();
    {
        let mut cache = visitor.group_card_cache.write().await;
        let mut trust = visitor.group_card_trust.write().await;
        cache.insert(expired_gid.clone(), expired_card);
        trust.insert(
            expired_gid.clone(),
            x0x::groups::CachedCardTrust::OwnerSigned,
        );
        cache.insert(unproven_gid.clone(), unproven_card);
        trust.insert(unproven_gid.clone(), x0x::groups::CachedCardTrust::Unproven);
    }

    let pinned = collect_pinned_floor_keys(&visitor, now_ms + 5).await;
    assert!(!pinned.held.contains(&(gid.clone(), owner_hex.clone())));
    assert!(pinned
        .live_cache
        .contains(&(gid.clone(), owner_hex.clone())));
    assert!(!pinned
        .live_cache
        .contains(&(expired_gid, owner_hex.clone())));
    assert!(!pinned
        .live_cache
        .contains(&(unproven_gid, owner_hex.clone())));

    for idx in 0..24u64 {
        let fresh_kp = x0x::identity::AgentKeypair::generate()?;
        let fresh_owner = hex::encode(fresh_kp.agent_id().as_bytes());
        let mut flood_card = owner_floored.clone();
        flood_card.group_id =
            hex::encode(blake3::hash(&format!("multi-key-flood-{idx}").into_bytes()).as_bytes());
        flood_card.owner_agent_id = fresh_owner;
        flood_card.revision = 1;
        flood_card.delegation_floor = Some(1);
        flood_card.issued_at = now_ms + 10 + idx;
        flood_card.expires_at = now_ms + 86_400_000;
        flood_card.sign(&fresh_kp)?;
        maybe_record_floor_from_card(
            &visitor,
            &flood_card,
            true,
            false,
            false,
            now_ms + 10 + idx,
            false,
        )
        .await;
    }

    {
        let floors = visitor.delegation_floors.read().await;
        assert_eq!(floors.get(&gid, &owner_hex), Some(3));
        assert!(floors.len() <= global_cap + 1, "len = {}", floors.len());
    }

    let mut demoted_a_card = owner_floored;
    demoted_a_card.revision = 5;
    demoted_a_card.delegation_floor = None;
    demoted_a_card.delegation = Some(del_a);
    demoted_a_card.issued_at = now_ms + 50;
    demoted_a_card.expires_at = now_ms + 86_400_000;
    demoted_a_card.sign(admin_a.agent.identity().agent_keypair())?;

    let (status, body) = import_card_response(&visitor, demoted_a_card).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["detail"], "delegation_floored");
    Ok(())
}

#[tokio::test]
async fn owner_offline_delegation_gossip_card_preserves_stub_roster_and_commit_head() -> Result<()>
{
    let (owner, _owner_dir) = secure_endpoint_test_state().await?;
    let (bob, _bob_dir) = secure_endpoint_test_state().await?;
    let (charlie, _charlie_dir) = secure_endpoint_test_state().await?;
    let (dave, _dave_dir) = secure_endpoint_test_state().await?;

    let owner_hex = agent_hex(&owner);
    let bob_hex = agent_hex(&bob);
    let charlie_hex = agent_hex(&charlie);
    let gid = install_request_access_group(&owner, b"gossip-card-stub-preserve", &[]).await;
    let initial_card = signed_card_from(&owner, &gid).await;

    for visitor in [&bob, &charlie, &dave] {
        let (status, body) = import_card_response(visitor, initial_card.clone()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        visitor
            .named_group_test_recorders
            .metadata_publish_force_ok
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    let (status, body) = response_json(
        create_join_request(State(Arc::clone(&bob)), Path(gid.clone()), None)
            .await
            .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let bob_req_id = body["request_id"].as_str().unwrap().to_string();
    let bob_stub = bob.named_groups.read().await.get(&gid).unwrap().clone();
    let bob_req = bob_stub.join_requests.get(&bob_req_id).unwrap().clone();
    let bob_commit = bob_stub.commit_log.last().unwrap().commit.clone();
    let bob_request_event = NamedGroupMetadataEvent::JoinRequestCreated {
        group_id: gid.clone(),
        request_id: bob_req_id.clone(),
        requester_agent_id: bob_hex.clone(),
        message: bob_req.message.clone(),
        ts: bob_req.created_at,
        requester_kem_public_key_b64: None,
        treekem_key_package_b64: None,
        commit: Some(bob_commit),
    };

    for node in [&owner, &charlie, &dave] {
        let res = apply_named_group_metadata_event(
            node,
            bob_request_event.clone(),
            bob.agent.agent_id(),
            true,
            None,
        )
        .await;
        assert!(res.accepted);
    }

    let owner_after_bob_req = owner.named_groups.read().await.get(&gid).unwrap().clone();
    let bob_approval_event = build_signed_approval_for_stub(
        &owner_after_bob_req,
        owner.agent.identity().agent_keypair(),
        &bob_req_id,
        &bob_hex,
        now_millis_u64(),
    );
    let owner_approved = apply_named_group_metadata_event(
        &owner,
        bob_approval_event.clone(),
        owner.agent.agent_id(),
        true,
        None,
    )
    .await;
    assert!(owner_approved.accepted);
    let owner_card_after_bob = signed_card_from(&owner, &gid).await;

    let charlie_applied_approval = apply_named_group_metadata_event(
        &charlie,
        bob_approval_event.clone(),
        owner.agent.agent_id(),
        true,
        None,
    )
    .await;
    assert!(charlie_applied_approval.accepted);

    apply_global_discovery_payload(&charlie, &discovery_event_bytes(&owner_card_after_bob)).await;
    {
        let groups = charlie.named_groups.read().await;
        let stub = groups.get(&gid).unwrap();
        assert!(stub.members_v2.contains_key(&owner_hex));
        assert!(stub.members_v2.contains_key(&bob_hex));
        assert_eq!(stub.state_revision, owner_card_after_bob.revision);
        assert_eq!(stub.state_hash, owner_card_after_bob.state_hash);
    }

    let (status, body) = response_json(
        create_join_request(State(Arc::clone(&charlie)), Path(gid.clone()), None)
            .await
            .into_response(),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let charlie_req_id = body["request_id"].as_str().unwrap().to_string();
    let charlie_stub = charlie.named_groups.read().await.get(&gid).unwrap().clone();
    let charlie_req = charlie_stub
        .join_requests
        .get(&charlie_req_id)
        .unwrap()
        .clone();
    let charlie_commit = charlie_stub.commit_log.last().unwrap().commit.clone();
    let charlie_request_event = NamedGroupMetadataEvent::JoinRequestCreated {
        group_id: gid.clone(),
        request_id: charlie_req_id,
        requester_agent_id: charlie_hex,
        message: charlie_req.message,
        ts: charlie_req.created_at,
        requester_kem_public_key_b64: None,
        treekem_key_package_b64: None,
        commit: Some(charlie_commit),
    };
    let owner_accepted_charlie = apply_named_group_metadata_event(
        &owner,
        charlie_request_event,
        charlie.agent.agent_id(),
        true,
        None,
    )
    .await;
    assert!(owner_accepted_charlie.accepted);

    apply_global_discovery_payload(&dave, &discovery_event_bytes(&owner_card_after_bob)).await;
    let dave_applied_approval = apply_named_group_metadata_event(
        &dave,
        bob_approval_event,
        owner.agent.agent_id(),
        true,
        None,
    )
    .await;
    assert!(dave_applied_approval.accepted);
    {
        let groups = dave.named_groups.read().await;
        let stub = groups.get(&gid).unwrap();
        assert!(stub.members_v2.contains_key(&bob_hex));
        assert_eq!(stub.state_revision, owner_card_after_bob.revision);
        assert_eq!(stub.state_hash, owner_card_after_bob.state_hash);
    }

    Ok(())
}
