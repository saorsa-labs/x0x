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
    let (status, body) = import_card_response(&visitor_b2, a_later_card).await;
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
        |_| true,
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

    // OwnerCertified / Home group must never mint a card delegation.
    let home_gid = hex::encode(blake3::hash(b"owner-certified-excluded").as_bytes());
    let mut home_policy = x0x::groups::GroupPolicyPreset::PublicRequestSecure.to_policy();
    home_policy.admission =
        x0x::groups::GroupAdmission::OwnerCertified(x0x::identity::UserId([0x77; 32]));
    let mut home_info = x0x::groups::GroupInfo::with_policy(
        "Home".to_string(),
        String::new(),
        owner.agent.agent_id(),
        home_gid.clone(),
        home_policy,
    );
    home_info.add_member(
        a_hex.clone(),
        x0x::groups::GroupRole::Member,
        Some(agent_hex(&owner)),
        None,
    );
    home_info.seal_commit(owner.agent.identity().agent_keypair(), now_millis_u64())?;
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
