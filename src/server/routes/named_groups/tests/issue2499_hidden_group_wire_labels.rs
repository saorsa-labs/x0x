use super::*;
use crate::identity::AgentKeypair;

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
    state
        .named_group_test_recorders
        .metadata_publish_force_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    Ok((state, dir))
}

#[test]
fn issue2499_policy_matrix_suppresses_plaintext_wire_labels() {
    let presets = [
        (x0x::groups::GroupPolicyPreset::PrivateSecure, true),
        (x0x::groups::GroupPolicyPreset::PublicRequestSecure, true),
        (x0x::groups::GroupPolicyPreset::PublicOpen, false),
        (x0x::groups::GroupPolicyPreset::PublicAnnounce, false),
    ];
    for (preset, expected_suppressed) in presets {
        let policy = preset.to_policy();
        assert_eq!(
            group_suppresses_plaintext_wire_labels(&policy),
            expected_suppressed,
            "preset {preset:?} suppression mismatch"
        );
        assert_eq!(
            wire_display_name_for_policy(&policy, Some("canary-label".to_string())),
            (!expected_suppressed).then(|| "canary-label".to_string()),
            "preset {preset:?} wire_display_name mismatch"
        );
        let chat = build_chat_group_event_announcement(
            &policy,
            "created",
            "0123456789abcdef",
            Some("canary-creator"),
            None,
            "canary-group",
        );
        assert_eq!(
            chat.is_none(),
            expected_suppressed,
            "preset {preset:?} chat announcement mismatch"
        );
    }

    // Hidden + SignedPublic must also suppress plaintext labels on the wire.
    let mut hidden_public = x0x::groups::GroupPolicyPreset::PublicOpen.to_policy();
    hidden_public.discoverability = x0x::groups::GroupDiscoverability::Hidden;
    assert!(group_suppresses_plaintext_wire_labels(&hidden_public));
    assert_eq!(
        wire_display_name_for_policy(&hidden_public, Some("canary-label".to_string())),
        None
    );
    assert!(build_chat_group_event_announcement(
        &hidden_public,
        "joined",
        "0123456789abcdef",
        Some("canary-joiner"),
        Some("group-1"),
        "canary-hidden-group",
    )
    .is_none());
}

#[tokio::test]
async fn issue2499_hidden_mls_add_member_keeps_label_local_and_off_wire() -> anyhow::Result<()> {
    let (state, _dir) = daemon_state().await?;

    let create_resp = create_named_group(
        State(Arc::clone(&state)),
        Json(CreateGroupRequest {
            name: "canary-group-9cba68".to_string(),
            description: "private harness group".to_string(),
            display_name: Some("canary-creator-9cba68".to_string()),
            preset: Some("private_secure".to_string()),
            policy: None,
            tags: Vec::new(),
        }),
    )
    .await
    .into_response();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let create_body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(create_resp.into_body(), usize::MAX).await?)?;
    let group_id = create_body["group_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing group_id in create response"))?
        .to_string();

    let sub_kp = AgentKeypair::generate()?;
    let sub_agent_hex = hex::encode(sub_kp.agent_id().as_bytes());
    let tk_seed = [0x42u8; 32];
    let prepared = x0x_identity::mls_member::prepare_member(sub_kp.agent_id(), &tk_seed)?;
    let kp_b64 = base64::engine::general_purpose::STANDARD.encode(prepared.key_package_bytes());

    let add_resp = add_named_group_member(
        State(Arc::clone(&state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(group_id.clone()),
        Json(AddNamedGroupMemberRequest {
            agent_id: sub_agent_hex.clone(),
            display_name: Some("canary-9cba68".to_string()),
            treekem_key_package_b64: Some(kp_b64),
        }),
    )
    .await
    .into_response();
    let add_status = add_resp.status();
    let add_bytes = axum::body::to_bytes(add_resp.into_body(), usize::MAX).await?;
    anyhow::ensure!(
        add_status == StatusCode::OK,
        "add_named_group_member failed: {add_status} {}",
        String::from_utf8_lossy(&add_bytes)
    );

    // Local state must still retain the operator's chosen label.
    {
        let groups = state.named_groups.read().await;
        let info = groups
            .get(&group_id)
            .ok_or_else(|| anyhow::anyhow!("group missing from local store"))?;
        assert_eq!(info.display_name(&sub_agent_hex), "canary-9cba68");
        assert_eq!(
            info.members_v2
                .get(&sub_agent_hex)
                .and_then(|m| m.display_name.as_deref()),
            Some("canary-9cba68")
        );
    }

    // Every published wire payload must omit the member label, creator label, and group name.
    let published = state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert!(
        !published.is_empty(),
        "expected MemberAdded metadata event to be recorded"
    );
    let mut saw_member_added = false;
    for (topic, bytes) in &published {
        let raw = String::from_utf8_lossy(bytes);
        assert!(
            !raw.contains("canary-9cba68"),
            "leaked member display_name on topic {topic}: {raw}"
        );
        assert!(
            !raw.contains("canary-creator-9cba68"),
            "leaked creator display_name on topic {topic}: {raw}"
        );
        assert!(
            !raw.contains("canary-group-9cba68"),
            "leaked group_name on topic {topic}: {raw}"
        );
        if let Ok(NamedGroupMetadataEvent::MemberAdded {
            agent_id,
            display_name,
            member_joined_recovery,
            member_recovery_history,
            ..
        }) = serde_json::from_slice::<NamedGroupMetadataEvent>(bytes)
        {
            if agent_id == sub_agent_hex {
                saw_member_added = true;
                assert_eq!(display_name, None, "MemberAdded.display_name must be None");
                if let Some(recovery) = member_joined_recovery {
                    let recovery_json = serde_json::to_string(&recovery)?;
                    assert!(!recovery_json.contains("canary-9cba68"));
                }
                let history_json = serde_json::to_string(&member_recovery_history)?;
                assert!(!history_json.contains("canary-9cba68"));
                assert!(!history_json.contains("canary-creator-9cba68"));
            }
        }
    }
    assert!(
        saw_member_added,
        "expected to inspect the MemberAdded event for the enrolled sub-agent"
    );

    // The cached TreeKEM recovery record for the added member must also omit display_name.
    {
        let cache = state.treekem_member_key_packages.state.read().await;
        assert!(
            !cache.entries.is_empty(),
            "expected TreeKEM recovery cache to hold the added member record"
        );
        for record in cache.entries.values() {
            let record_json = serde_json::to_string(&record.event)?;
            assert!(
                !record_json.contains("canary-9cba68"),
                "leaked display_name in recovery record: {record_json}"
            );
            assert!(
                !record_json.contains("canary-creator-9cba68"),
                "leaked creator display_name in recovery record: {record_json}"
            );
        }
    }

    Ok(())
}

#[test]
fn issue2499_signed_member_joined_omits_display_name_for_hidden_group_and_verifies(
) -> anyhow::Result<()> {
    let creator_kp = AgentKeypair::generate()?;
    let joiner_kp = AgentKeypair::generate()?;
    let joiner_hex = hex::encode(joiner_kp.agent_id().as_bytes());
    let group_id = "24".repeat(32);

    let mut info = x0x::groups::GroupInfo::with_policy(
        "canary-hidden-join-group".to_string(),
        "desc".to_string(),
        creator_kp.agent_id(),
        group_id.clone(),
        x0x::groups::GroupPolicyPreset::PrivateSecure.to_policy(),
    );
    info.recompute_state_hash();
    let mut invite = x0x::groups::invite::SignedInvite::new(
        info.mls_group_id.clone(),
        info.name.clone(),
        &creator_kp.agent_id(),
        3_600,
    );
    super::super::super::identity::populate_invite_base_state(&mut invite, &info, None);
    invite
        .sign_v4(&creator_kp, None)
        .map_err(|e| anyhow::anyhow!("sign invite: {e}"))?;

    let resend = build_signed_member_joined_resend(
        &info,
        &joiner_hex,
        &invite,
        &Some("canary-joiner-label".to_string()),
        &None,
        &joiner_kp,
        None,
        None,
    )
    .ok_or_else(|| anyhow::anyhow!("expected signed MemberJoined resend"))?;

    let wire_json = String::from_utf8_lossy(&resend.payload);
    assert!(
        !wire_json.contains("canary-joiner-label"),
        "MemberJoined wire bytes leaked display_name: {wire_json}"
    );
    match &resend.event {
        NamedGroupMetadataEvent::MemberJoined {
            display_name,
            group_id: ev_gid,
            stable_group_id,
            member_agent_id,
            member_public_key_b64,
            role,
            inviter_agent_id,
            invite_secret,
            ts_ms,
            treekem_key_package_b64,
            signature_b64,
            ..
        } => {
            assert_eq!(display_name, &None);
            let canonical = canonical_member_joined_bytes(
                ev_gid,
                stable_group_id.as_deref(),
                member_agent_id,
                member_public_key_b64,
                *role,
                display_name.as_deref(),
                inviter_agent_id,
                invite_secret,
                *ts_ms,
                treekem_key_package_b64.as_deref(),
            );
            let pk_bytes =
                base64::engine::general_purpose::STANDARD.decode(member_public_key_b64)?;
            let sig_bytes = base64::engine::general_purpose::STANDARD.decode(signature_b64)?;
            let pk = ant_quic::crypto::raw_public_keys::pqc::MlDsaPublicKey::from_bytes(&pk_bytes)
                .map_err(|e| anyhow::anyhow!("pk decode: {e:?}"))?;
            let sig =
                ant_quic::crypto::raw_public_keys::pqc::MlDsaSignature::from_bytes(&sig_bytes)
                    .map_err(|e| anyhow::anyhow!("sig decode: {e:?}"))?;
            assert!(
                ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(&pk, &canonical, &sig)
                    .is_ok(),
                "MemberJoined ML-DSA signature must verify with display_name=None"
            );
        }
        other => anyhow::bail!("expected MemberJoined, got {other:?}"),
    }

    Ok(())
}

#[tokio::test]
async fn issue2499_public_open_group_still_publishes_display_name() -> anyhow::Result<()> {
    let (state, _dir) = daemon_state().await?;

    let create_resp = create_named_group(
        State(Arc::clone(&state)),
        Json(CreateGroupRequest {
            name: "public-room".to_string(),
            description: "public room".to_string(),
            display_name: Some("public-creator".to_string()),
            preset: Some("public_open".to_string()),
            policy: None,
            tags: Vec::new(),
        }),
    )
    .await
    .into_response();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let create_body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(create_resp.into_body(), usize::MAX).await?)?;
    let group_id = create_body["group_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing group_id"))?
        .to_string();

    let member_kp = AgentKeypair::generate()?;
    let member_hex = hex::encode(member_kp.agent_id().as_bytes());

    let add_resp = add_named_group_member(
        State(Arc::clone(&state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(group_id),
        Json(AddNamedGroupMemberRequest {
            agent_id: member_hex.clone(),
            display_name: Some("public-member".to_string()),
            treekem_key_package_b64: None,
        }),
    )
    .await
    .into_response();
    assert_eq!(add_resp.status(), StatusCode::OK);

    let published = state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let saw_public_name = published.iter().any(|(_, bytes)| {
        matches!(
            serde_json::from_slice::<NamedGroupMetadataEvent>(bytes),
            Ok(NamedGroupMetadataEvent::MemberAdded {
                agent_id,
                display_name,
                ..
            }) if agent_id == member_hex && display_name.as_deref() == Some("public-member")
        )
    });
    assert!(
        saw_public_name,
        "public_open MemberAdded must continue publishing display_name"
    );

    Ok(())
}

#[tokio::test]
async fn issue2499_invite_join_hidden_mls_keeps_label_local_and_off_wire() -> anyhow::Result<()> {
    let (inviter, _inv_dir) = daemon_state().await?;
    let (joiner, _join_dir) = daemon_state().await?;

    let create_resp = create_named_group(
        State(Arc::clone(&inviter)),
        Json(CreateGroupRequest {
            name: "canary-invite-group-9cba68".to_string(),
            description: "private invite group".to_string(),
            display_name: Some("canary-inviter-9cba68".to_string()),
            preset: Some("private_secure".to_string()),
            policy: None,
            tags: Vec::new(),
        }),
    )
    .await
    .into_response();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let create_body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(create_resp.into_body(), usize::MAX).await?)?;
    let group_id = create_body["group_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing group_id"))?
        .to_string();

    let invite_resp = create_group_invite(
        State(Arc::clone(&inviter)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(group_id.clone()),
        {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/json"),
            );
            headers
        },
        axum::body::Bytes::from_static(br#"{"expiry_secs":3600}"#),
    )
    .await
    .into_response();
    assert_eq!(invite_resp.status(), StatusCode::OK);
    let invite_body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(invite_resp.into_body(), usize::MAX).await?)?;
    let invite_link = invite_body["invite_link"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing invite_link"))?
        .to_string();

    let join_req: JoinGroupRequest = serde_json::from_value(serde_json::json!({
        "invite": invite_link,
        "display_name": "canary-invite-joiner-9cba68",
    }))?;
    let join_resp = join_group_via_invite(State(Arc::clone(&joiner)), Json(join_req))
        .await
        .into_response();
    let join_status = join_resp.status();
    let join_bytes = axum::body::to_bytes(join_resp.into_body(), usize::MAX).await?;
    anyhow::ensure!(
        join_status == StatusCode::OK,
        "join_group_via_invite failed: {join_status} {}",
        String::from_utf8_lossy(&join_bytes)
    );

    // Joiner has installed the pending group stub locally.
    let joiner_hex = hex::encode(joiner.agent.agent_id().as_bytes());
    {
        let groups = joiner.named_groups.read().await;
        assert!(
            groups.contains_key(&group_id),
            "joined group stub missing on joiner"
        );
    }

    // Every wire publish emitted by join_group_via_invite must omit the canary label and group name.
    let published = joiner
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert!(
        !published.is_empty(),
        "expected MemberJoined metadata publish on invite join"
    );
    let mut saw_member_joined = false;
    for (topic, bytes) in &published {
        let raw = String::from_utf8_lossy(bytes);
        assert!(
            !raw.contains("canary-invite-joiner-9cba68"),
            "invite join leaked display_name on topic {topic}: {raw}"
        );
        assert!(
            !raw.contains("canary-invite-group-9cba68"),
            "invite join leaked group_name on topic {topic}: {raw}"
        );
        if let Ok(NamedGroupMetadataEvent::MemberJoined {
            member_agent_id,
            display_name,
            ..
        }) = serde_json::from_slice::<NamedGroupMetadataEvent>(bytes)
        {
            if member_agent_id == joiner_hex {
                saw_member_joined = true;
                assert_eq!(
                    display_name, None,
                    "invite-join MemberJoined.display_name must be None"
                );
            }
        }
    }
    assert!(
        saw_member_joined,
        "expected to observe MemberJoined event from join_group_via_invite"
    );

    Ok(())
}

/// #2499: rename a group through PATCH /groups/:id and check what leaves the
/// daemon. For a hidden/encrypted group the plaintext .meta gossip must not
/// carry the new name or description, while active members still get the full
/// event over direct delivery and the catch-up log keeps it. A public_open
/// group must keep publishing the rename on .meta.
async fn issue2499_rename_canary_case(preset: &str, tag: &str) -> anyhow::Result<()> {
    let (state, _dir) = daemon_state().await?;

    let create_resp = create_named_group(
        State(Arc::clone(&state)),
        Json(CreateGroupRequest {
            name: format!("rename-base-{tag}"),
            description: format!("rename base description {tag}"),
            display_name: Some(format!("rename-creator-{tag}")),
            preset: Some(preset.to_string()),
            policy: None,
            tags: Vec::new(),
        }),
    )
    .await
    .into_response();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let create_body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(create_resp.into_body(), usize::MAX).await?)?;
    let group_id = create_body["group_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing group_id"))?
        .to_string();

    let member_kp = AgentKeypair::generate()?;
    let member_hex = hex::encode(member_kp.agent_id().as_bytes());
    let tk_seed = [0x24u8; 32];
    let prepared = x0x_identity::mls_member::prepare_member(member_kp.agent_id(), &tk_seed)?;
    let kp_b64 = base64::engine::general_purpose::STANDARD.encode(prepared.key_package_bytes());
    let add_resp = add_named_group_member(
        State(Arc::clone(&state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(group_id.clone()),
        Json(AddNamedGroupMemberRequest {
            agent_id: member_hex.clone(),
            display_name: Some(format!("rename-member-{tag}")),
            treekem_key_package_b64: Some(kp_b64),
        }),
    )
    .await
    .into_response();
    let add_status = add_resp.status();
    let add_bytes = axum::body::to_bytes(add_resp.into_body(), usize::MAX).await?;
    anyhow::ensure!(
        add_status == StatusCode::OK,
        "add_named_group_member failed: {add_status} {}",
        String::from_utf8_lossy(&add_bytes)
    );

    let (metadata_topic, stable_group_id, suppressed) = {
        let groups = state.named_groups.read().await;
        let info = groups
            .get(&group_id)
            .ok_or_else(|| anyhow::anyhow!("group missing from local store"))?;
        (
            info.metadata_topic.clone(),
            info.stable_group_id().to_string(),
            group_suppresses_plaintext_wire_labels(&info.policy),
        )
    };

    // Only observe what the rename itself emits.
    state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    state
        .named_group_test_recorders
        .direct_deliveries
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();

    let new_name = format!("canary-rename-name-{tag}");
    let new_desc = format!("canary-rename-desc-{tag}");
    let patch_resp = update_named_group(
        State(Arc::clone(&state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(group_id.clone()),
        Json(UpdateGroupRequest {
            name: Some(new_name.clone()),
            description: Some(new_desc.clone()),
        }),
    )
    .await
    .into_response();
    let patch_status = patch_resp.status();
    let patch_bytes = axum::body::to_bytes(patch_resp.into_body(), usize::MAX).await?;
    anyhow::ensure!(
        patch_status == StatusCode::OK,
        "update_named_group ({preset}) failed: {patch_status} {}",
        String::from_utf8_lossy(&patch_bytes)
    );

    let published = state
        .named_group_test_recorders
        .publish_bytes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let deliveries = state
        .named_group_test_recorders
        .direct_deliveries
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    if suppressed {
        // (a) No gossip publish carries the canary name or description.
        for (topic, bytes) in &published {
            let raw = String::from_utf8_lossy(bytes);
            assert!(
                !raw.contains(&new_name),
                "{preset} rename leaked new name on topic {topic}: {raw}"
            );
            assert!(
                !raw.contains(&new_desc),
                "{preset} rename leaked new description on topic {topic}: {raw}"
            );
            assert!(
                !(topic == &metadata_topic
                    && matches!(
                        serde_json::from_slice::<NamedGroupMetadataEvent>(bytes),
                        Ok(NamedGroupMetadataEvent::GroupMetadataUpdated { .. })
                    )),
                "{preset} rename must not gossip GroupMetadataUpdated on .meta"
            );
        }

        // (b) The added member still gets the full event by direct delivery.
        assert!(
            deliveries.iter().any(|(recipient, gid, kind, _)| {
                recipient == &member_hex
                    && (gid == &stable_group_id || gid == &group_id)
                    && *kind == "group_metadata_updated"
            }),
            "{preset} rename must still direct-deliver GroupMetadataUpdated to the member; recorded: {deliveries:?}"
        );

        // (c) The catch-up log retains the full event with name and description.
        let logs = state.treekem_event_log.read().await;
        let retained = logs
            .iter()
            .filter(|(gid, _)| *gid == &stable_group_id || *gid == &group_id)
            .flat_map(|(_, log)| log.iter())
            .any(|event| {
                matches!(
                    event,
                    NamedGroupMetadataEvent::GroupMetadataUpdated {
                        name,
                        description,
                        ..
                    } if name.as_deref() == Some(new_name.as_str())
                        && description.as_deref() == Some(new_desc.as_str())
                )
            });
        assert!(
            retained,
            "{preset} rename must stay in the TreeKEM catch-up log with the full name and description"
        );
    } else {
        // (d) Public control: the rename is still gossiped on .meta.
        let saw_rename = published.iter().any(|(topic, bytes)| {
            topic == &metadata_topic
                && matches!(
                    serde_json::from_slice::<NamedGroupMetadataEvent>(bytes),
                    Ok(NamedGroupMetadataEvent::GroupMetadataUpdated {
                        name,
                        description,
                        ..
                    }) if name.as_deref() == Some(new_name.as_str())
                        && description.as_deref() == Some(new_desc.as_str())
                )
        });
        assert!(
            saw_rename,
            "{preset} rename must continue publishing GroupMetadataUpdated on .meta; published topics: {:?}",
            published.iter().map(|(t, _)| t).collect::<Vec<_>>()
        );
    }

    Ok(())
}

#[tokio::test]
async fn issue2499_hidden_group_rename_stays_off_meta_gossip() -> anyhow::Result<()> {
    issue2499_rename_canary_case("private_secure", "9cba68").await
}

#[tokio::test]
async fn issue2499_public_open_group_rename_still_publishes_on_meta() -> anyhow::Result<()> {
    issue2499_rename_canary_case("public_open", "pub0pen").await
}

fn hidden_signed_public_policy() -> x0x::groups::GroupPolicy {
    let mut policy = x0x::groups::GroupPolicyPreset::PrivateSecure.to_policy();
    policy.confidentiality = x0x::groups::GroupConfidentiality::SignedPublic;
    policy
}

enum LabelCase {
    Preset(&'static str),
    Policy(x0x::groups::GroupPolicy),
}

async fn create_labelled_group(
    state: &Arc<AppState>,
    case: &LabelCase,
    name: &str,
    creator_label: &str,
) -> anyhow::Result<(String, String)> {
    let (preset, policy) = match case {
        LabelCase::Preset(preset) => (Some((*preset).to_string()), None),
        LabelCase::Policy(policy) => (None, Some(policy.clone())),
    };
    let resp = create_named_group(
        State(Arc::clone(state)),
        Json(CreateGroupRequest {
            name: name.to_string(),
            description: String::new(),
            display_name: Some(creator_label.to_string()),
            preset,
            policy,
            tags: Vec::new(),
        }),
    )
    .await
    .into_response();
    let status = resp.status();
    let body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await?)?;
    anyhow::ensure!(
        status == StatusCode::CREATED,
        "create {name} failed: {status} {body}"
    );
    let group_id = body["group_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing group_id for {name}"))?
        .to_string();
    let chat_topic = body["chat_topic"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing chat_topic for {name}"))?
        .to_string();
    Ok((group_id, chat_topic))
}

/// #2499: the real `POST /groups` handler decides the `.chat/general`
/// `created` announcement. Hidden or MlsEncrypted groups send none, so the
/// group name and creator label never reach the plaintext chat topic; groups
/// that are public and not encrypted keep the announcement unchanged.
#[tokio::test]
async fn issue2499_create_route_chat_announcement_policy_matrix() -> anyhow::Result<()> {
    let (state, _dir) = daemon_state().await?;
    let cases = [
        ("pss9cba68", LabelCase::Preset("private_secure"), true),
        (
            "prs9cba68",
            LabelCase::Preset("public_request_secure"),
            true,
        ),
        (
            "hsp9cba68",
            LabelCase::Policy(hidden_signed_public_policy()),
            true,
        ),
        ("pop9cba68", LabelCase::Preset("public_open"), false),
        ("pan9cba68", LabelCase::Preset("public_announce"), false),
    ];
    for (tag, case, suppressed) in &cases {
        let name = format!("canary-group-{tag}");
        let creator = format!("canary-creator-{tag}");
        let (group_id, chat_topic) = create_labelled_group(&state, case, &name, &creator).await?;
        assert!(
            chat_topic.ends_with("/general"),
            "{tag}: unexpected chat topic {chat_topic}"
        );
        let decisions: Vec<Option<Vec<u8>>> = state
            .named_group_test_recorders
            .chat_announcements
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(topic, _)| topic == &chat_topic)
            .map(|(_, bytes)| bytes.clone())
            .collect();
        assert_eq!(
            decisions.len(),
            1,
            "{tag}: expected one chat announcement decision for {group_id}"
        );
        match (&decisions[0], suppressed) {
            (None, true) => {}
            (Some(bytes), false) => {
                let announcement: serde_json::Value = serde_json::from_slice(bytes)?;
                assert_eq!(announcement["type"], "group_event", "{tag}");
                assert_eq!(announcement["event"], "created", "{tag}");
                assert_eq!(announcement["group_name"], name.as_str(), "{tag}");
                assert_eq!(
                    announcement["agent_id"],
                    hex::encode(state.agent.agent_id().as_bytes()).as_str(),
                    "{tag}"
                );
                assert!(announcement["display_name"].is_string(), "{tag}");
            }
            (Some(bytes), true) => anyhow::bail!(
                "{tag}: suppressed group announced on {chat_topic}: {}",
                String::from_utf8_lossy(bytes)
            ),
            (None, false) => anyhow::bail!("{tag}: public group lost its created announcement"),
        }
        if *suppressed {
            for (topic, bytes) in state
                .named_group_test_recorders
                .publish_bytes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
            {
                let raw = String::from_utf8_lossy(bytes);
                assert!(
                    !raw.contains(&creator),
                    "{tag}: creator label leaked on {topic}: {raw}"
                );
            }
        }
    }
    Ok(())
}

/// #2499: `group add-member --display-name` on a group that is MlsEncrypted
/// but listed (`public_request_secure`), or Hidden but not encrypted, keeps
/// the label in the local roster and publishes `MemberAdded` without it. The
/// event itself is still published, so peers converge on the membership.
#[tokio::test]
async fn issue2499_add_member_label_stays_local_for_listed_encrypted_and_hidden_plain_groups(
) -> anyhow::Result<()> {
    let cases = [
        ("prsadd", LabelCase::Preset("public_request_secure"), false),
        (
            "hspadd",
            LabelCase::Policy(hidden_signed_public_policy()),
            true,
        ),
    ];
    for (tag, case, hidden) in &cases {
        let (state, _dir) = daemon_state().await?;
        let name = format!("canary-group-{tag}");
        let creator = format!("canary-creator-{tag}");
        let label = format!("canary-9cba68-{tag}");
        let (group_id, _) = create_labelled_group(&state, case, &name, &creator).await?;

        let member_kp = AgentKeypair::generate()?;
        let member_hex = hex::encode(member_kp.agent_id().as_bytes());
        let add_resp = add_named_group_member(
            State(Arc::clone(&state)),
            axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner {
                durable: true,
            }),
            Path(group_id.clone()),
            Json(AddNamedGroupMemberRequest {
                agent_id: member_hex.clone(),
                display_name: Some(label.clone()),
                treekem_key_package_b64: None,
            }),
        )
        .await
        .into_response();
        let add_status = add_resp.status();
        let add_bytes = axum::body::to_bytes(add_resp.into_body(), usize::MAX).await?;
        anyhow::ensure!(
            add_status == StatusCode::OK,
            "{tag}: add_named_group_member failed: {add_status} {}",
            String::from_utf8_lossy(&add_bytes)
        );

        {
            let groups = state.named_groups.read().await;
            let info = groups
                .get(&group_id)
                .ok_or_else(|| anyhow::anyhow!("{tag}: group missing from local store"))?;
            assert!(
                group_suppresses_plaintext_wire_labels(&info.policy),
                "{tag}"
            );
            assert_eq!(info.display_name(&member_hex), label, "{tag}");
        }

        let published = state
            .named_group_test_recorders
            .publish_bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut saw_member_added = false;
        for (topic, bytes) in &published {
            let raw = String::from_utf8_lossy(bytes);
            assert!(
                !raw.contains(&label),
                "{tag}: member label leaked on {topic}: {raw}"
            );
            assert!(
                !raw.contains(&creator),
                "{tag}: creator label leaked on {topic}: {raw}"
            );
            if *hidden {
                assert!(
                    !raw.contains(&name),
                    "{tag}: hidden group name leaked on {topic}: {raw}"
                );
            }
            if let Ok(NamedGroupMetadataEvent::MemberAdded {
                agent_id,
                display_name,
                ..
            }) = serde_json::from_slice::<NamedGroupMetadataEvent>(bytes)
            {
                if agent_id == member_hex {
                    saw_member_added = true;
                    assert_eq!(display_name, None, "{tag}: MemberAdded.display_name");
                }
            }
        }
        assert!(
            saw_member_added,
            "{tag}: MemberAdded must still be published for membership sync"
        );
    }
    Ok(())
}
