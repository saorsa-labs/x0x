#![cfg(test)]

use super::*;

struct Rider {
    sub_hex: String,
    actor: crate::server::rider_auth::ActorContext,
}

async fn daemon_with_owner(
    agent_key: x0x::identity::AgentKeypair,
    history_enabled: bool,
    owner: Option<&x0x::identity::UserKeypair>,
) -> Result<(Arc<AppState>, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path();
    let mut builder = Agent::builder()
        .with_identity_dir(data_dir)
        .with_machine_key(data_dir.join("machine.key"))
        .with_agent_key(agent_key)
        .with_agent_cert_path(data_dir.join("agent.cert"))
        .with_user_key_path(data_dir.join("user.key"))
        .with_peer_cache_disabled()
        .with_peer_cache_dir(data_dir.join("peers"))
        .with_contact_store_path(data_dir.join("contacts.json"))
        .with_network_config(isolated_loopback_config("issue-2507"))
        .with_history(x0x::history::HistoryConfig {
            enabled: history_enabled,
            db_path: history_enabled.then(|| data_dir.join("history.db")),
            ..x0x::history::HistoryConfig::default()
        });
    if let Some(u) = owner {
        let (pub_bytes, sec_bytes) = u.to_bytes();
        builder = builder.with_user_key(x0x::identity::UserKeypair::from_bytes(
            &pub_bytes, &sec_bytes,
        )?);
    }
    let agent = Arc::new(builder.build().await?);
    let state = secure_endpoint_test_state_at(data_dir, agent).await?;
    Ok((state, dir))
}

async fn daemon_with(
    agent_key: x0x::identity::AgentKeypair,
    history_enabled: bool,
) -> Result<(Arc<AppState>, tempfile::TempDir)> {
    daemon_with_owner(agent_key, history_enabled, None).await
}

async fn daemon() -> Result<(Arc<AppState>, tempfile::TempDir)> {
    daemon_with(x0x::identity::AgentKeypair::generate()?, true).await
}

async fn add_group_member(state: &Arc<AppState>, stable: &str, member_hex: &str) {
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let mut all = state.named_groups.write().await;
    for info in all.values_mut() {
        if info.stable_group_id() == stable {
            info.add_member(
                member_hex.to_string(),
                x0x::groups::GroupRole::Member,
                Some(local_hex.clone()),
                None,
            );
        }
    }
}

async fn enrol_rider(
    state: &Arc<AppState>,
    owner: &x0x::identity::UserKeypair,
    groups: &[String],
) -> Result<Rider> {
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let sub_kp = x0x::identity::AgentKeypair::generate()?;
    let sub_hex = hex::encode(sub_kp.agent_id().as_bytes());
    let cert = x0x::identity::AgentCertificate::issue_for_public_key(
        owner,
        sub_kp.public_key().as_bytes(),
        None,
    )?;
    let now = x0x::dm::now_unix_ms() / 1_000;
    let (payload_b64, signature) =
        x0x::groups::sign_rider_delegation(&sub_kp, &local_hex, groups, now + 3_600)?;
    let delegation = x0x::groups::RiderDelegation {
        cert_b64: BASE64.encode(cert.to_storage_bytes()?),
        payload_b64,
        signature,
    };
    let scopes = vec!["inbox:read".to_string()];
    let (_token, record) = state
        .rider_tokens
        .lock()
        .await
        .issue(
            sub_hex.clone(),
            groups.to_vec(),
            None,
            600,
            "dd".repeat(32),
            None,
            Some(delegation),
            now,
            scopes.clone(),
        )
        .await?;
    for stable in groups {
        add_group_member(state, stable, &sub_hex).await;
    }
    Ok(Rider {
        sub_hex: sub_hex.clone(),
        actor: crate::server::rider_auth::ActorContext::Rider {
            sub_agent_id: sub_hex,
            token_id: record.token_id,
            token_hash: record.token_hash,
            groups: groups.to_vec(),
            scopes,
            stores: Vec::new(),
        },
    })
}

async fn drain_history(state: &AppState, tag: &str) -> Result<()> {
    let history = state
        .agent
        .history()
        .ok_or_else(|| anyhow::anyhow!("history store missing"))?;
    let now = i64::try_from(x0x::dm::now_unix_ms()).unwrap_or(i64::MAX);
    history
        .record_committed(x0x::history::HistoryRecord {
            msg_id: x0x::history::HistoryRecord::compute_epoch_msg_id(tag, 0, tag.as_bytes()),
            scope: x0x::history::Scope::Group(tag.to_string()),
            author_agent: None,
            author_machine: None,
            author_pubkey: None,
            sent_at_ms: now,
            seen_at_ms: now,
            direction: x0x::history::Direction::Outbound,
            content_type: "text/plain".to_string(),
            payload: tag.as_bytes().to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: x0x::history::Provenance::LocalAppDecrypt,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

fn group_rows(state: &AppState, stable: &str) -> Result<Vec<x0x::history::StoredRecord>> {
    let history = state
        .agent
        .history()
        .ok_or_else(|| anyhow::anyhow!("history store missing"))?;
    history
        .store()
        .query(&x0x::history::HistoryQuery {
            scope: Some(x0x::history::Scope::Group(stable.to_string())),
            ..Default::default()
        })
        .map_err(|e| anyhow::anyhow!("{e}"))
}

async fn inbox_items(state: &Arc<AppState>, rider: &Rider) -> Result<Vec<serde_json::Value>> {
    let resp = crate::server::routes::rider::rider_inbox(
        State(Arc::clone(state)),
        axum::Extension(rider.actor.clone()),
        axum::extract::Query(serde_json::from_value(serde_json::json!({}))?),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await?;
    let body: serde_json::Value = serde_json::from_slice(&bytes)?;
    Ok(body["items"].as_array().cloned().unwrap_or_default())
}

fn drain(wakes: &mut tokio::sync::broadcast::Receiver<()>) -> usize {
    let mut count = 0;
    while wakes.try_recv().is_ok() {
        count += 1;
    }
    count
}

async fn next_secure_message(
    events: &mut tokio::sync::broadcast::Receiver<crate::server::sse::SseEvent>,
) -> Result<serde_json::Value> {
    loop {
        let event = tokio::time::timeout(Duration::from_secs(5), events.recv()).await??;
        if event.event_type == crate::server::sse::GROUP_SECURE_MESSAGE_EVENT {
            return Ok(event.data);
        }
    }
}

fn assert_no_secure_message(
    events: &mut tokio::sync::broadcast::Receiver<crate::server::sse::SseEvent>,
) {
    while let Ok(event) = events.try_recv() {
        assert_ne!(
            event.event_type,
            crate::server::sse::GROUP_SECURE_MESSAGE_EVENT,
            "{event:?}"
        );
    }
}

/// The exact keys, so a body or ciphertext field cannot be added unnoticed.
fn assert_secure_message_is_metadata_only(event: &serde_json::Value) {
    let keys: std::collections::BTreeSet<&str> = event
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .filter(|key| *key != "sub_agent_id")
        .collect();
    assert_eq!(
        keys.into_iter().collect::<Vec<_>>(),
        [
            "direction",
            "group_id",
            "msg_id",
            "secret_epoch",
            "sender",
            "sent_at_ms",
            "sent_at_utc",
            "stored"
        ]
    );
    let sent_at_ms = event["sent_at_ms"].as_u64().expect("sent_at_ms u64");
    let sent_at_utc = event["sent_at_utc"].as_str().expect("sent_at_utc str");
    assert_eq!(
        x0x_api::timestamp::parse_utc_rfc3339_ms(sent_at_utc),
        Some(sent_at_ms),
        "outbound group.secure_message sent_at_utc must match sent_at_ms: {event}"
    );
    assert!(
        event.get("received_at").is_none() && event.get("received_at_utc").is_none(),
        "outbound group.secure_message must not carry received_at fields: {event}"
    );
}

async fn assert_one_row_for_a_rider_send(
    state: &Arc<AppState>,
    group_id: &str,
    stable: &str,
    sender: &Rider,
    recipient: &Rider,
) -> Result<()> {
    let mut own_topic = state
        .agent
        .subscribe(&group_secure_chat_topic(stable))
        .await?;
    let mut wakes = state.rider_wake_tx.subscribe();
    let mut events = state.broadcast_tx.subscribe();

    let (status, Json(sent)) = secure_group_send(
        State(Arc::clone(state)),
        Path(group_id.to_string()),
        axum::Extension(sender.actor.clone()),
        Json(SecureSendRequest {
            body: format!("hello {stable}"),
            mentions: vec![recipient.sub_hex.clone()],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "send in {stable}: {sent:?}");
    let msg_id = sent["msg_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("send response has no msg_id: {sent:?}"))?
        .to_string();
    assert_eq!(msg_id.len(), 64, "msg_id is a 32-byte hex id: {msg_id}");
    assert_eq!(drain(&mut wakes), 1, "{stable}: the send wakes the readers");
    let event = next_secure_message(&mut events).await?;
    assert_secure_message_is_metadata_only(&event);
    assert_eq!(event["group_id"], stable);
    assert_eq!(event["msg_id"], msg_id.as_str());
    assert_eq!(event["sub_agent_id"], sender.sub_hex.as_str());
    assert_eq!(event["direction"], "outbound");
    assert_eq!(event["stored"], true);
    assert_eq!(
        group_rows(state, stable)?.len(),
        1,
        "{stable}: the row is readable when the event arrives"
    );
    let text = event.to_string();
    assert!(!text.contains("hello"), "{text}");
    assert!(
        !text.contains(sent["ciphertext_b64"].as_str().unwrap_or("hello")),
        "{text}"
    );

    let looped_back = tokio::time::timeout(Duration::from_secs(10), own_topic.recv())
        .await
        .map_err(|_| anyhow::anyhow!("the daemon's own {stable} frame did not loop back"))?
        .ok_or_else(|| anyhow::anyhow!("group topic subscription closed"))?;
    let ingested = ingest_secure_group_wire_frame(state, stable, &looped_back.payload)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert!(!ingested, "{stable}: the daemon ingested its own frame");
    assert_eq!(
        drain(&mut wakes),
        1,
        "{stable}: the looped-back frame makes the readers look again"
    );

    let replayed = ingest_secure_group_wire_frame(state, stable, &looped_back.payload)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert!(!replayed, "{stable}: replayed own frame must be skipped");
    assert_eq!(
        drain(&mut wakes),
        0,
        "{stable}: replayed own frame must not wake again"
    );
    assert_no_secure_message(&mut events);

    drain_history(state, &format!("drain-{stable}")).await?;
    let rows = group_rows(state, stable)?;
    assert_eq!(rows.len(), 1, "{stable}: one history row for one message");
    assert_eq!(hex::encode(rows[0].record.msg_id), msg_id);
    assert_eq!(rows[0].record.direction, x0x::history::Direction::Outbound);

    let for_recipient: Vec<serde_json::Value> = inbox_items(state, recipient)
        .await?
        .into_iter()
        .filter(|item| item["scope"] == format!("group:{stable}"))
        .collect();
    assert_eq!(
        for_recipient.len(),
        1,
        "{stable}: recipient inbox rows {for_recipient:?}"
    );
    let item = &for_recipient[0];
    assert_eq!(item["msg_id"], msg_id.as_str());
    assert_eq!(item["addressed_to_me"], true);
    assert_eq!(item["is_self"], false);
    assert_eq!(
        item["rider_provenance"]["sub_agent_id"],
        sender.sub_hex.as_str()
    );

    let for_sender: Vec<serde_json::Value> = inbox_items(state, sender)
        .await?
        .into_iter()
        .filter(|item| item["scope"] == format!("group:{stable}"))
        .collect();
    assert_eq!(
        for_sender.len(),
        1,
        "{stable}: sender inbox rows {for_sender:?}"
    );
    assert_eq!(for_sender[0]["is_self"], true);
    assert_eq!(for_sender[0]["msg_id"], msg_id.as_str());
    Ok(())
}

async fn assert_owner_send_one_row(
    state: &Arc<AppState>,
    group_id: &str,
    stable: &str,
) -> Result<()> {
    let mut own_topic = state
        .agent
        .subscribe(&group_secure_chat_topic(stable))
        .await?;

    let (status, Json(sent)) = secure_group_send(
        State(Arc::clone(state)),
        Path(group_id.to_string()),
        axum::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Json(SecureSendRequest {
            body: format!("hello from owner in {stable}"),
            mentions: Vec::new(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "owner send in {stable}: {sent:?}");

    let looped_back = tokio::time::timeout(Duration::from_secs(10), own_topic.recv())
        .await
        .map_err(|_| anyhow::anyhow!("the daemon's own {stable} frame did not loop back"))?
        .ok_or_else(|| anyhow::anyhow!("group topic subscription closed"))?;
    let ingested = ingest_secure_group_wire_frame(state, stable, &looped_back.payload)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert!(!ingested);

    drain_history(state, &format!("drain-owner-{stable}")).await?;
    let rows = group_rows(state, stable)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(sent["msg_id"], hex::encode(rows[0].record.msg_id).as_str());
    Ok(())
}

#[tokio::test]
async fn rider_send_is_one_inbox_row_on_the_sending_daemon_gss() -> Result<()> {
    let (state, _dir) = daemon().await?;
    let group_id = "b5".repeat(16);
    let stable = "issue-2507-gss";
    install_secure_endpoint_group(&state, &group_id, stable, x0x::mls::SecureGroupPlane::Gss).await;
    let owner = x0x::identity::UserKeypair::generate()?;
    let groups = vec![stable.to_string()];
    let sender = enrol_rider(&state, &owner, &groups).await?;
    let recipient = enrol_rider(&state, &owner, &groups).await?;

    assert_one_row_for_a_rider_send(&state, &group_id, stable, &sender, &recipient).await
}

#[tokio::test]
async fn rider_send_is_one_inbox_row_on_the_sending_daemon_treekem() -> Result<()> {
    let (state, _dir) = daemon().await?;
    let group_id = "a5".repeat(16);
    let stable = "issue-2507-treekem";
    install_treekem_endpoint_group(&state, &group_id, stable).await?;
    let owner = x0x::identity::UserKeypair::generate()?;
    let groups = vec![stable.to_string()];
    let sender = enrol_rider(&state, &owner, &groups).await?;
    let recipient = enrol_rider(&state, &owner, &groups).await?;

    assert_one_row_for_a_rider_send(&state, &group_id, stable, &sender, &recipient).await
}

#[tokio::test]
async fn same_agent_keypair_on_another_machine_is_ingested_and_delivered() -> Result<()> {
    let owner = x0x::identity::UserKeypair::generate()?;
    let kp_a = x0x::identity::AgentKeypair::generate()?;
    let kp_bytes = x0x::storage::serialize_agent_keypair(&kp_a)?;
    let kp_b = x0x::storage::deserialize_agent_keypair(&kp_bytes)?;
    let (state_a, _dir_a) = daemon_with_owner(kp_a, true, Some(&owner)).await?;
    let (state_b, _dir_b) = daemon_with_owner(kp_b, true, Some(&owner)).await?;
    assert_eq!(state_a.agent.agent_id(), state_b.agent.agent_id());
    assert_ne!(state_a.agent.machine_id(), state_b.agent.machine_id());

    let group_id = "e5".repeat(16);
    let stable = "issue-2507-multi-machine";
    install_secure_endpoint_group(&state_a, &group_id, stable, x0x::mls::SecureGroupPlane::Gss)
        .await;
    install_secure_endpoint_group(&state_b, &group_id, stable, x0x::mls::SecureGroupPlane::Gss)
        .await;

    let groups = vec![stable.to_string()];
    let sender_b = enrol_rider(&state_b, &owner, &groups).await?;
    add_group_member(&state_a, stable, &sender_b.sub_hex).await;
    let recipient_a = enrol_rider(&state_a, &owner, &groups).await?;

    let mut topic_b = state_b
        .agent
        .subscribe(&group_secure_chat_topic(stable))
        .await?;
    let (status, Json(sent)) = secure_group_send(
        State(Arc::clone(&state_b)),
        Path(group_id.clone()),
        axum::Extension(sender_b.actor.clone()),
        Json(SecureSendRequest {
            body: "hello from machine b".to_string(),
            mentions: vec![recipient_a.sub_hex.clone()],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "machine b send: {sent:?}");

    let published = tokio::time::timeout(Duration::from_secs(10), topic_b.recv())
        .await
        .map_err(|_| anyhow::anyhow!("machine b frame did not publish"))?
        .ok_or_else(|| anyhow::anyhow!("machine b topic closed"))?;
    let skipped_on_b = ingest_secure_group_wire_frame(&state_b, stable, &published.payload)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert!(
        !skipped_on_b,
        "sender machine must still skip its own frame"
    );

    let mut wakes_a = state_a.rider_wake_tx.subscribe();
    let ingested_on_a = ingest_secure_group_wire_frame(&state_a, stable, &published.payload)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert!(
        ingested_on_a,
        "peer machine sharing agent keypair must ingest frame"
    );
    assert_eq!(drain(&mut wakes_a), 1);

    drain_history(&state_a, "drain-machine-a").await?;
    let rows_a = group_rows(&state_a, stable)?;
    assert_eq!(rows_a.len(), 1);
    let local_hex = hex::encode(state_a.agent.agent_id().as_bytes());
    assert_eq!(rows_a[0].record.direction, x0x::history::Direction::Inbound);
    assert_eq!(
        rows_a[0].record.author_agent.as_deref(),
        Some(local_hex.as_str())
    );

    let items_a: Vec<serde_json::Value> = inbox_items(&state_a, &recipient_a)
        .await?
        .into_iter()
        .filter(|item| item["scope"] == format!("group:{stable}"))
        .collect();
    assert_eq!(
        items_a.len(),
        1,
        "recipient inbox on machine a: {items_a:?}"
    );
    assert_eq!(items_a[0]["addressed_to_me"], true);
    assert_eq!(items_a[0]["is_self"], false);
    assert_eq!(
        items_a[0]["rider_provenance"]["sub_agent_id"],
        sender_b.sub_hex.as_str()
    );
    Ok(())
}

#[test]
fn local_published_secure_frame_digests_is_bounded_and_evicts_oldest() {
    let digest = |n: u64| -> [u8; 32] { *blake3::hash(&n.to_le_bytes()).as_bytes() };

    let mut small = crate::server::state::LocalSecureFrameDigests::with_cap(4);
    for i in 0..6u64 {
        small.record(digest(i));
    }
    assert_eq!(small.len(), 4);
    assert!(!small.contains(&digest(0)));
    assert!(!small.contains(&digest(1)));
    assert_eq!(small.observe(&digest(0)), None);
    assert_eq!(small.observe(&digest(1)), None);
    for i in 2..6u64 {
        assert!(small.contains(&digest(i)));
    }
    assert_eq!(small.observe(&digest(2)), Some(true));
    assert_eq!(small.observe(&digest(2)), Some(false));

    small.record(digest(3));
    assert_eq!(small.len(), 4);
    assert!(small.contains(&digest(2)));

    let mut default_set = crate::server::state::LocalSecureFrameDigests::default();
    let total = (crate::server::state::LOCAL_PUBLISHED_SECURE_FRAME_CAP + 8) as u64;
    for i in 0..total {
        default_set.record(digest(i));
    }
    assert_eq!(
        default_set.len(),
        crate::server::state::LOCAL_PUBLISHED_SECURE_FRAME_CAP
    );
    for i in 0..8u64 {
        assert!(!default_set.contains(&digest(i)));
    }
    for i in 8..total {
        assert!(default_set.contains(&digest(i)));
    }
}

#[tokio::test]
async fn owner_send_stays_one_row_and_reports_its_msg_id() -> Result<()> {
    let (state, _dir) = daemon().await?;
    let group_id = "c5".repeat(16);
    let stable = "issue-2507-owner";
    install_secure_endpoint_group(&state, &group_id, stable, x0x::mls::SecureGroupPlane::Gss).await;
    assert_owner_send_one_row(&state, &group_id, stable).await
}

#[tokio::test]
async fn owner_send_stays_one_row_and_reports_its_msg_id_treekem() -> Result<()> {
    let (state, _dir) = daemon().await?;
    let group_id = "f5".repeat(16);
    let stable = "issue-2507-owner-treekem";
    install_treekem_endpoint_group(&state, &group_id, stable).await?;
    assert_owner_send_one_row(&state, &group_id, stable).await
}

#[tokio::test]
async fn forged_frame_naming_this_daemon_is_refused() -> Result<()> {
    let (state, _dir) = daemon().await?;
    let group_id = "d5".repeat(16);
    let stable = "issue-2507-forged";
    install_secure_endpoint_group(&state, &group_id, stable, x0x::mls::SecureGroupPlane::Gss).await;
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let local_key = state
        .agent
        .identity()
        .agent_keypair()
        .public_key()
        .as_bytes();
    let forger = x0x::identity::AgentKeypair::generate()?;

    let mut topic = state
        .agent
        .subscribe(&group_secure_chat_topic(stable))
        .await?;
    let (status, Json(sent)) = secure_group_send(
        State(Arc::clone(&state)),
        Path(group_id.clone()),
        axum::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Json(SecureSendRequest {
            body: "real message".to_string(),
            mentions: Vec::new(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "real send: {sent:?}");
    let real_frame_msg = tokio::time::timeout(Duration::from_secs(10), topic.recv())
        .await
        .map_err(|_| anyhow::anyhow!("real frame did not loop back"))?
        .ok_or_else(|| anyhow::anyhow!("topic closed"))?;
    let real_frame: SecureGroupWireFrame = serde_json::from_slice(&real_frame_msg.payload)?;
    let _ = ingest_secure_group_wire_frame(&state, stable, &real_frame_msg.payload).await;

    let mut wakes = state.rider_wake_tx.subscribe();
    let bad_sig = "00".repeat(3309);
    for (case, ciphertext_b64, nonce_b64, sender_pubkey) in [
        (
            "another key",
            BASE64.encode(b"not a ciphertext"),
            Some(BASE64.encode([1u8; 12])),
            forger.public_key().as_bytes(),
        ),
        (
            "this daemon's key, no valid signature",
            BASE64.encode(b"not a ciphertext"),
            Some(BASE64.encode([1u8; 12])),
            local_key,
        ),
        (
            "reused ciphertext from local publish with bad signature",
            real_frame.ciphertext_b64,
            real_frame.nonce_b64,
            local_key,
        ),
    ] {
        let forged = SecureGroupWireFrame {
            version: 1,
            group_id: stable.to_string(),
            secret_epoch: real_frame.secret_epoch,
            ciphertext_b64,
            nonce_b64,
            secure_plane: Some("gss".to_string()),
            sender_daemon_id: local_hex.clone(),
            sender_pubkey_b64: BASE64.encode(sender_pubkey),
            daemon_signature_hex: bad_sig.clone(),
        };
        let refused =
            ingest_secure_group_wire_frame(&state, stable, &serde_json::to_vec(&forged)?).await;
        assert!(refused.is_err(), "{case}: {refused:?}");
    }

    assert_eq!(drain(&mut wakes), 0);
    drain_history(&state, "drain-forged").await?;
    assert_eq!(group_rows(&state, stable)?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn msg_id_absent_when_history_is_disabled() -> Result<()> {
    let (state, _dir) = daemon_with(x0x::identity::AgentKeypair::generate()?, false).await?;
    assert!(state.agent.history().is_none());

    let gss_id = "16".repeat(16);
    let gss_stable = "issue-2507-nohist-gss";
    install_secure_endpoint_group(&state, &gss_id, gss_stable, x0x::mls::SecureGroupPlane::Gss)
        .await;

    let tk_id = "26".repeat(16);
    let tk_stable = "issue-2507-nohist-treekem";
    install_treekem_endpoint_group(&state, &tk_id, tk_stable).await?;

    let owner = crate::server::rider_auth::ActorContext::Owner { durable: true };
    let mut events = state.broadcast_tx.subscribe();
    for gid in [&gss_id, &tk_id] {
        let (status, Json(enc_body)) = secure_group_encrypt(
            State(Arc::clone(&state)),
            Path(gid.clone()),
            axum::Extension(owner.clone()),
            Json(SecureEncryptRequest {
                payload_b64: BASE64.encode(b"hello"),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "encrypt {gid}: {enc_body:?}");
        assert_eq!(enc_body["ok"], true);
        assert!(
            enc_body.get("msg_id").is_none(),
            "encrypt {gid} must omit msg_id when history is off: {enc_body:?}"
        );

        let (status, Json(send_body)) = secure_group_send(
            State(Arc::clone(&state)),
            Path(gid.clone()),
            axum::Extension(owner.clone()),
            Json(SecureSendRequest {
                body: "hello".to_string(),
                mentions: Vec::new(),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "send {gid}: {send_body:?}");
        assert_eq!(send_body["ok"], true);
        assert!(
            send_body.get("msg_id").is_none(),
            "send {gid} must omit msg_id when history is off: {send_body:?}"
        );
        let event = next_secure_message(&mut events).await?;
        assert_secure_message_is_metadata_only(&event);
        assert_eq!(event["stored"], false);
    }
    Ok(())
}

#[tokio::test]
async fn secure_encrypt_returns_recorded_msg_id() -> Result<()> {
    let (state, _dir) = daemon().await?;
    let gss_id = "36".repeat(16);
    let gss_stable = "issue-2507-enc-gss";
    install_secure_endpoint_group(&state, &gss_id, gss_stable, x0x::mls::SecureGroupPlane::Gss)
        .await;

    let tk_id = "46".repeat(16);
    let tk_stable = "issue-2507-enc-treekem";
    install_treekem_endpoint_group(&state, &tk_id, tk_stable).await?;

    let owner = crate::server::rider_auth::ActorContext::Owner { durable: true };
    for (gid, stable) in [(&gss_id, gss_stable), (&tk_id, tk_stable)] {
        let (status, Json(body)) = secure_group_encrypt(
            State(Arc::clone(&state)),
            Path(gid.clone()),
            axum::Extension(owner.clone()),
            Json(SecureEncryptRequest {
                payload_b64: BASE64.encode(format!("direct encrypt {stable}")),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "encrypt {stable}: {body:?}");
        let msg_id = body["msg_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("encrypt {stable} missing msg_id: {body:?}"))?;
        assert_eq!(msg_id.len(), 64);

        drain_history(&state, &format!("drain-enc-{stable}")).await?;
        let rows = group_rows(&state, stable)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(msg_id, hex::encode(rows[0].record.msg_id));

        let (empty_status, Json(empty_body)) = secure_group_encrypt(
            State(Arc::clone(&state)),
            Path(gid.clone()),
            axum::Extension(owner.clone()),
            Json(SecureEncryptRequest {
                payload_b64: String::new(),
            }),
        )
        .await;
        assert_eq!(empty_status, StatusCode::OK);
        assert!(
            empty_body.get("msg_id").is_none(),
            "empty plaintext must omit msg_id: {empty_body:?}"
        );
    }
    Ok(())
}
