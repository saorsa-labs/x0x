#![cfg(test)]
//! XX-312: `spawn_secure_group_chat_listener` reconciles per-group child
//! listeners on notify and on the 60s periodic tick so withdrawn, left, and
//! removed groups release their gossip subscriptions promptly without letting
//! child tasks steal `secure_group_listener_notify`.

use super::*;
use std::time::Duration;

async fn secure_listener_test_state() -> Result<(Arc<AppState>, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let agent = Arc::new(
        Agent::builder()
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key(x0x::identity::AgentKeypair::generate()?)
            .with_agent_cert_path(dir.path().join("agent.cert"))
            .with_contact_store_path(dir.path().join("contacts.json"))
            .with_peer_cache_disabled()
            .with_history(x0x::history::HistoryConfig {
                enabled: true,
                db_path: Some(dir.path().join("history.db")),
                ..x0x::history::HistoryConfig::default()
            })
            .with_network_config(x0x::network::NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse()?),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..Default::default()
            })
            .build()
            .await?,
    );
    let state = secure_endpoint_test_state_at(dir.path(), Arc::clone(&agent)).await?;
    Ok((state, dir))
}

fn make_gss_encrypted_group(
    state: &AppState,
    group_id: &str,
    secret: [u8; 32],
    peer_kp: &x0x::identity::AgentKeypair,
    peer_role: x0x::groups::GroupRole,
) -> x0x::groups::GroupInfo {
    let local_id = state.agent.agent_id();
    let local_hex = hex::encode(local_id.as_bytes());
    let peer_hex = hex::encode(peer_kp.agent_id().as_bytes());
    let mut info = x0x::groups::GroupInfo::new(
        format!("Secure Group {group_id}"),
        String::new(),
        local_id,
        group_id.to_string(),
    );
    info.metadata_topic = format!("local:xx312-secure-metadata-{group_id}");
    info.secure_plane = x0x::mls::SecureGroupPlane::Gss;
    info.shared_secret = Some(secret.to_vec());
    info.secret_epoch = 1;
    info.add_member(peer_hex, peer_role, Some(local_hex), None);
    info.recompute_state_hash();
    info
}

fn build_gss_wire_frame(
    group_id: &str,
    secret: [u8; 32],
    peer_kp: &x0x::identity::AgentKeypair,
    body: &str,
) -> Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit};

    let peer_hex = hex::encode(peer_kp.agent_id().as_bytes());
    let envelope = SecureGroupMessageEnvelope {
        version: 1,
        content_type: SECURE_GROUP_MSG_CONTENT_TYPE.to_string(),
        body: body.to_string(),
        mentions: Vec::new(),
        sender_daemon_id: peer_hex.clone(),
        sent_at_ms: 12_345,
        rider_provenance: None,
    };
    let plaintext = serde_json::to_vec(&envelope)?;
    let nonce_bytes = [0x24_u8; 12];
    let key = x0x::groups::GroupInfo::derive_message_key(&secret, 1, group_id);
    let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| anyhow::anyhow!("cipher init"))?;
    let aad = format!("x0x.group.secure|{group_id}|1");
    let ciphertext = cipher
        .encrypt(
            chacha20poly1305::Nonce::from_slice(&nonce_bytes),
            chacha20poly1305::aead::Payload {
                msg: &plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("encrypt"))?;
    let ciphertext_b64 = BASE64.encode(&ciphertext);
    let nonce_b64 = BASE64.encode(nonce_bytes);
    let wire_sign_bytes =
        canonical_secure_wire_bytes(group_id, 1, &ciphertext_b64, Some(&nonce_b64), &peer_hex);
    let sig = ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(
        peer_kp.secret_key(),
        &wire_sign_bytes,
    )
    .map_err(|_| anyhow::anyhow!("sign wire frame"))?;
    Ok(serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "group_id": group_id,
        "secret_epoch": 1,
        "secure_plane": "gss",
        "ciphertext_b64": ciphertext_b64,
        "nonce_b64": nonce_b64,
        "sender_daemon_id": peer_hex,
        "sender_pubkey_b64": BASE64.encode(peer_kp.public_key().as_bytes()),
        "daemon_signature_hex": hex::encode(sig.as_bytes()),
    }))?)
}

async fn deliver_and_wait_for_history(
    state: &Arc<AppState>,
    group_id: &str,
    secret: [u8; 32],
    peer_kp: &x0x::identity::AgentKeypair,
    body: &str,
    max_wait: Duration,
) -> Result<()> {
    use crate::gossip::pubsub::test_support::{outer_v2_frame, signed_inner_v2};

    let history = state.agent.history().expect("history enabled");
    let mut commit_rx = history.store().subscribe_wake_commits();
    let frame_bytes = build_gss_wire_frame(group_id, secret, peer_kp, body)?;
    let topic = group_secure_chat_topic(group_id);
    let topic_id = saorsa_gossip_types::TopicId::from_entity(topic.as_bytes());
    let author = crate::gossip::SigningContext::from_keypair(peer_kp);
    let from = saorsa_gossip_types::PeerId::new([0x31; 32]);

    tokio::time::timeout(max_wait, async {
        let mut attempt: u8 = 0;
        loop {
            attempt = attempt.saturating_add(1);
            let signed = signed_inner_v2(
                &author,
                &topic,
                &bytes::Bytes::copy_from_slice(&frame_bytes),
            );
            state
                .agent
                .handle_gossip_incoming_for_test(
                    from,
                    outer_v2_frame(topic_id, signed, [attempt; 32]),
                )
                .await;
            match tokio::time::timeout(Duration::from_millis(25), commit_rx.changed()).await {
                Ok(Ok(())) => break Ok(()),
                Ok(Err(_)) => {
                    break Err(anyhow::anyhow!(
                        "history wake commit channel closed for {group_id}"
                    ));
                }
                Err(_) => {}
            }
        }
    })
    .await
    .map_err(|_| {
        anyhow::anyhow!("secure listener did not ingest frame for {group_id} within {max_wait:?}")
    })??;

    let rows = history.query(&x0x::history::HistoryQuery {
        scope: Some(x0x::history::Scope::Group(group_id.to_string())),
        limit: 10,
        ..Default::default()
    })?;
    assert_eq!(
        rows.len(),
        1,
        "expected 1 decrypted history row for {group_id}"
    );
    let stored_env: SecureGroupMessageEnvelope = serde_json::from_slice(&rows[0].record.payload)?;
    assert_eq!(stored_env.body, body);
    Ok(())
}

async fn yield_until<F, Fut>(mut check: F, what: &str)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..5_000 {
        if check().await {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::yield_now();
    }
    panic!("condition not reached via task yields: {what}");
}

async fn wait_until<F, Fut>(mut check: F, max_wait: Duration, what: &str)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    tokio::time::timeout(max_wait, async {
        loop {
            if check().await {
                break;
            }
            tokio::task::yield_now().await;
            std::thread::yield_now();
        }
    })
    .await
    .unwrap_or_else(|_| panic!("condition not reached within {max_wait:?}: {what}"));
}

async fn shutdown_listener(state: &AppState, handles: Vec<tokio::task::JoinHandle<()>>) {
    let _ = state.shutdown_notify.send(true);
    for handle in handles {
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("secure listener handle timed out on shutdown")
            .expect("secure listener handle panicked");
    }
}

#[tokio::test]
async fn withdrawn_and_left_groups_lose_secure_listener_and_subscription_after_tick() -> Result<()>
{
    let (state, _dir) = secure_listener_test_state().await?;
    let pubsub = state.agent.pubsub().expect("pubsub initialized");
    let peer_kp = x0x::identity::AgentKeypair::generate()?;

    let gid_withdraw = "c1".repeat(32);
    let gid_leave = "c2".repeat(32);
    let info_withdraw = make_gss_encrypted_group(
        &state,
        &gid_withdraw,
        [0x11; 32],
        &peer_kp,
        x0x::groups::GroupRole::Member,
    );
    let info_leave = make_gss_encrypted_group(
        &state,
        &gid_leave,
        [0x22; 32],
        &peer_kp,
        x0x::groups::GroupRole::Admin,
    );
    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            groups.insert(gid_withdraw.clone(), info_withdraw);
            groups.insert(gid_leave.clone(), info_leave);
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );

    tokio::time::pause();
    let handles = spawn_secure_group_chat_listener(Arc::clone(&state)).await;

    let topic_withdraw = group_secure_chat_topic(&gid_withdraw);
    let topic_leave = group_secure_chat_topic(&gid_leave);
    let tid_withdraw = saorsa_gossip_types::TopicId::from_entity(topic_withdraw.as_bytes());
    let tid_leave = saorsa_gossip_types::TopicId::from_entity(topic_leave.as_bytes());

    yield_until(
        || async {
            pubsub.is_topic_subscribed(&topic_withdraw).await
                && pubsub.is_topic_subscribed(&topic_leave).await
                && secure_group_child_stats_for_test(&gid_withdraw).live == 1
                && secure_group_child_stats_for_test(&gid_leave).live == 1
        },
        "initial subscriptions for both groups",
    )
    .await;
    let initial_tids = pubsub.plumtree_topic_ids().await;
    assert!(initial_tids.contains(&tid_withdraw));
    assert!(initial_tids.contains(&tid_leave));

    let withdraw_resp = withdraw_group_state(
        State(Arc::clone(&state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(gid_withdraw.clone()),
    )
    .await
    .into_response();
    assert_eq!(withdraw_resp.status(), StatusCode::OK);
    assert!(state
        .named_groups
        .read()
        .await
        .get(&gid_withdraw)
        .is_some_and(|info| info.withdrawn));

    let leave_resp = leave_group(
        State(Arc::clone(&state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(gid_leave.clone()),
    )
    .await
    .into_response();
    assert_eq!(leave_resp.status(), StatusCode::OK);
    assert!(!state.named_groups.read().await.contains_key(&gid_leave));

    tokio::time::advance(SECURE_GROUP_LISTENER_RECONCILE_INTERVAL + Duration::from_secs(1)).await;

    let mut reached = false;
    for _ in 0..5_000 {
        let w_sub = pubsub.is_topic_subscribed(&topic_withdraw).await;
        let l_sub = pubsub.is_topic_subscribed(&topic_leave).await;
        let w_live = secure_group_child_stats_for_test(&gid_withdraw).live;
        let l_live = secure_group_child_stats_for_test(&gid_leave).live;
        if !w_sub && !l_sub && w_live == 0 && l_live == 0 {
            reached = true;
            break;
        }
        tokio::task::yield_now().await;
        std::thread::yield_now();
    }
    if !reached {
        let w_sub = pubsub.is_topic_subscribed(&topic_withdraw).await;
        let l_sub = pubsub.is_topic_subscribed(&topic_leave).await;
        let w_live = secure_group_child_stats_for_test(&gid_withdraw).live;
        let l_live = secure_group_child_stats_for_test(&gid_leave).live;
        let w_spawns = secure_group_child_stats_for_test(&gid_withdraw).spawns;
        let l_spawns = secure_group_child_stats_for_test(&gid_leave).spawns;
        let groups_summary: Vec<(String, String, bool, bool)> = state
            .named_groups
            .read()
            .await
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    v.stable_group_id().to_string(),
                    v.withdrawn,
                    v.has_active_member(&hex::encode(state.agent.agent_id().as_bytes())),
                )
            })
            .collect();
        panic!(
            "not unsubscribed after reconcile tick: \
             w_sub={w_sub} l_sub={l_sub} w_live={w_live} l_live={l_live} \
             w_spawns={w_spawns} l_spawns={l_spawns} groups={groups_summary:?}"
        );
    }
    let remaining_tids = pubsub.plumtree_topic_ids().await;
    assert!(!remaining_tids.contains(&tid_withdraw));
    assert!(!remaining_tids.contains(&tid_leave));

    tokio::time::resume();
    shutdown_listener(&state, handles).await;
    Ok(())
}

#[tokio::test]
async fn active_group_keeps_secure_listener_across_ticks() -> Result<()> {
    let (state, _dir) = secure_listener_test_state().await?;
    let pubsub = state.agent.pubsub().expect("pubsub initialized");
    let peer_kp = x0x::identity::AgentKeypair::generate()?;
    let gid = "c3".repeat(32);
    let secret = [0x33; 32];
    let info = make_gss_encrypted_group(
        &state,
        &gid,
        secret,
        &peer_kp,
        x0x::groups::GroupRole::Member,
    );
    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            groups.insert(gid.clone(), info);
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );

    tokio::time::pause();
    let handles = spawn_secure_group_chat_listener(Arc::clone(&state)).await;
    let topic = group_secure_chat_topic(&gid);

    yield_until(
        || async {
            pubsub.is_topic_subscribed(&topic).await
                && secure_group_child_stats_for_test(&gid).live == 1
        },
        "initial subscription for active group",
    )
    .await;
    let initial_spawns = secure_group_child_stats_for_test(&gid).spawns;
    assert_eq!(initial_spawns, 1);

    for _ in 0..3 {
        tokio::time::advance(SECURE_GROUP_LISTENER_RECONCILE_INTERVAL + Duration::from_secs(1))
            .await;
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(pubsub.is_topic_subscribed(&topic).await);
        let stats = secure_group_child_stats_for_test(&gid);
        assert_eq!(stats.live, 1);
        assert_eq!(stats.spawns, initial_spawns);
    }

    tokio::time::resume();
    deliver_and_wait_for_history(
        &state,
        &gid,
        secret,
        &peer_kp,
        "still receiving after reconcile ticks",
        Duration::from_secs(5),
    )
    .await?;

    shutdown_listener(&state, handles).await;
    yield_until(
        || async { secure_group_child_stats_for_test(&gid).live == 0 },
        "active group child exits on shutdown",
    )
    .await;
    Ok(())
}

#[tokio::test]
async fn leave_then_rejoin_resubscribes_and_receives() -> Result<()> {
    let (state, _dir) = secure_listener_test_state().await?;
    let pubsub = state.agent.pubsub().expect("pubsub initialized");
    let peer_kp = x0x::identity::AgentKeypair::generate()?;
    let gid = "c4".repeat(32);
    let secret = [0x44; 32];
    let info = make_gss_encrypted_group(
        &state,
        &gid,
        secret,
        &peer_kp,
        x0x::groups::GroupRole::Admin,
    );
    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            groups.insert(gid.clone(), info.clone());
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );

    tokio::time::pause();
    let handles = spawn_secure_group_chat_listener(Arc::clone(&state)).await;
    let topic = group_secure_chat_topic(&gid);

    yield_until(
        || async {
            pubsub.is_topic_subscribed(&topic).await
                && secure_group_child_stats_for_test(&gid).live == 1
        },
        "initial subscription before leave",
    )
    .await;
    assert_eq!(secure_group_child_stats_for_test(&gid).spawns, 1);

    let leave_resp = leave_group(
        State(Arc::clone(&state)),
        axum::extract::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Path(gid.clone()),
    )
    .await
    .into_response();
    assert_eq!(leave_resp.status(), StatusCode::OK);

    tokio::time::advance(SECURE_GROUP_LISTENER_RECONCILE_INTERVAL + Duration::from_secs(1)).await;
    yield_until(
        || async {
            !pubsub.is_topic_subscribed(&topic).await
                && secure_group_child_stats_for_test(&gid).live == 0
        },
        "group unsubscribed after leave and tick",
    )
    .await;

    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            groups.insert(gid.clone(), info);
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );

    // Rejoin must resubscribe promptly via persist notify without waiting for another 60s tick.
    yield_until(
        || async {
            pubsub.is_topic_subscribed(&topic).await
                && secure_group_child_stats_for_test(&gid).live == 1
                && secure_group_child_stats_for_test(&gid).spawns == 2
        },
        "resubscribed after rejoin without next tick",
    )
    .await;

    tokio::time::resume();
    deliver_and_wait_for_history(
        &state,
        &gid,
        secret,
        &peer_kp,
        "received after leave and rejoin",
        Duration::from_secs(5),
    )
    .await?;

    shutdown_listener(&state, handles).await;
    yield_until(
        || async { secure_group_child_stats_for_test(&gid).live == 0 },
        "rejoined child exits on shutdown",
    )
    .await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn newly_eligible_group_gets_listener_promptly_with_several_children_running() -> Result<()> {
    let (state, _dir) = secure_listener_test_state().await?;
    let pubsub = state.agent.pubsub().expect("pubsub initialized");
    let peer_kp = x0x::identity::AgentKeypair::generate()?;

    let existing_gids: Vec<String> = (1u8..=5)
        .map(|b| format!("{:02x}", 0xd0 + b).repeat(32))
        .collect();
    let existing_infos: Vec<(String, x0x::groups::GroupInfo)> = existing_gids
        .iter()
        .enumerate()
        .map(|(i, gid)| {
            (
                gid.clone(),
                make_gss_encrypted_group(
                    &state,
                    gid,
                    [0x50 + i as u8; 32],
                    &peer_kp,
                    x0x::groups::GroupRole::Member,
                ),
            )
        })
        .collect();
    assert_eq!(
        persist_named_groups_mutation(&state, |groups| {
            for (gid, info) in existing_infos {
                groups.insert(gid, info);
            }
            true
        })
        .await?,
        AtomicWriteOutcome::Durable
    );

    let handles = spawn_secure_group_chat_listener(Arc::clone(&state)).await;
    wait_until(
        || async {
            for gid in &existing_gids {
                let topic = group_secure_chat_topic(gid);
                if !pubsub.is_topic_subscribed(&topic).await
                    || secure_group_child_stats_for_test(gid).live != 1
                {
                    return false;
                }
            }
            true
        },
        Duration::from_secs(5),
        "all 5 initial children subscribed",
    )
    .await;

    let new_gid = "d6".repeat(32);
    let new_secret = [0x66; 32];
    let new_info = make_gss_encrypted_group(
        &state,
        &new_gid,
        new_secret,
        &peer_kp,
        x0x::groups::GroupRole::Member,
    );
    tokio::time::timeout(Duration::from_millis(500), async {
        assert_eq!(
            persist_named_groups_mutation(&state, |groups| {
                groups.insert(new_gid.clone(), new_info);
                true
            })
            .await?,
            AtomicWriteOutcome::Durable
        );

        deliver_and_wait_for_history(
            &state,
            &new_gid,
            new_secret,
            &peer_kp,
            "prompt with 5 siblings running",
            Duration::from_millis(500),
        )
        .await
    })
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "new group took 500ms or longer to persist, subscribe, and ingest with 5 siblings running"
        )
    })??;

    shutdown_listener(&state, handles).await;
    wait_until(
        || async {
            for gid in existing_gids.iter().chain(std::iter::once(&new_gid)) {
                if secure_group_child_stats_for_test(gid).live != 0 {
                    return false;
                }
            }
            true
        },
        Duration::from_secs(2),
        "all 6 children exited after shutdown",
    )
    .await;
    Ok(())
}
