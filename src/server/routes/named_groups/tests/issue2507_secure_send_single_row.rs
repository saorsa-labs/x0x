#![cfg(test)]
//! #2507: a rider's send in an encrypted group is one history row on the
//! sending daemon, and so one row in each same-daemon rider inbox.
//!
//! The send path records the plaintext before it publishes. The publish
//! loops back to the daemon's own subscription. The send row of a rider
//! carries the signed attribution in its `msg_id`, so the loopback row had
//! a different `msg_id` and both rows stayed.
//!
//! Each test runs one daemon on a loopback-only network that it never joins.

use super::*;

/// A rider enrolled on the test daemon with `inbox:read`.
struct Rider {
    sub_hex: String,
    actor: crate::server::rider_auth::ActorContext,
}

async fn daemon() -> Result<(Arc<AppState>, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path();
    let agent = Arc::new(
        Agent::builder()
            .with_identity_dir(data_dir)
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key(x0x::identity::AgentKeypair::generate()?)
            .with_agent_cert_path(data_dir.join("agent.cert"))
            .with_user_key_path(data_dir.join("user.key"))
            .with_peer_cache_disabled()
            .with_peer_cache_dir(data_dir.join("peers"))
            .with_contact_store_path(data_dir.join("contacts.json"))
            .with_network_config(isolated_loopback_config("issue-2507"))
            .with_history(x0x::history::HistoryConfig {
                enabled: true,
                db_path: Some(data_dir.join("history.db")),
                ..x0x::history::HistoryConfig::default()
            })
            .build()
            .await?,
    );
    let state = secure_endpoint_test_state_at(data_dir, agent).await?;
    Ok((state, dir))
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
    {
        let mut all = state.named_groups.write().await;
        for info in all.values_mut() {
            if groups.iter().any(|g| g == info.stable_group_id()) {
                info.add_member(
                    sub_hex.clone(),
                    x0x::groups::GroupRole::Member,
                    Some(local_hex.clone()),
                    None,
                );
            }
        }
    }
    Ok(Rider {
        sub_hex: sub_hex.clone(),
        actor: crate::server::rider_auth::ActorContext::Rider {
            sub_agent_id: sub_hex,
            token_id: record.token_id,
            token_hash: record.token_hash,
            groups: groups.to_vec(),
            scopes,
        },
    })
}

/// Wait until every history write queued so far is on disk.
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

/// The number of wake signals waiting in `wakes`.
fn drain(wakes: &mut tokio::sync::broadcast::Receiver<()>) -> usize {
    let mut count = 0;
    while wakes.try_recv().is_ok() {
        count += 1;
    }
    count
}

/// Rider A sends to rider B in the group `group_id`. The daemon's own
/// published frame is taken from a live subscription to the group topic and
/// handed to the ingest path, as the group listener does.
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

/// The owner's send had one row before this fix, because both rows had the
/// same epoch `msg_id`. It must stay one row, with the `msg_id` reported.
#[tokio::test]
async fn owner_send_stays_one_row_and_reports_its_msg_id() -> Result<()> {
    let (state, _dir) = daemon().await?;
    let group_id = "c5".repeat(16);
    let stable = "issue-2507-owner";
    install_secure_endpoint_group(&state, &group_id, stable, x0x::mls::SecureGroupPlane::Gss).await;
    let mut own_topic = state
        .agent
        .subscribe(&group_secure_chat_topic(stable))
        .await?;

    let (status, Json(sent)) = secure_group_send(
        State(Arc::clone(&state)),
        Path(group_id.clone()),
        axum::Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
        Json(SecureSendRequest {
            body: "hello from the owner".to_string(),
            mentions: Vec::new(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "owner send: {sent:?}");

    let looped_back = tokio::time::timeout(Duration::from_secs(10), own_topic.recv())
        .await
        .map_err(|_| anyhow::anyhow!("the daemon's own frame did not loop back"))?
        .ok_or_else(|| anyhow::anyhow!("group topic subscription closed"))?;
    let ingested = ingest_secure_group_wire_frame(&state, stable, &looped_back.payload)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    assert!(!ingested);

    drain_history(&state, "drain-owner").await?;
    let rows = group_rows(&state, stable)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(sent["msg_id"], hex::encode(rows[0].record.msg_id).as_str());
    Ok(())
}

/// A frame that names this daemon as its sender without this daemon's
/// signature is refused like any other forgery. It writes no row and wakes
/// no reader.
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
    let mut wakes = state.rider_wake_tx.subscribe();

    for (case, sender_pubkey) in [
        ("another key", forger.public_key().as_bytes()),
        ("this daemon's key, no valid signature", local_key),
    ] {
        let forged = SecureGroupWireFrame {
            version: 1,
            group_id: stable.to_string(),
            secret_epoch: 0,
            ciphertext_b64: BASE64.encode(b"not a ciphertext"),
            nonce_b64: Some(BASE64.encode([1u8; 12])),
            secure_plane: Some("gss".to_string()),
            sender_daemon_id: local_hex.clone(),
            sender_pubkey_b64: BASE64.encode(sender_pubkey),
            daemon_signature_hex: "00".repeat(3309),
        };
        let refused =
            ingest_secure_group_wire_frame(&state, stable, &serde_json::to_vec(&forged)?).await;
        assert!(refused.is_err(), "{case}: {refused:?}");
    }

    assert_eq!(drain(&mut wakes), 0);
    drain_history(&state, "drain-forged").await?;
    assert!(group_rows(&state, stable)?.is_empty());
    Ok(())
}
