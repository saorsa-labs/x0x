#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use crate::groups::kem_envelope::AgentKemKeypair;
use crate::identity::{AgentKeypair, MachineId, MachineKeypair};
use crate::{network, Agent};

async fn build(dir: &std::path::Path, name: &str) -> Agent {
    Agent::builder()
        .with_machine_key(dir.join(format!("{name}-machine")))
        .with_agent_key_path(dir.join(format!("{name}-agent")))
        .with_contact_store_path(dir.join(format!("{name}-contacts.json")))
        .with_peer_cache_disabled()
        .with_network_config(network::NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
            bootstrap_nodes: vec![],
            port_mapping_enabled: false,
            mdns_enabled: false,
            ..Default::default()
        })
        .build()
        .await
        .expect("agent")
}

fn durable_v2_caps(kem_public_key: Vec<u8>) -> crate::dm::DmCapabilities {
    let mut caps = crate::dm::DmCapabilities::pending();
    caps.max_protocol_version = crate::dm::DM_PROTOCOL_DURABLE_ACK;
    caps.gossip_inbox = true;
    caps.kem_public_key = kem_public_key;
    caps
}

fn short_timeout_config(timeout_ms: u64, durable: bool) -> crate::dm::DmSendConfig {
    crate::dm::DmSendConfig {
        timeout_per_attempt: Duration::from_millis(timeout_ms),
        max_retries: 0,
        backoff: crate::dm::BackoffPolicy::Fixed(Duration::ZERO),
        prefer_newest_grace_ms: 0,
        require_durable_app_ack: durable,
        require_gossip: true,
        prefer_raw_quic_if_connected: false,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timeout_reason_ack_timeout_when_published_without_direct_connection() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let sender = build(dir.path(), "sender-nlp").await;
    sender.join_network().await.expect("join");

    let recipient = AgentKeypair::generate().expect("recipient key");
    let recipient_id = recipient.agent_id();
    let machine_id = MachineId([0x71; 32]);
    let kem = AgentKemKeypair::generate().expect("kem");
    assert!(sender.capability_store.insert(
        recipient_id,
        machine_id,
        durable_v2_caps(kem.public_bytes),
        crate::dm::now_unix_ms(),
    ));

    let err = sender
        .send_direct_with_config(
            &recipient_id,
            b"hello".to_vec(),
            short_timeout_config(150, true),
        )
        .await
        .expect_err("send without peer must time out");
    match err {
        crate::dm::DmError::Timeout {
            reason,
            stages: Some(stages),
            ..
        } => {
            assert_eq!(reason, crate::dm::TimeoutReason::AckTimeout);
            assert!(stages.elapsed_ms > 0);
            assert!(stages.ack_wait_ms > 0);
            let snap = sender.direct_messaging().diagnostics_snapshot();
            let last = snap
                .last_durable_send
                .expect("durable timeout must be recorded");
            assert_eq!(last.recipient, hex::encode(recipient_id.as_bytes()));
            assert_eq!(last.outcome, "timeout:ack_timeout");
            assert_eq!(last.stages, stages);
        }
        other => panic!("expected AckTimeout with stages, got {other:?}"),
    }

    sender.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timeout_reason_ack_timeout_when_live_direct_connection_exists() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let sender = build(dir.path(), "sender-ack").await;
    let receiver = build(dir.path(), "receiver-no-inbox").await;
    sender.join_network().await.expect("sender join");
    receiver.join_network().await.expect("receiver join");

    let recv_addr = receiver.network().unwrap().bound_addr().await.unwrap();
    sender
        .network()
        .unwrap()
        .connect_addr(recv_addr)
        .await
        .expect("connect");

    let kem = AgentKemKeypair::generate().expect("kem");
    assert!(sender.capability_store.insert(
        receiver.agent_id(),
        receiver.machine_id(),
        durable_v2_caps(kem.public_bytes),
        crate::dm::now_unix_ms(),
    ));

    let err = sender
        .send_direct_with_config(
            &receiver.agent_id(),
            b"hello".to_vec(),
            short_timeout_config(150, true),
        )
        .await
        .expect_err("send without receiver inbox ACK must time out");
    match err {
        crate::dm::DmError::Timeout {
            reason,
            stages: Some(stages),
            ..
        } => {
            assert_eq!(reason, crate::dm::TimeoutReason::AckTimeout);
            assert!(stages.ack_wait_ms > 0);
            let snap = sender.direct_messaging().diagnostics_snapshot();
            let last = snap
                .last_durable_send
                .expect("durable timeout must be recorded");
            assert_eq!(last.recipient, hex::encode(receiver.agent_id().as_bytes()));
            assert_eq!(last.outcome, "timeout:ack_timeout");
            assert_eq!(last.stages, stages);
        }
        other => panic!("expected AckTimeout with stages, got {other:?}"),
    }

    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timeout_reason_advert_expired_for_expired_store_and_retained_only_evidence() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let mut sender = build(dir.path(), "sender-exp").await;
    sender.join_network().await.expect("join");

    let peer_expired = AgentKeypair::generate().expect("peer_expired").agent_id();
    let kem_expired = AgentKemKeypair::generate().expect("kem");
    let caps_expired = durable_v2_caps(kem_expired.public_bytes);
    assert!(sender.capability_store.insert(
        peer_expired,
        MachineId([0x81; 32]),
        caps_expired.clone(),
        crate::dm::now_unix_ms(),
    ));
    assert!(sender
        .capability_store
        .expire_advert_for_test(&peer_expired));
    sender
        .contact_store
        .write()
        .await
        .add(crate::contacts::Contact {
            agent_id: peer_expired,
            trust_level: crate::contacts::TrustLevel::Trusted,
            label: None,
            added_at: crate::dm::now_unix_ms() / 1_000,
            last_seen: None,
            identity_type: crate::contacts::IdentityType::Known,
            machines: Vec::new(),
            dm_capabilities: Some(caps_expired),
        });

    let err_expired = sender
        .send_direct_with_config(
            &peer_expired,
            b"expired-store".to_vec(),
            short_timeout_config(150, false),
        )
        .await
        .expect_err("send with expired advert must time out");
    assert!(
        matches!(
            err_expired,
            crate::dm::DmError::Timeout {
                reason: crate::dm::TimeoutReason::AdvertExpired,
                stages: Some(_),
                ..
            }
        ),
        "expected AdvertExpired for expired store entry, got {err_expired:?}"
    );

    let peer_retained_kp = AgentKeypair::generate().expect("peer_retained");
    let peer_retained = peer_retained_kp.agent_id();
    let machine_kp = MachineKeypair::generate().expect("machine_kp");
    let kem_retained = AgentKemKeypair::generate().expect("kem_retained");
    let now = crate::dm::now_unix_ms();
    let v2 = crate::IdentityAnnouncement {
        self_name: None,
        agent_id: peer_retained,
        machine_id: machine_kp.machine_id(),
        user_id: None,
        agent_certificate: None,
        machine_public_key: machine_kp.public_key().as_bytes().to_vec(),
        machine_signature: vec![],
        addresses: vec![],
        announced_at: now / 1_000,
        nat_type: None,
        can_receive_direct: None,
        is_relay: None,
        is_coordinator: None,
        reachable_via: vec![],
        relay_candidates: vec![],
        agent_public_key: peer_retained_kp.public_key().as_bytes().to_vec(),
    };
    let mut ann =
        crate::announce_v3::IdentityAnnouncementV3::build_from_v2(&v2, machine_kp.secret_key(), 0)
            .expect("ann");
    ann.sign_v3_1(machine_kp.secret_key()).expect("sign ann");
    let mut advert = crate::dm_capability::CapabilityAdvert {
        protocol_version: crate::dm_capability_service::ADVERT_PROTOCOL_VERSION,
        agent_id: peer_retained.0,
        machine_id: machine_kp.machine_id().0,
        created_at_unix_ms: now,
        capabilities: durable_v2_caps(kem_retained.public_bytes),
        signature: vec![],
    };
    advert.signature = ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(
        peer_retained_kp.secret_key(),
        &advert.signed_bytes().expect("signed bytes"),
    )
    .expect("sign advert")
    .as_bytes()
    .to_vec();
    let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
        sender.agent_id(),
        sender.owner_trust.clone(),
        Arc::clone(&sender.revocation_set),
    ));
    policy.set_groups(Arc::new(move |a| Some(a == peer_retained)));
    let store = Arc::new(
        crate::peer_evidence::PeerEvidenceStore::open(dir.path(), Default::default(), policy, now)
            .expect("evidence store"),
    );
    store
        .ingest(
            crate::peer_evidence::EvidenceRecordV1 {
                announcement: crate::announce_v3::serialize_v3_1(&ann).expect("ser ann"),
                advert: postcard::to_stdvec(&advert).expect("ser advert"),
                certificate: None,
                relation: crate::peer_evidence::GROUP,
                stored_at_ms: now,
            },
            crate::peer_evidence::IngestSource::Gossip,
            now,
        )
        .expect("ingest evidence");
    let (runtime, ready) =
        crate::peer_evidence::EvidenceRuntime::loading_store_for_test(Arc::clone(&store));
    ready.cancel();
    let mut caps_store = crate::dm_capability::CapabilityStore::new();
    caps_store.evidence = runtime;
    sender.capability_store = Arc::new(caps_store);
    assert!(sender
        .capability_store
        .lookup_binding(&peer_retained)
        .is_none());

    let err_retained = sender
        .send_direct_with_config(
            &peer_retained,
            b"retained-only".to_vec(),
            short_timeout_config(150, true),
        )
        .await
        .expect_err("strict send with retained-only evidence must time out");
    match err_retained {
        crate::dm::DmError::Timeout {
            reason,
            stages: Some(stages),
            ..
        } => {
            assert_eq!(reason, crate::dm::TimeoutReason::AdvertExpired);
            let snap = sender.direct_messaging().diagnostics_snapshot();
            let last = snap
                .last_durable_send
                .expect("durable timeout must be recorded");
            assert_eq!(last.recipient, hex::encode(peer_retained.as_bytes()));
            assert_eq!(last.outcome, "timeout:advert_expired");
            assert_eq!(last.stages, stages);
        }
        other => panic!("expected AdvertExpired for retained-only evidence, got {other:?}"),
    }

    sender.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timeout_reason_clears_advert_expired_after_capability_refresh_returns_fresh_advert() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let sender = build(dir.path(), "sender-refresh").await;
    sender.join_network().await.expect("join");

    let peer = AgentKeypair::generate().expect("peer").agent_id();
    let machine_id = MachineId([0x84; 32]);
    let kem = AgentKemKeypair::generate().expect("kem");
    let card_caps = durable_v2_caps(kem.public_bytes);
    let now = crate::dm::now_unix_ms();

    assert!(sender
        .capability_store
        .insert(peer, machine_id, card_caps.clone(), now));
    assert!(sender.capability_store.expire_advert_for_test(&peer));
    sender
        .contact_store
        .write()
        .await
        .add(crate::contacts::Contact {
            agent_id: peer,
            trust_level: crate::contacts::TrustLevel::Trusted,
            label: None,
            added_at: now / 1_000,
            last_seen: None,
            identity_type: crate::contacts::IdentityType::Known,
            machines: Vec::new(),
            dm_capabilities: Some(card_caps),
        });

    let store_ref = Arc::clone(&sender.capability_store);
    let refreshes_ref = Arc::clone(&sender.capability_refreshes);
    let injector = tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            let active = refreshes_ref
                .state
                .lock()
                .map(|g| !g.inflight.is_empty())
                .unwrap_or(false);
            if active {
                let mut fresh_non_gossip = crate::dm::DmCapabilities::pending();
                fresh_non_gossip.gossip_inbox = false;
                fresh_non_gossip.application_registry =
                    crate::dm::CapabilityRegistry::advertised([
                        crate::share_grant::SHARE_GRANT_DM_PREFIX,
                    ]);
                assert!(store_ref.insert(
                    peer,
                    machine_id,
                    fresh_non_gossip,
                    crate::dm::now_unix_ms().saturating_add(1),
                ));
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("capability refresh flight never started");
    });

    let mut payload = crate::share_grant::SHARE_GRANT_DM_PREFIX.to_vec();
    payload.extend_from_slice(b"{}");
    let err = sender
        .send_direct_with_config(&peer, payload, short_timeout_config(150, false))
        .await
        .expect_err("send with fresh non-gossip advert and no peer must time out");
    injector.await.expect("injector task");

    match err {
        crate::dm::DmError::Timeout {
            reason,
            stages: Some(stages),
            ..
        } => {
            assert!(stages.ack_wait_ms > 0);
            assert_eq!(reason, crate::dm::TimeoutReason::AckTimeout);
        }
        other => panic!("expected AckTimeout after fresh advert refresh, got {other:?}"),
    }

    sender.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_sends_to_different_recipients_keep_separate_stages() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let sender = build(dir.path(), "sender-conc").await;
    let receiver = build(dir.path(), "receiver-conc").await;
    sender.join_network().await.expect("sender join");
    receiver.join_network().await.expect("receiver join");

    let recv_addr = receiver.network().unwrap().bound_addr().await.unwrap();
    sender
        .network()
        .unwrap()
        .connect_addr(recv_addr)
        .await
        .expect("connect");

    let peer_fast = AgentKeypair::generate().expect("peer_fast").agent_id();
    let peer_slow = receiver.agent_id();
    let kem_fast = AgentKemKeypair::generate().expect("kem_fast");
    let kem_slow = AgentKemKeypair::generate().expect("kem_slow");
    let now = crate::dm::now_unix_ms();
    assert!(sender.capability_store.insert(
        peer_fast,
        MachineId([0x91; 32]),
        durable_v2_caps(kem_fast.public_bytes),
        now,
    ));
    assert!(sender.capability_store.insert(
        peer_slow,
        receiver.machine_id(),
        durable_v2_caps(kem_slow.public_bytes),
        now,
    ));

    let (fast_res, slow_res) = tokio::join!(
        sender.send_direct_with_config(
            &peer_fast,
            b"fast".to_vec(),
            short_timeout_config(100, true),
        ),
        sender.send_direct_with_config(
            &peer_slow,
            b"slow".to_vec(),
            short_timeout_config(1_200, true),
        ),
    );

    let fast_stages = match fast_res {
        Err(crate::dm::DmError::Timeout {
            reason: crate::dm::TimeoutReason::AckTimeout,
            stages: Some(stages),
            ..
        }) => stages,
        other => panic!("expected fast AckTimeout timeout, got {other:?}"),
    };
    let slow_stages = match slow_res {
        Err(crate::dm::DmError::Timeout {
            reason: crate::dm::TimeoutReason::AckTimeout,
            stages: Some(stages),
            ..
        }) => stages,
        other => panic!("expected slow AckTimeout timeout, got {other:?}"),
    };

    assert!(slow_stages.ack_wait_ms >= 1_000);
    assert!(
        slow_stages.elapsed_ms > fast_stages.elapsed_ms,
        "each concurrent send must retain its own stage timings: fast={fast_stages:?} slow={slow_stages:?}"
    );
    let snap = sender.direct_messaging().diagnostics_snapshot();
    let fast_hex = hex::encode(peer_fast.as_bytes());
    let slow_hex = hex::encode(peer_slow.as_bytes());
    let fast_rec = snap
        .durable_sends
        .iter()
        .find(|r| r.recipient == fast_hex)
        .expect("fast recipient recorded");
    let slow_rec = snap
        .durable_sends
        .iter()
        .find(|r| r.recipient == slow_hex)
        .expect("slow recipient recorded");
    assert_eq!(fast_rec.stages, fast_stages);
    assert_eq!(slow_rec.stages, slow_stages);
    assert_eq!(fast_rec.outcome, "timeout:ack_timeout");
    assert_eq!(slow_rec.outcome, "timeout:ack_timeout");

    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate_refusal_409_and_subsequent_timeout_keep_separate_records_and_stages() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let sender = build(dir.path(), "sender-refusal").await;
    sender.join_network().await.expect("join");

    let peer_refused = AgentKeypair::generate().expect("peer_refused").agent_id();
    sender
        .contact_store
        .write()
        .await
        .add(crate::contacts::Contact {
            agent_id: peer_refused,
            trust_level: crate::contacts::TrustLevel::Trusted,
            label: None,
            added_at: crate::dm::now_unix_ms() / 1_000,
            last_seen: None,
            identity_type: crate::contacts::IdentityType::Known,
            machines: Vec::new(),
            dm_capabilities: None,
        });

    let refusal_err = sender
        .send_direct_with_config(
            &peer_refused,
            b"refused".to_vec(),
            short_timeout_config(150, true),
        )
        .await
        .expect_err("strict send without advert must refuse");
    assert!(
        matches!(refusal_err, crate::dm::DmError::AckSemanticsUnavailable(_)),
        "expected AckSemanticsUnavailable (409), got {refusal_err:?}"
    );

    let peer_timeout = AgentKeypair::generate().expect("peer_timeout").agent_id();
    let kem = AgentKemKeypair::generate().expect("kem");
    assert!(sender.capability_store.insert(
        peer_timeout,
        MachineId([0x93; 32]),
        durable_v2_caps(kem.public_bytes),
        crate::dm::now_unix_ms(),
    ));

    let timeout_err = sender
        .send_direct_with_config(
            &peer_timeout,
            b"timeout".to_vec(),
            short_timeout_config(150, true),
        )
        .await
        .expect_err("strict send to unreachable peer must time out");
    let timeout_stages = match timeout_err {
        crate::dm::DmError::Timeout {
            reason: crate::dm::TimeoutReason::AckTimeout,
            stages: Some(stages),
            ..
        } => stages,
        other => panic!("expected AckTimeout timeout with stages, got {other:?}"),
    };
    assert!(timeout_stages.ack_wait_ms > 0);
    assert!(timeout_stages.strict_gate_ms < timeout_stages.ack_wait_ms);

    let snap = sender.direct_messaging().diagnostics_snapshot();
    let refused_hex = hex::encode(peer_refused.as_bytes());
    let timeout_hex = hex::encode(peer_timeout.as_bytes());
    let refused_rec = snap
        .durable_sends
        .iter()
        .find(|r| r.recipient == refused_hex)
        .expect("refusal recorded per recipient");
    let timeout_rec = snap
        .durable_sends
        .iter()
        .find(|r| r.recipient == timeout_hex)
        .expect("timeout recorded per recipient");
    assert_eq!(
        refused_rec.outcome,
        "refusal:409:recipient_ack_semantics_unavailable"
    );
    assert_eq!(refused_rec.stages.publish_ms, 0);
    assert_eq!(refused_rec.stages.ack_wait_ms, 0);
    assert_eq!(timeout_rec.outcome, "timeout:ack_timeout");
    assert_eq!(timeout_rec.stages, timeout_stages);
    assert_eq!(snap.last_durable_send.as_ref(), Some(timeout_rec));

    sender.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_early_return_refusals_are_recorded_in_durable_sends() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let sender = build(dir.path(), "sender-early").await;
    sender.join_network().await.expect("join");

    let peer_revoked = AgentKeypair::generate().expect("peer_revoked").agent_id();
    let revoked_machine = MachineKeypair::generate().expect("revoked_machine");
    crate::dm_inbox::record_authenticated_machine_binding(
        &sender.authenticated_machine_bindings,
        peer_revoked,
        revoked_machine.machine_id(),
        6_000,
    )
    .await;
    let revocation = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Machine(revoked_machine.machine_id()),
        revoked_machine.public_key(),
        revoked_machine.secret_key(),
        1_000,
        None,
    )
    .expect("sign revocation");
    sender
        .apply_and_publish_revocation(revocation, None)
        .await
        .expect("apply revocation");

    let revoked_err = sender
        .send_direct_with_config(
            &peer_revoked,
            b"revoked".to_vec(),
            short_timeout_config(150, true),
        )
        .await
        .expect_err("strict send to revoked machine must refuse");
    assert!(
        matches!(
            revoked_err,
            crate::dm::DmError::RecipientMachineRevoked { machine } if machine == revoked_machine.machine_id()
        ),
        "expected RecipientMachineRevoked, got {revoked_err:?}"
    );

    let peer_held = AgentKeypair::generate().expect("peer_held").agent_id();
    let mut obligation_payload = crate::share_grant::SHARE_GRANT_DM_PREFIX.to_vec();
    obligation_payload.extend_from_slice(b"{}");
    let held_err = sender
        .send_direct_with_config(
            &peer_held,
            obligation_payload,
            short_timeout_config(150, true),
        )
        .await
        .expect_err("strict obligation send without advert must be held");
    assert!(
        matches!(
            held_err,
            crate::dm::DmError::RecipientCapabilityPending { .. }
        ),
        "expected RecipientCapabilityPending, got {held_err:?}"
    );

    let snap = sender.direct_messaging().diagnostics_snapshot();
    let revoked_hex = hex::encode(peer_revoked.as_bytes());
    let held_hex = hex::encode(peer_held.as_bytes());
    let revoked_rec = snap
        .durable_sends
        .iter()
        .find(|r| r.recipient == revoked_hex)
        .expect("machine-revoked refusal recorded");
    let held_rec = snap
        .durable_sends
        .iter()
        .find(|r| r.recipient == held_hex)
        .expect("payload capability hold recorded");
    assert_eq!(revoked_rec.outcome, "refusal:403:recipient_machine_revoked");
    assert_eq!(revoked_rec.stages.publish_ms, 0);
    assert_eq!(revoked_rec.stages.ack_wait_ms, 0);
    assert_eq!(held_rec.outcome, "refusal:409:recipient_capability_pending");
    assert_eq!(held_rec.stages.publish_ms, 0);
    assert_eq!(held_rec.stages.ack_wait_ms, 0);
    assert_eq!(snap.last_durable_send.as_ref(), Some(held_rec));

    sender.shutdown().await;
}
