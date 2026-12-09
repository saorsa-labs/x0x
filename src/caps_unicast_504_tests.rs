#![cfg(test)]
//! #504 (A06): a targeted capability answer goes as one direct frame to a
//! requester that names its machine, and the response topic stays the
//! fallback.

use std::sync::Arc;
use std::time::Duration;

use crate::dm_capability::{
    DM_CAPABILITY_TARGETED_REQUEST_TOPIC, DM_CAPABILITY_TARGETED_RESPONSE_TOPIC,
    DM_CAPABILITY_TOPIC,
};
use crate::dm_capability_service::{
    build_signed_advert, decode_targeted_capability_request,
    decode_targeted_capability_request_with_reply, decode_unicast_capability_response,
    encode_unicast_capability_response, ingest_unicast_capability_response,
    publish_targeted_capability_request, UNICAST_REPLY_TRAILER_TAG, WARM_TARGETED_REQUEST_DOMAIN,
};
use crate::groups::kem_envelope::AgentKemKeypair;
use crate::identity::{AgentId, AgentKeypair, MachineId};
use crate::{dm_inbox, gossip, network, Agent};

/// The request record exactly as a responder from before #504 decodes it.
#[derive(serde::Deserialize)]
struct PreUnicastRequest {
    protocol_version: u16,
    requested_agent_id: [u8; 32],
}

fn request_bytes(agent: AgentId, reply_to: Option<MachineId>) -> Vec<u8> {
    let mut bytes = postcard::to_stdvec(&(2u16, agent.0)).expect("encode");
    if let Some(machine) = reply_to {
        bytes.push(UNICAST_REPLY_TRAILER_TAG);
        bytes.extend_from_slice(&machine.0);
    }
    bytes
}

#[test]
fn a_request_with_a_reply_to_still_decodes_on_a_pre_unicast_responder() {
    let agent = AgentId([0x31; 32]);
    let machine = MachineId([0x32; 32]);
    let with_reply = request_bytes(agent, Some(machine));
    // A responder from before #504 uses `postcard::from_bytes`, which
    // ignores the trailer: it still answers on the topic.
    let old: PreUnicastRequest = postcard::from_bytes(&with_reply).expect("old decode");
    assert_eq!((old.protocol_version, old.requested_agent_id), (2, agent.0));
    let topic = DM_CAPABILITY_TARGETED_REQUEST_TOPIC;
    assert_eq!(
        decode_targeted_capability_request_with_reply(topic, &with_reply),
        Some((agent, Some(machine)))
    );
    assert_eq!(
        decode_targeted_capability_request_with_reply(topic, &request_bytes(agent, None)),
        Some((agent, None))
    );
    assert_eq!(
        decode_targeted_capability_request(topic, &with_reply),
        Some(agent)
    );
    // Any other trailer is refused.
    let mut bad = request_bytes(agent, Some(machine));
    bad.push(0);
    assert_eq!(
        decode_targeted_capability_request_with_reply(topic, &bad),
        None
    );
    let mut bad_tag = request_bytes(agent, Some(machine));
    let tag_at = bad_tag.len() - 33;
    bad_tag[tag_at] = 0x02;
    assert_eq!(
        decode_targeted_capability_request_with_reply(topic, &bad_tag),
        None
    );
    // The warm carrier never takes the trailer.
    let mut warm = WARM_TARGETED_REQUEST_DOMAIN.to_vec();
    warm.extend_from_slice(&with_reply);
    assert_eq!(
        decode_targeted_capability_request_with_reply(DM_CAPABILITY_TOPIC, &warm),
        None
    );
}

#[test]
fn a_unicast_answer_is_ingested_only_with_its_own_proof() {
    let responder = AgentKeypair::generate().expect("agent key");
    let signing = gossip::SigningContext::from_keypair(&responder);
    let machine = MachineId([0x41; 32]);
    let caps = crate::dm::DmCapabilities::pending();
    let mut ready = caps;
    ready.gossip_inbox = true;
    ready.kem_public_key = vec![7; 32];
    let advert =
        build_signed_advert(&signing, responder.agent_id(), machine, ready).expect("advert");
    let frame =
        encode_unicast_capability_response(&signing.public_key_bytes, &advert).expect("frame");
    let (key, body) = decode_unicast_capability_response(&frame).expect("decode");
    assert_eq!((key, body), (&signing.public_key_bytes[..], &advert[..]));
    assert_eq!(
        decode_unicast_capability_response(b"not a caps frame"),
        None
    );

    let local = AgentId([0x51; 32]);
    let store = crate::dm_capability::CapabilityStore::new();
    // Another agent's key, or a transport peer other than the advert's
    // machine: refused.
    let other = AgentKeypair::generate().expect("other key");
    let other_signing = gossip::SigningContext::from_keypair(&other);
    assert!(!ingest_unicast_capability_response(
        &store,
        local,
        responder.agent_id(),
        machine,
        &other_signing.public_key_bytes,
        &advert,
    ));
    assert!(!ingest_unicast_capability_response(
        &store,
        local,
        responder.agent_id(),
        MachineId([0x42; 32]),
        key,
        body,
    ));
    assert!(store.lookup(&responder.agent_id()).is_none());
    // The right sender, key and machine: ingested.
    assert!(ingest_unicast_capability_response(
        &store,
        local,
        responder.agent_id(),
        machine,
        key,
        body,
    ));
    assert_eq!(
        store
            .lookup_binding(&responder.agent_id())
            .map(|b| b.machine_id),
        Some(machine)
    );
}

/// Review of #1912 (amplification): only the requester's own verified
/// binding is answered directly.
#[test]
fn only_the_requesters_own_binding_is_answered_directly() {
    use crate::dm_capability_service::unicast_target;
    let own = MachineId([0x61; 32]);
    let victim = MachineId([0x62; 32]);
    assert_eq!(unicast_target(Some(own), Some(own)), Some(own));
    assert_eq!(unicast_target(Some(victim), Some(own)), None, "forged");
    assert_eq!(unicast_target(Some(own), None), None, "no binding held");
    assert_eq!(unicast_target(None, Some(own)), None, "no reply-to");
}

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

/// Request `responder`'s advert from `requester` until `done` holds,
/// returning the requests sent. Each answer is a freshly signed advert, so
/// it is ingested even when an older one is already stored.
async fn request_until(
    requester: &Agent,
    responder: &Agent,
    reply_to: Option<MachineId>,
    done: impl Fn() -> bool,
) -> usize {
    let pubsub = requester.gossip_runtime.as_ref().expect("runtime").pubsub();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut sent = 0;
    while !done() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition not met after {sent} requests"
        );
        publish_targeted_capability_request(pubsub, responder.agent_id(), reply_to)
            .await
            .expect("request");
        sent += 1;
        tokio::time::sleep(Duration::from_millis(1_200)).await;
    }
    sent
}

/// A third agent with an inbox, connected to the responder at `addr`.
async fn third(dir: &std::path::Path, name: &str, addr: std::net::SocketAddr) -> Agent {
    let agent = build(dir, name).await;
    agent
        .start_dm_inbox(
            Arc::new(AgentKemKeypair::generate().expect("kem")),
            dm_inbox::DmInboxConfig::default(),
        )
        .await
        .expect("inbox");
    agent.join_network().await.expect("join");
    agent
        .network()
        .unwrap()
        .connect_addr(addr)
        .await
        .expect("connect");
    agent
        .gossip_runtime
        .as_ref()
        .unwrap()
        .pubsub()
        .refresh_topic_peers()
        .await;
    agent
}

/// Make `holder` learn `peer`'s verified binding (its signed advert).
async fn ensure_binding(holder: &Agent, peer: &Agent) {
    let pubsub = holder.gossip_runtime.as_ref().expect("runtime").pubsub();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while holder
        .capability_store
        .lookup_binding(&peer.agent_id())
        .is_none()
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "binding not learned"
        );
        publish_targeted_capability_request(pubsub, peer.agent_id(), None)
            .await
            .expect("request");
        tokio::time::sleep(Duration::from_millis(1_200)).await;
    }
}

/// Count `responder`'s answers that reach `requester` on the response topic.
async fn count_topic_answers(
    requester: &Agent,
    responder: &Agent,
) -> Arc<std::sync::atomic::AtomicUsize> {
    let mut sub = requester
        .gossip_runtime
        .as_ref()
        .unwrap()
        .pubsub()
        .subscribe(DM_CAPABILITY_TARGETED_RESPONSE_TOPIC.to_string())
        .await;
    let responder = responder.agent_id();
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Some(message) = sub.recv().await {
            if message.sender == Some(responder) {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });
    seen
}

/// Connected agents. With a reply-to that is its own verified machine, the
/// requester gets the answer as a direct frame and the responder publishes
/// nothing on the response topic. A requester whose reply-to names another
/// machine (forged), and one that sends none (an old requester), get the
/// answer on the topic, and no direct frame goes anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connected_requester_gets_the_answer_direct_and_no_topic_publish() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let a = build(dir.path(), "responder").await;
    let b = build(dir.path(), "requester").await;
    for agent in [&a, &b] {
        agent
            .start_dm_inbox(
                Arc::new(AgentKemKeypair::generate().expect("kem")),
                dm_inbox::DmInboxConfig::default(),
            )
            .await
            .expect("inbox");
        agent.join_network().await.expect("join");
    }
    let addr = a.network().unwrap().bound_addr().await.unwrap();
    b.network()
        .unwrap()
        .connect_addr(addr)
        .await
        .expect("connect");
    for agent in [&a, &b] {
        agent
            .gossip_runtime
            .as_ref()
            .unwrap()
            .pubsub()
            .refresh_topic_peers()
            .await;
    }
    // The responder answers direct only to a requester whose binding it
    // holds; learn B's first.
    ensure_binding(&a, &b).await;
    let unicast_before = crate::dm_capability_service::unicast_ingested_for_test();
    let b_topic_answers = count_topic_answers(&b, &a).await;

    // New requester: names its own machine.
    let requests = request_until(&b, &a, Some(b.machine_id()), || {
        crate::dm_capability_service::unicast_ingested_for_test() > unicast_before
    })
    .await;
    assert!(requests >= 1, "the direct frame answered a request");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        b_topic_answers.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no answer was published on the response topic"
    );

    // Forged trailer: C names B's machine. The responder holds C's
    // binding, which is not B, so it answers on the topic and sends B
    // nothing.
    let c = third(dir.path(), "forger", addr).await;
    ensure_binding(&a, &c).await;
    let c_topic_answers = count_topic_answers(&c, &a).await;
    let unicast_before_forged = crate::dm_capability_service::unicast_ingested_for_test();
    request_until(&c, &a, Some(b.machine_id()), || {
        c_topic_answers.load(std::sync::atomic::Ordering::SeqCst) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        crate::dm_capability_service::unicast_ingested_for_test(),
        unicast_before_forged,
        "no direct frame goes to the machine a forged trailer names"
    );
    c.shutdown().await;

    // Old requester: no reply-to, so the answer is on the topic.
    let d = third(dir.path(), "old-requester", addr).await;
    let d_topic_answers = count_topic_answers(&d, &a).await;
    let unicast_before_old = crate::dm_capability_service::unicast_ingested_for_test();
    request_until(&d, &a, None, || {
        d_topic_answers.load(std::sync::atomic::Ordering::SeqCst) >= 1
    })
    .await;
    assert_eq!(
        crate::dm_capability_service::unicast_ingested_for_test(),
        unicast_before_old,
        "no direct frame without a reply-to"
    );
    d.shutdown().await;

    a.shutdown().await;
    b.shutdown().await;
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
async fn timeout_reason_no_live_path_when_no_direct_connection_exists() {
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
            assert_eq!(reason, crate::dm::TimeoutReason::NoLivePath);
            assert!(stages.elapsed_ms > 0);
            assert!(stages.ack_wait_ms > 0);
            let snap = sender.direct_messaging().diagnostics_snapshot();
            let last = snap
                .last_durable_send
                .expect("durable timeout must be recorded");
            assert_eq!(last.recipient, hex::encode(recipient_id.as_bytes()));
            assert_eq!(last.outcome, "timeout:no_live_path");
            assert_eq!(last.stages, stages);
        }
        other => panic!("expected NoLivePath timeout with stages, got {other:?}"),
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
    let machine_kp = crate::identity::MachineKeypair::generate().expect("machine_kp");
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
async fn concurrent_sends_to_different_recipients_keep_separate_stages() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let sender = build(dir.path(), "sender-conc").await;
    sender.join_network().await.expect("join");

    let peer_fast = AgentKeypair::generate().expect("peer_fast").agent_id();
    let peer_slow = AgentKeypair::generate().expect("peer_slow").agent_id();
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
        MachineId([0x92; 32]),
        durable_v2_caps(kem_slow.public_bytes),
        now,
    ));

    let (fast_res, slow_res) = tokio::join!(
        sender.send_direct_with_config(
            &peer_fast,
            b"fast".to_vec(),
            short_timeout_config(120, true),
        ),
        sender.send_direct_with_config(
            &peer_slow,
            b"slow".to_vec(),
            short_timeout_config(600, true),
        ),
    );

    let fast_stages = match fast_res {
        Err(crate::dm::DmError::Timeout {
            reason: crate::dm::TimeoutReason::NoLivePath,
            stages: Some(stages),
            ..
        }) => stages,
        other => panic!("expected fast NoLivePath timeout, got {other:?}"),
    };
    let slow_stages = match slow_res {
        Err(crate::dm::DmError::Timeout {
            reason: crate::dm::TimeoutReason::NoLivePath,
            stages: Some(stages),
            ..
        }) => stages,
        other => panic!("expected slow NoLivePath timeout, got {other:?}"),
    };

    assert!(
        slow_stages.elapsed_ms >= fast_stages.elapsed_ms.saturating_add(250),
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
    assert_eq!(fast_rec.outcome, "timeout:no_live_path");
    assert_eq!(slow_rec.outcome, "timeout:no_live_path");

    sender.shutdown().await;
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
            reason: crate::dm::TimeoutReason::NoLivePath,
            stages: Some(stages),
            ..
        } => stages,
        other => panic!("expected NoLivePath timeout with stages, got {other:?}"),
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
    assert_eq!(timeout_rec.outcome, "timeout:no_live_path");
    assert_eq!(timeout_rec.stages, timeout_stages);
    assert_eq!(snap.last_durable_send.as_ref(), Some(timeout_rec));

    sender.shutdown().await;
}
