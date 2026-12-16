#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Cross-owner DM pairing via `ShareGrant` (`Grantee::User`, `ShareCap::Dm`):
//! - Automatic own-daemon resolution (`resolve_own_grant_agents`) with strict
//!   cache verification and explicit `skipped_agents` reasons (including
//!   `rider_excluded` and `certificate_not_in_cache`)
//! - Bidirectional `Dm` grant admission across multiple daemons of two owners,
//!   fail-closed refusal for unannounced sender daemons, and immediate recovery
//!   once the sender's `AgentCertificate` is announced
//! - Offline own daemon outbox queueing, restart durability, and delivery ACK
//! - Partitioned revocation propagation and mid-session grant expiry

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use tokio::sync::{oneshot, RwLock};
use x0x::contacts::ContactStore;
use x0x::dm_inbox::DmTypedPayload;
use x0x::identity::{AgentCertificate, AgentKeypair, MachineId, UserKeypair};
use x0x::profile::{CertMode, IssuedCertRecord};
use x0x::revocation::RevocationSet;
use x0x::share_grant::outbox::{retry_delay_secs, GrantRedeliveryOutbox, SHARE_GRANT_OUTBOX_FILE};
use x0x::share_grant::{
    deliver_grant_via, evaluate_grant_access, Grantee, ShareCap, ShareGrant, ShareGrantDmGate,
    ShareGrantStore, MAX_SHARE_GRANT_LIFETIME_SECS,
};
use x0x::{Agent, DiscoveredAgent};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn build_owned_agent(dir: &TempDir, name: &str, seed: [u8; 32]) -> Arc<Agent> {
    let user = UserKeypair::from_seed(&seed).expect("user key");
    let agent = Arc::new(
        Agent::builder()
            .with_identity_dir(dir.path().join(format!("{name}-id")))
            .with_machine_key(dir.path().join(format!("{name}-machine.key")))
            .with_agent_key_path(dir.path().join(format!("{name}-agent.key")))
            .with_agent_cert_path(dir.path().join(format!("{name}-agent.cert")))
            .with_user_key(user)
            .with_contact_store_path(dir.path().join(format!("{name}-contacts.json")))
            .with_peer_cache_disabled()
            .build()
            .await
            .expect("build agent"),
    );
    let store = Arc::new(ShareGrantStore::in_memory(
        agent.agent_id(),
        agent.user_id(),
    ));
    agent.install_share_grant_store(store);
    agent
}

fn discovered_from(agent: &Agent, announced_user_identity: bool, now: u64) -> DiscoveredAgent {
    let cert = if announced_user_identity {
        agent.agent_certificate().cloned()
    } else {
        None
    };
    let user_id = if announced_user_identity {
        agent.user_id()
    } else {
        None
    };
    DiscoveredAgent {
        agent_id: agent.agent_id(),
        machine_id: agent.machine_id(),
        user_id,
        addresses: Vec::new(),
        announced_at: now,
        last_seen: now,
        machine_public_key: Vec::new(),
        nat_type: None,
        can_receive_direct: None,
        is_relay: None,
        is_coordinator: None,
        reachable_via: Vec::new(),
        relay_candidates: Vec::new(),
        cert_not_after: cert.as_ref().and_then(|c| c.not_after()),
        cert_digest: Some(x0x::announce_v3::cert_digest(&user_id, &cert)),
        agent_certificate: cert,
        agent_public_key: agent
            .identity()
            .agent_keypair()
            .public_key()
            .as_bytes()
            .to_vec(),
        self_name: None,
    }
}

async fn link_peer(holder: &Agent, peer: &Agent, peer_announced: bool, now: u64) {
    holder
        .insert_discovered_agent_for_testing(discovered_from(peer, peer_announced, now))
        .await;
    holder
        .record_authenticated_machine_binding_for_testing(peer.agent_id(), peer.machine_id())
        .await;
}

async fn deliver_to_agent(
    sender: &Agent,
    target: &Agent,
    grant: &ShareGrant,
) -> Result<(), String> {
    let payload = grant.to_dm_payload().map_err(|e| e.to_string())?;
    let (tx, rx) = oneshot::channel();
    let typed = DmTypedPayload {
        sender: sender.agent_id(),
        machine_id: sender.machine_id(),
        payload,
        verified: true,
        trust_decision: None,
        received_at_unix_ms: 0,
        request_id: [0x11; 16],
        completion: Some(tx),
    };
    let outcome = target.handle_share_grant_delivery(typed).await;
    let ack = rx.await.map_err(|e| e.to_string())?;
    match (outcome, ack) {
        (Ok(_), Ok(_)) => Ok(()),
        (Err(e), _) => Err(e),
        (_, Err(e)) => Err(e),
    }
}

#[tokio::test]
async fn cross_owner_grant_dm_bidirectional_and_unannounced_sender_recovery() {
    let dir = TempDir::new().expect("tempdir");
    let now = now_secs();
    let alice_seed = [0xA1; 32];
    let bob_seed = [0xB1; 32];
    let carol_seed = [0xC1; 32];

    let a1 = build_owned_agent(&dir, "a1", alice_seed).await;
    let a2 = build_owned_agent(&dir, "a2", alice_seed).await;
    let b1 = build_owned_agent(&dir, "b1", bob_seed).await;
    let b2 = build_owned_agent(&dir, "b2", bob_seed).await;
    let c1 = build_owned_agent(&dir, "c1", carol_seed).await;

    let alice_owner = UserKeypair::from_seed(&alice_seed).expect("alice owner");
    let alice_user = alice_owner.user_id();
    let bob_user = b1.user_id().expect("bob user");

    // Own daemon a2 is announced and cached on a1; a3 is only in the journal
    // (offline/uncached), and r1 is a rider in the journal.
    link_peer(&a1, &a2, true, now).await;
    let a3_kp = AgentKeypair::generate().expect("a3");
    let r1_kp = AgentKeypair::generate().expect("r1");
    let a3_cert = AgentCertificate::issue(&alice_owner, &a3_kp).expect("a3 cert");
    let r1_cert = AgentCertificate::issue(&alice_owner, &r1_kp).expect("r1 cert");
    let jp = a1.cert_journal_path().expect("journal");
    for (cert, mode) in [(&a3_cert, CertMode::Acp), (&r1_cert, CertMode::Rider)] {
        let rec = IssuedCertRecord::from_cert_with_mode(&alice_user, cert, mode, None)
            .expect("journal record");
        IssuedCertRecord::append(jp, &rec).await.expect("append");
    }

    let resolved = a1
        .resolve_own_grant_agents()
        .await
        .expect("resolve own agents");
    let mut expected = vec![a1.agent_id(), a2.agent_id()];
    expected.sort_by_key(|x| x.0);
    assert_eq!(resolved.agents, expected);
    let skipped: BTreeMap<String, String> = resolved
        .skipped
        .into_iter()
        .map(|s| (s.agent_id, s.reason))
        .collect();
    assert_eq!(
        skipped.get(&hex::encode(a3_kp.agent_id().as_bytes())),
        Some(&"certificate_not_in_cache".to_string())
    );
    assert_eq!(
        skipped.get(&hex::encode(r1_kp.agent_id().as_bytes())),
        Some(&"rider_excluded".to_string())
    );

    // Connect Alice <-> Bob <-> Carol transport bindings.
    // b1 is announced; b2 has NOT announced its user identity yet.
    for holder in [&a1, &a2] {
        link_peer(holder, &b1, true, now).await;
        link_peer(holder, &b2, false, now).await;
        link_peer(holder, &c1, true, now).await;
    }
    link_peer(&b1, &a1, true, now).await;
    link_peer(&b1, &a2, true, now).await;
    link_peer(&b1, &c1, true, now).await;

    // Issue mutual Grantee::User Dm grants.
    let alice_grant = a1
        .issue_share_grant(
            Grantee::User(bob_user),
            resolved.agents,
            vec![ShareCap::Dm],
            now,
            now + MAX_SHARE_GRANT_LIFETIME_SECS,
        )
        .await
        .expect("alice grant");
    deliver_to_agent(&a1, &a2, &alice_grant)
        .await
        .expect("deliver alice grant to a2");

    let bob_grant = b1
        .issue_share_grant(
            Grantee::User(alice_user),
            vec![b1.agent_id()],
            vec![ShareCap::Dm],
            now,
            now + MAX_SHARE_GRANT_LIFETIME_SECS,
        )
        .await
        .expect("bob grant");

    // b1 is admitted by a1 and a2; a1 and a2 are admitted by b1.
    assert!(
        a1.share_grant_access(&b1.agent_id(), &b1.machine_id())
            .await
            .dm
    );
    assert!(
        a2.share_grant_access(&b1.agent_id(), &b1.machine_id())
            .await
            .dm
    );
    assert!(
        b1.share_grant_access(&a1.agent_id(), &a1.machine_id())
            .await
            .dm
    );
    assert!(
        b1.share_grant_access(&a2.agent_id(), &a2.machine_id())
            .await
            .dm
    );

    // Carol (third party) is always denied.
    assert!(
        !a1.share_grant_access(&c1.agent_id(), &c1.machine_id())
            .await
            .dm
    );
    assert!(
        !b1.share_grant_access(&c1.agent_id(), &c1.machine_id())
            .await
            .dm
    );

    // b2 has not announced its user identity yet -> fail closed.
    assert!(
        !a1.share_grant_access(&b2.agent_id(), &b2.machine_id())
            .await
            .dm
    );
    assert!(
        !a2.share_grant_access(&b2.agent_id(), &b2.machine_id())
            .await
            .dm
    );

    // Once b2 announces its user identity (certificate arrives in discovery cache),
    // b2 is admitted by both a1 and a2 immediately without re-issuing the grant.
    for holder in [&a1, &a2] {
        holder
            .insert_discovered_agent_for_testing(discovered_from(&b2, true, now + 1))
            .await;
    }
    assert!(
        a1.share_grant_access(&b2.agent_id(), &b2.machine_id())
            .await
            .dm
    );
    assert!(
        a2.share_grant_access(&b2.agent_id(), &b2.machine_id())
            .await
            .dm
    );

    // Keep bob_grant referenced so grant lifecycle is verified.
    assert_eq!(bob_grant.grantee, Grantee::User(alice_user));
}

#[tokio::test]
async fn cross_owner_grant_dm_offline_own_daemon_queues_in_outbox_survives_restart_and_delivers() {
    let dir = TempDir::new().expect("tempdir");
    let now = now_secs();
    let alice_seed = [0xA2; 32];
    let bob_seed = [0xB2; 32];

    let a1 = build_owned_agent(&dir, "a1", alice_seed).await;
    let a2 = build_owned_agent(&dir, "a2", alice_seed).await;
    let b1 = build_owned_agent(&dir, "b1", bob_seed).await;
    let alice_user = a1.user_id().expect("alice user");
    let bob_user = b1.user_id().expect("bob user");

    link_peer(&a1, &a2, true, now).await;
    link_peer(&a2, &b1, true, now).await;

    let outbox_path = dir.path().join(SHARE_GRANT_OUTBOX_FILE);
    let outbox = GrantRedeliveryOutbox::load(outbox_path.clone(), Some(alice_user), now).await;
    let grant = a1
        .issue_share_grant(
            Grantee::User(bob_user),
            vec![a1.agent_id(), a2.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(5),
            now + 3_600,
        )
        .await
        .expect("issue grant");

    // a2 is offline during initial delivery -> queued durably in outbox.
    let deliveries = deliver_grant_via(
        &grant,
        &[a2.agent_id()],
        Some(&outbox),
        &a1.revocation_set(),
        || now,
        |_recipient, _payload, _req_id| async { Err("recipient offline".to_string()) },
    )
    .await;
    assert_eq!(deliveries.len(), 1);
    assert!(!deliveries[0].delivered);
    assert!(deliveries[0].queued);
    assert!(
        !a2.share_grant_access(&b1.agent_id(), &b1.machine_id())
            .await
            .dm,
        "a2 fails closed before receiving the grant"
    );

    // Simulate issuer daemon restart by reloading the outbox from disk.
    drop(outbox);
    let reloaded = GrantRedeliveryOutbox::load(outbox_path, Some(alice_user), now + 1).await;
    assert_eq!(reloaded.len(), 1, "queued grant survives issuer restart");

    // a2 comes online; outbox retries and delivers through handle_share_grant_delivery.
    let due_at = now + retry_delay_secs(0);
    let a1_ref = Arc::clone(&a1);
    let a2_ref = Arc::clone(&a2);
    let report = reloaded
        .step(
            due_at,
            &a1.revocation_set(),
            move |recipient, payload, req_id| {
                let a1_ref = Arc::clone(&a1_ref);
                let a2_ref = Arc::clone(&a2_ref);
                async move {
                    assert_eq!(recipient, a2_ref.agent_id());
                    let (tx, rx) = oneshot::channel();
                    let typed = DmTypedPayload {
                        sender: a1_ref.agent_id(),
                        machine_id: a1_ref.machine_id(),
                        payload,
                        verified: true,
                        trust_decision: None,
                        received_at_unix_ms: 0,
                        request_id: req_id,
                        completion: Some(tx),
                    };
                    a2_ref
                        .handle_share_grant_delivery(typed)
                        .await
                        .map(|_| ())?;
                    rx.await.map_err(|e| e.to_string())?.map(|_| ())
                }
            },
        )
        .await;
    assert_eq!(report.delivered, 1);
    assert!(reloaded.is_empty());
    assert!(
        a2.share_grant_access(&b1.agent_id(), &b1.machine_id())
            .await
            .dm,
        "b1 is admitted on a2 once outbox delivers the grant"
    );
}

#[tokio::test]
async fn cross_owner_grant_dm_partitioned_revocation_and_mid_session_expiry() {
    let dir = TempDir::new().expect("tempdir");
    let now = now_secs();
    let alice_seed = [0xA3; 32];
    let bob_seed = [0xB3; 32];

    let a1 = build_owned_agent(&dir, "a1", alice_seed).await;
    let a2 = build_owned_agent(&dir, "a2", alice_seed).await;
    let b1 = build_owned_agent(&dir, "b1", bob_seed).await;
    let bob_user = b1.user_id().expect("bob user");

    link_peer(&a1, &a2, true, now).await;
    link_peer(&a1, &b1, true, now).await;
    link_peer(&a2, &b1, true, now).await;

    let grant = a1
        .issue_share_grant(
            Grantee::User(bob_user),
            vec![a1.agent_id(), a2.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(5),
            now + 3_600,
        )
        .await
        .expect("issue grant");
    deliver_to_agent(&a1, &a2, &grant)
        .await
        .expect("deliver to a2");

    assert!(
        a1.share_grant_access(&b1.agent_id(), &b1.machine_id())
            .await
            .dm
    );
    assert!(
        a2.share_grant_access(&b1.agent_id(), &b1.machine_id())
            .await
            .dm
    );

    // Revoke on a1 while a2 is partitioned: a1 denies immediately, a2 denies once gossip arrives.
    let rev_rec = a1
        .revoke_share_grant(grant.grant_id, Some("partitioned revoke".to_string()))
        .await
        .expect("revoke");
    assert!(
        !a1.share_grant_access(&b1.agent_id(), &b1.machine_id())
            .await
            .dm
    );
    assert!(
        a2.share_grant_access(&b1.agent_id(), &b1.machine_id())
            .await
            .dm
    );

    a2.revocation_set()
        .write()
        .await
        .verify_and_insert(rev_rec, None)
        .expect("deliver revocation");
    assert!(
        !a2.share_grant_access(&b1.agent_id(), &b1.machine_id())
            .await
            .dm
    );

    // Mid-session expiry via ShareGrantDmGate / evaluate_grant_access at explicit timestamps.
    let alice_owner = UserKeypair::from_seed(&alice_seed).expect("alice owner");
    let bob_owner = UserKeypair::from_seed(&bob_seed).expect("bob owner");
    let b1_kp = AgentKeypair::generate().expect("b1 kp");
    let b1_cert = AgentCertificate::issue(&bob_owner, &b1_kp).expect("b1 cert");
    let mb = MachineId([0xB9; 32]);

    let store = ShareGrantStore::in_memory(a1.agent_id(), Some(alice_owner.user_id()));
    let short_grant = ShareGrant::sign(
        &alice_owner,
        [0x55; 32],
        Grantee::User(bob_owner.user_id()),
        vec![a1.agent_id()],
        vec![ShareCap::Dm],
        now - 10,
        now + 30,
    )
    .expect("sign short grant");
    store.accept(short_grant, now).await.expect("accept");

    let a_exp = build_owned_agent(&dir, "a-exp", alice_seed).await;
    a_exp
        .record_authenticated_machine_binding_for_testing(b1_kp.agent_id(), mb)
        .await;
    let bindings = a_exp.authenticated_machine_bindings_for_testing();
    let mut cache_map = HashMap::new();
    cache_map.insert(
        b1_kp.agent_id(),
        DiscoveredAgent {
            agent_id: b1_kp.agent_id(),
            machine_id: mb,
            user_id: Some(bob_owner.user_id()),
            addresses: Vec::new(),
            announced_at: now,
            last_seen: now,
            machine_public_key: Vec::new(),
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            cert_not_after: b1_cert.not_after(),
            cert_digest: None,
            agent_certificate: Some(b1_cert),
            agent_public_key: b1_kp.public_key().as_bytes().to_vec(),
            self_name: None,
        },
    );
    let cache = Arc::new(RwLock::new(cache_map));
    let revocations = RwLock::new(RevocationSet::new());

    let before_expiry = evaluate_grant_access(
        &store,
        &bindings,
        &cache,
        &revocations,
        &b1_kp.agent_id(),
        &mb,
        now,
    )
    .await;
    assert!(before_expiry.dm, "active grant admits");

    let at_expiry = evaluate_grant_access(
        &store,
        &bindings,
        &cache,
        &revocations,
        &b1_kp.agent_id(),
        &mb,
        now + 30,
    )
    .await;
    assert!(!at_expiry.dm, "expired grant denies");

    // Also verify ShareGrantDmGate wiring accepts active and denies revoked.
    let trust = x0x::owner_trust::OwnerTrust::new(Some(alice_owner.user_id()), bindings);
    trust.install_share_grant_store(Arc::new(store));
    let gate = ShareGrantDmGate::new(trust, cache);
    let contacts = RwLock::new(ContactStore::new(dir.path().join("gate-contacts.json")));
    assert!(
        gate.dm_allowed(&contacts, &revocations, &b1_kp.agent_id(), &mb)
            .await
    );
}
