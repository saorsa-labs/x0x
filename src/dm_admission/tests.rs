//! #2877: a local DM-allow record on the two ladders of `Agent`. The gossip
//! inbox copy is tested in `src/dm_inbox.rs`.
#![allow(clippy::unwrap_used)]

use super::{DmAcceptReason, DmAdmission};
use crate::contacts::{MachineRecord, TrustLevel};
use crate::identity::{AgentCertificate, AgentKeypair, MachineId, MachineKeypair, UserKeypair};
use crate::trust::{TrustContext, TrustDecision, TrustEvaluator};
use crate::{dm_inbox, Agent};

struct Peer {
    agent: AgentKeypair,
    machine: MachineKeypair,
}

impl Peer {
    fn new() -> Self {
        Self {
            agent: AgentKeypair::generate().unwrap(),
            machine: MachineKeypair::generate().unwrap(),
        }
    }

    fn machine_id(&self) -> MachineId {
        self.machine.machine_id()
    }
}

/// A daemon without a `user.key`, and a peer whose machine it has bound.
async fn ownerless_daemon_and_peer() -> (tempfile::TempDir, Agent, Peer) {
    let dir = tempfile::tempdir().unwrap();
    let agent = Agent::builder()
        .with_machine_key(dir.path().join("m.key"))
        .with_agent_key_path(dir.path().join("a.key"))
        .with_agent_cert_path(dir.path().join("a.cert"))
        .with_contact_store_path(dir.path().join("contacts.json"))
        .build()
        .await
        .unwrap();
    assert!(agent.user_id().is_none());
    let peer = Peer::new();
    agent
        .record_authenticated_machine_binding_for_testing(peer.agent.agent_id(), peer.machine_id())
        .await;
    (dir, agent, peer)
}

/// Both ladders for the peer on `machine`; they must agree.
async fn admission(agent: &Agent, peer: &Peer, machine: &MachineId, verified: bool) -> DmAdmission {
    let gate = crate::share_grant::ShareGrantDmGate::new(
        agent.owner_trust.clone(),
        std::sync::Arc::clone(&agent.identity_discovery_cache),
    );
    let raw = crate::evaluate_raw_direct_post_phase_a_trust(
        &agent.contact_store,
        &agent.owner_trust,
        &agent.identity_discovery_cache,
        &agent.revocation_set,
        &gate,
        &peer.agent.agent_id(),
        machine,
        verified,
    )
    .await;
    if !verified {
        let nonblocking = agent
            .dm_allow_decision_nonblocking(&peer.agent.agent_id(), machine)
            .await;
        assert_eq!(raw, nonblocking);
    }
    raw
}

async fn announce(agent: &Agent, peer: &Peer, owner: Option<&UserKeypair>) {
    let mut seen = crate::discovered_agent_fixture(0, 1, &[], owner.map(UserKeypair::user_id));
    seen.agent_id = peer.agent.agent_id();
    seen.machine_id = peer.machine_id();
    seen.agent_certificate = owner.map(|o| AgentCertificate::issue(o, &peer.agent).unwrap());
    agent
        .identity_discovery_cache
        .write()
        .await
        .insert(peer.agent.agent_id(), seen);
}

#[tokio::test]
async fn local_dm_allow_works_without_a_user_key_and_raises_no_other_trust() {
    let (_dir, agent, peer) = ownerless_daemon_and_peer().await;
    let id = peer.agent.agent_id();
    let machine = peer.machine_id();
    assert_eq!(
        admission(&agent, &peer, &machine, false).await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );

    agent
        .contact_store
        .write()
        .await
        .allow_dm(&id, None)
        .unwrap();
    let allowed = admission(&agent, &peer, &machine, false).await;
    assert_eq!(allowed.decision, TrustDecision::Accept);
    assert_eq!(allowed.reason, Some(DmAcceptReason::LocalDmAllow));
    assert_eq!(allowed.beyond_dm(), TrustDecision::Unknown);

    let contacts = agent.contact_store.read().await;
    assert_eq!(contacts.trust_level(&id), TrustLevel::Unknown);
    assert_eq!(
        TrustEvaluator::new(&contacts).evaluate(&TrustContext {
            agent_id: &id,
            machine_id: &machine,
        }),
        TrustDecision::Unknown,
        "exec, connect and calls read this evaluator"
    );
}

#[tokio::test]
async fn known_contact_keeps_its_own_decision_beyond_dm() {
    let (_dir, agent, peer) = ownerless_daemon_and_peer().await;
    let id = peer.agent.agent_id();
    {
        let mut contacts = agent.contact_store.write().await;
        contacts.set_trust(&id, TrustLevel::Known);
        contacts.allow_dm(&id, None).unwrap();
    }
    let allowed = admission(&agent, &peer, &peer.machine_id(), false).await;
    assert_eq!(allowed.decision, TrustDecision::Accept);
    assert_eq!(allowed.beyond_dm(), TrustDecision::AcceptWithFlag);
}

#[tokio::test]
async fn an_unproven_machine_is_not_admitted_by_a_local_dm_allow() {
    let (_dir, agent, peer) = ownerless_daemon_and_peer().await;
    agent
        .contact_store
        .write()
        .await
        .allow_dm(&peer.agent.agent_id(), None)
        .unwrap();
    let other = MachineId([0x5a; 32]);
    assert_eq!(
        admission(&agent, &peer, &other, false).await.decision,
        TrustDecision::Unknown
    );
    assert_eq!(
        admission(&agent, &peer, &other, true).await.reason,
        Some(DmAcceptReason::LocalDmAllow),
        "a proven move to another machine keeps the record"
    );
}

#[tokio::test]
async fn block_machine_mismatch_and_revocation_win_over_a_local_dm_allow() {
    let (_dir, agent, peer) = ownerless_daemon_and_peer().await;
    let id = peer.agent.agent_id();
    let machine = peer.machine_id();

    // Pinned to another machine.
    {
        let mut contacts = agent.contact_store.write().await;
        contacts.allow_dm(&id, None).unwrap();
        let pinned = MachineId([0x5b; 32]);
        contacts.add_machine(&id, MachineRecord::new(pinned, None));
        assert!(contacts.pin_machine(&id, &pinned));
    }
    for verified in [false, true] {
        assert_eq!(
            admission(&agent, &peer, &machine, verified).await.decision,
            TrustDecision::RejectMachineMismatch
        );
    }
    agent.contact_store.write().await.remove(&id);

    // Revoked machine.
    agent
        .contact_store
        .write()
        .await
        .allow_dm(&id, None)
        .unwrap();
    let record = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Machine(machine),
        peer.machine.public_key(),
        peer.machine.secret_key(),
        crate::dm::now_unix_ms() / 1_000,
        None,
    )
    .unwrap();
    agent
        .revocation_set
        .write()
        .await
        .verify_and_insert(record, None)
        .unwrap();
    for verified in [false, true] {
        assert_eq!(
            admission(&agent, &peer, &machine, verified).await,
            DmAdmission::not_accepted(TrustDecision::Unknown)
        );
    }

    // Blocked.
    agent
        .contact_store
        .write()
        .await
        .set_trust(&id, TrustLevel::Blocked);
    assert_eq!(
        admission(&agent, &peer, &machine, true).await.decision,
        TrustDecision::RejectBlocked
    );
}

#[tokio::test]
async fn local_dm_allow_lapses_when_the_owner_changes_or_is_not_verified() {
    let (_dir, agent, peer) = ownerless_daemon_and_peer().await;
    let owner = UserKeypair::generate().unwrap();
    let other = UserKeypair::generate().unwrap();
    agent
        .contact_store
        .write()
        .await
        .allow_dm(&peer.agent.agent_id(), Some(owner.user_id()))
        .unwrap();

    for (cert_owner, admitted) in [
        (Some(&owner), true),
        (Some(&other), false),
        (None, false),
        (Some(&owner), true),
    ] {
        announce(&agent, &peer, cert_owner).await;
        assert_eq!(
            admission(&agent, &peer, &peer.machine_id(), false)
                .await
                .reason,
            admitted.then_some(DmAcceptReason::LocalDmAllow)
        );
    }
}

/// Exec reads the decision that arrives with its typed frame, so a DM-only
/// sender must reach a typed route without `Accept`.
#[tokio::test]
async fn typed_route_does_not_see_a_local_dm_allow() {
    let (_dir, agent, peer) = ownerless_daemon_and_peer().await;
    let id = peer.agent.agent_id();
    agent
        .contact_store
        .write()
        .await
        .allow_dm(&id, None)
        .unwrap();
    let admitted = admission(&agent, &peer, &peer.machine_id(), true).await;
    let (tx, mut typed) = tokio::sync::mpsc::channel(2);
    let routes = [dm_inbox::DmTypedPayloadRoute {
        prefix: b"typed\0".to_vec(),
        sender: tx,
        durable_completion: false,
        validator: None,
    }];
    let dm = crate::direct::DirectMessaging::new();
    let mut generic = dm.subscribe();
    let gate = crate::RawDirectPolicyGate {
        local_agent_id: agent.agent_id(),
        owner_trust: &agent.owner_trust,
        discovery_cache: &agent.identity_discovery_cache,
        revocation_set: &agent.revocation_set,
        dm_requests: None,
        plumbing_validator: None,
        file_continuation: None,
        evidence_busy: false,
        typed_route_decision: Some(admitted.beyond_dm()),
    };
    for data in [b"typed\0frame".to_vec(), b"hello".to_vec()] {
        crate::dispatch_raw_direct_after_gates_with_policy(
            &dm,
            None,
            &routes,
            crate::RawDirectDelivery {
                sender: id,
                machine_id: peer.machine_id(),
                digest: crate::direct::dm_payload_digest_hex(&data),
                data,
                verified: true,
                trust_decision: Some(admitted.decision),
                observed_origin: None,
            },
            Some(&gate),
        )
        .await;
    }
    assert_eq!(
        typed.try_recv().unwrap().trust_decision,
        Some(TrustDecision::Unknown)
    );
    let message = generic.try_recv().unwrap();
    assert_eq!(message.payload, b"hello");
    assert_eq!(message.trust_decision, Some(TrustDecision::Accept));
}

async fn owned_daemon_with_sync_and_peer() -> (
    tempfile::TempDir,
    Agent,
    UserKeypair,
    std::sync::Arc<crate::owner_sync::OwnerSyncStore>,
    Peer,
) {
    let dir = tempfile::tempdir().unwrap();
    let owner = UserKeypair::generate().unwrap();
    let (owner_pk, owner_sk) = owner.to_bytes();
    let owner_copy = UserKeypair::from_bytes(&owner_pk, &owner_sk).unwrap();
    let agent = Agent::builder()
        .with_machine_key(dir.path().join("m.key"))
        .with_agent_key_path(dir.path().join("a.key"))
        .with_agent_cert_path(dir.path().join("a.cert"))
        .with_user_key(owner_copy)
        .with_contact_store_path(dir.path().join("contacts.json"))
        .build()
        .await
        .unwrap();
    let devices = std::sync::Arc::new(
        crate::owner_sync::OwnerSyncStore::load(&dir.path().join("sync"))
            .await
            .unwrap(),
    );
    agent.install_owner_device_store(std::sync::Arc::clone(&devices));
    let peer = Peer::new();
    agent
        .record_authenticated_machine_binding_for_testing(peer.agent.agent_id(), peer.machine_id())
        .await;
    (dir, agent, owner, devices, peer)
}

#[tokio::test]
async fn user_trust_allowed_human_with_verified_cert_admits_dm_only() {
    let (_dir, agent, owner, devices, peer) = owned_daemon_with_sync_and_peer().await;
    let human = UserKeypair::generate().unwrap();
    announce(&agent, &peer, Some(&human)).await;

    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), false).await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );

    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Allowed {
                user_id: human.user_id().0,
                label: Some("Ben".into()),
                allowed_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();

    let allowed = admission(&agent, &peer, &peer.machine_id(), false).await;
    assert_eq!(allowed.decision, TrustDecision::Accept);
    assert_eq!(allowed.reason, Some(DmAcceptReason::AllowedHuman));
    assert_eq!(allowed.beyond_dm(), TrustDecision::Unknown);

    // Unproven machine must not ride an allowed human's cert; proven move does.
    let other_machine = MachineId([0x6a; 32]);
    assert_eq!(
        admission(&agent, &peer, &other_machine, false).await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );
    let proven_move = admission(&agent, &peer, &other_machine, true).await;
    assert_eq!(proven_move.reason, Some(DmAcceptReason::AllowedHuman));

    // Known contact keeps its own beyond_dm standing.
    agent
        .contact_store
        .write()
        .await
        .set_trust(&peer.agent.agent_id(), TrustLevel::Known);
    let known = admission(&agent, &peer, &peer.machine_id(), false).await;
    assert_eq!(known.decision, TrustDecision::Accept);
    assert_eq!(known.reason, Some(DmAcceptReason::AllowedHuman));
    assert_eq!(known.beyond_dm(), TrustDecision::AcceptWithFlag);

    // Pinned-machine mismatch beats allowed human.
    {
        let mut contacts = agent.contact_store.write().await;
        let pinned = MachineId([0x6b; 32]);
        contacts.add_machine(&peer.agent.agent_id(), MachineRecord::new(pinned, None));
        assert!(contacts.pin_machine(&peer.agent.agent_id(), &pinned));
    }
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true)
            .await
            .decision,
        TrustDecision::RejectMachineMismatch
    );

    // Per-agent block beats allowed human.
    agent
        .contact_store
        .write()
        .await
        .set_trust(&peer.agent.agent_id(), TrustLevel::Blocked);
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true)
            .await
            .decision,
        TrustDecision::RejectBlocked
    );
}

#[tokio::test]
async fn user_trust_blocked_human_beats_unknown_trusted_and_local_dm_allow() {
    let (_dir, agent, owner, devices, peer) = owned_daemon_with_sync_and_peer().await;
    let human = UserKeypair::generate().unwrap();
    announce(&agent, &peer, Some(&human)).await;

    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Blocked {
                user_id: human.user_id().0,
                label: Some("Spam".into()),
                blocked_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();

    // Unknown peer rejected as blocked (including on unproven machine).
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::RejectBlocked)
    );
    assert_eq!(
        admission(&agent, &peer, &MachineId([0x6c; 32]), false).await,
        DmAdmission::not_accepted(TrustDecision::RejectBlocked)
    );

    // Per-agent Trusted contact is still beaten by a blocked human.
    agent
        .contact_store
        .write()
        .await
        .set_trust(&peer.agent.agent_id(), TrustLevel::Trusted);
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::RejectBlocked)
    );

    // LocalDmAllow is also beaten by a blocked human.
    {
        let mut contacts = agent.contact_store.write().await;
        contacts.remove(&peer.agent.agent_id());
        contacts.allow_dm(&peer.agent.agent_id(), None).unwrap();
    }
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::RejectBlocked)
    );
}

#[tokio::test]
async fn user_trust_removed_tombstone_falls_through_to_agent_trust() {
    let (_dir, agent, owner, devices, peer) = owned_daemon_with_sync_and_peer().await;
    let human = UserKeypair::generate().unwrap();
    announce(&agent, &peer, Some(&human)).await;

    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Allowed {
                user_id: human.user_id().0,
                label: None,
                allowed_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), false)
            .await
            .reason,
        Some(DmAcceptReason::AllowedHuman)
    );

    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Removed {
                user_id: human.user_id().0,
                deleted_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();

    // Unknown peer falls through to Unknown.
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );

    // LocalDmAllow takes over when present.
    agent
        .contact_store
        .write()
        .await
        .allow_dm(&peer.agent.agent_id(), None)
        .unwrap();
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), false)
            .await
            .reason,
        Some(DmAcceptReason::LocalDmAllow)
    );

    // Trusted contact takes over when present.
    agent
        .contact_store
        .write()
        .await
        .set_trust(&peer.agent.agent_id(), TrustLevel::Trusted);
    let trusted = admission(&agent, &peer, &peer.machine_id(), false).await;
    assert_eq!(trusted.reason, Some(DmAcceptReason::Trusted));
    assert_eq!(trusted.beyond_dm(), TrustDecision::Accept);
}

#[tokio::test]
async fn user_trust_missing_or_unverified_owner_cert_does_not_bypass() {
    let (_dir, agent, owner, devices, peer) = owned_daemon_with_sync_and_peer().await;
    let human = UserKeypair::generate().unwrap();
    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Allowed {
                user_id: human.user_id().0,
                label: None,
                allowed_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();

    // 1. Missing certificate.
    announce(&agent, &peer, None).await;
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );

    // 2. Expired certificate.
    let expired = AgentCertificate::issue_with_expiry(&human, &peer.agent, Some(1)).unwrap();
    {
        let mut seen = crate::discovered_agent_fixture(0, 1, &[], Some(human.user_id()));
        seen.agent_id = peer.agent.agent_id();
        seen.machine_id = peer.machine_id();
        seen.agent_certificate = Some(expired);
        agent
            .identity_discovery_cache
            .write()
            .await
            .insert(peer.agent.agent_id(), seen);
    }
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );

    // 3. Valid cert belonging to a different agent (does not bind sender).
    let other_agent = AgentKeypair::generate().unwrap();
    let wrong_agent_cert = AgentCertificate::issue(&human, &other_agent).unwrap();
    {
        let mut seen = crate::discovered_agent_fixture(0, 1, &[], Some(human.user_id()));
        seen.agent_id = peer.agent.agent_id();
        seen.machine_id = peer.machine_id();
        seen.agent_certificate = Some(wrong_agent_cert);
        agent
            .identity_discovery_cache
            .write()
            .await
            .insert(peer.agent.agent_id(), seen);
    }
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );

    // 4. Valid cert but machine is revoked.
    announce(&agent, &peer, Some(&human)).await;
    let revocation = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Machine(peer.machine_id()),
        peer.machine.public_key(),
        peer.machine.secret_key(),
        crate::dm::now_unix_ms() / 1_000,
        None,
    )
    .unwrap();
    agent
        .revocation_set
        .write()
        .await
        .verify_and_insert(revocation, None)
        .unwrap();
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );

    // 5. Absent owner_sync preserves existing behavior.
    let (_dir2, no_sync_agent, no_sync_peer) = ownerless_daemon_and_peer().await;
    announce(&no_sync_agent, &no_sync_peer, Some(&human)).await;
    assert_eq!(
        admission(
            &no_sync_agent,
            &no_sync_peer,
            &no_sync_peer.machine_id(),
            true
        )
        .await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );
}

#[tokio::test]
async fn typed_route_does_not_see_an_allowed_human() {
    let (_dir, agent, owner, devices, peer) = owned_daemon_with_sync_and_peer().await;
    let human = UserKeypair::generate().unwrap();
    announce(&agent, &peer, Some(&human)).await;
    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Allowed {
                user_id: human.user_id().0,
                label: None,
                allowed_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();

    let id = peer.agent.agent_id();
    let admitted = admission(&agent, &peer, &peer.machine_id(), true).await;
    assert_eq!(admitted.reason, Some(DmAcceptReason::AllowedHuman));

    let (tx, mut typed) = tokio::sync::mpsc::channel(2);
    let routes = [dm_inbox::DmTypedPayloadRoute {
        prefix: b"typed\0".to_vec(),
        sender: tx,
        durable_completion: false,
        validator: None,
    }];
    let dm = crate::direct::DirectMessaging::new();
    let mut generic = dm.subscribe();
    let gate = crate::RawDirectPolicyGate {
        local_agent_id: agent.agent_id(),
        owner_trust: &agent.owner_trust,
        discovery_cache: &agent.identity_discovery_cache,
        revocation_set: &agent.revocation_set,
        dm_requests: None,
        plumbing_validator: None,
        file_continuation: None,
        evidence_busy: false,
        typed_route_decision: matches!(
            admitted.reason,
            Some(DmAcceptReason::LocalDmAllow | DmAcceptReason::AllowedHuman)
        )
        .then(|| admitted.beyond_dm()),
    };
    for data in [b"typed\0frame".to_vec(), b"hello".to_vec()] {
        crate::dispatch_raw_direct_after_gates_with_policy(
            &dm,
            None,
            &routes,
            crate::RawDirectDelivery {
                sender: id,
                machine_id: peer.machine_id(),
                digest: crate::direct::dm_payload_digest_hex(&data),
                data,
                verified: true,
                trust_decision: Some(admitted.decision),
                observed_origin: None,
            },
            Some(&gate),
        )
        .await;
    }
    assert_eq!(
        typed.try_recv().unwrap().trust_decision,
        Some(TrustDecision::Unknown)
    );
    let message = generic.try_recv().unwrap();
    assert_eq!(message.payload, b"hello");
    assert_eq!(message.trust_decision, Some(TrustDecision::Accept));
}

fn link_user_keys(
    dir: &std::path::Path,
    old: &UserKeypair,
    new: &UserKeypair,
) -> std::sync::Arc<std::sync::RwLock<crate::succession::SuccessionStore>> {
    use x0x_identity::user_key_link::{NextKeyCommitment, UserKeyLink};

    let path = dir.join(crate::succession::USER_SUCCESSION_FILE);
    let mut store = crate::succession::SuccessionStore::new();
    let commitment =
        NextKeyCommitment::issue(old, new.public_key().as_bytes(), 1, 100).expect("commitment");
    assert!(store.record_commitment(&path, commitment).expect("commit"));
    let link = UserKeyLink::issue(old, new, 2, 200).expect("link");
    assert!(store.record_link(&path, link, 1_000).expect("link"));
    std::sync::Arc::new(std::sync::RwLock::new(store))
}

#[tokio::test]
async fn user_trust_lineage_blocked_ancestor_beats_newer_allow_no_laundering() {
    let (dir, agent, owner, devices, peer) = owned_daemon_with_sync_and_peer().await;
    let old_human = UserKeypair::generate().unwrap();
    let new_human = UserKeypair::generate().unwrap();
    let succession = link_user_keys(dir.path(), &old_human, &new_human);
    agent.install_succession_store(std::sync::Arc::clone(&succession));

    announce(&agent, &peer, Some(&new_human)).await;

    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Blocked {
                user_id: old_human.user_id().0,
                label: Some("Spam".into()),
                blocked_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();
    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Allowed {
                user_id: new_human.user_id().0,
                label: Some("Rotated".into()),
                allowed_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();

    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::RejectBlocked)
    );

    agent
        .contact_store
        .write()
        .await
        .set_trust(&peer.agent.agent_id(), TrustLevel::Trusted);
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::RejectBlocked)
    );
    agent
        .contact_store
        .write()
        .await
        .remove(&peer.agent.agent_id());

    let index = devices.user_trust_index().await;
    assert!(index.is_blocked(&old_human.user_id().0));
    assert!(index.is_allowed(&new_human.user_id().0));

    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Removed {
                user_id: old_human.user_id().0,
                deleted_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();
    let after_unblock = admission(&agent, &peer, &peer.machine_id(), false).await;
    assert_eq!(after_unblock.reason, Some(DmAcceptReason::AllowedHuman));

    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Removed {
                user_id: new_human.user_id().0,
                deleted_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );
}

#[tokio::test]
async fn user_trust_lineage_allowed_carries_over_across_user_key_link() {
    use x0x_identity::user_key_link::UserKeyRevocation;

    let (dir, agent, owner, devices, peer) = owned_daemon_with_sync_and_peer().await;
    let old_human = UserKeypair::generate().unwrap();
    let new_human = UserKeypair::generate().unwrap();
    let succession = link_user_keys(dir.path(), &old_human, &new_human);
    agent.install_succession_store(std::sync::Arc::clone(&succession));

    announce(&agent, &peer, Some(&new_human)).await;

    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Allowed {
                user_id: old_human.user_id().0,
                label: Some("Ben".into()),
                allowed_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();

    let admitted = admission(&agent, &peer, &peer.machine_id(), false).await;
    assert_eq!(admitted.decision, TrustDecision::Accept);
    assert_eq!(admitted.reason, Some(DmAcceptReason::AllowedHuman));
    assert!(devices
        .user_trust_index()
        .await
        .get(&new_human.user_id().0)
        .is_none());

    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Removed {
                user_id: old_human.user_id().0,
                deleted_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );

    devices
        .mint_user_trust(
            &crate::user_trust::UserTrustState::Allowed {
                user_id: old_human.user_id().0,
                label: Some("Ben".into()),
                allowed_at_ms: 0,
            },
            &owner,
            agent.machine_id(),
        )
        .await
        .unwrap();
    let rev = UserKeyRevocation::issue_self(&new_human, 1, 500).expect("revocation");
    succession
        .write()
        .unwrap()
        .record_revocation(
            &dir.path().join(crate::succession::USER_SUCCESSION_FILE),
            rev,
            2_000,
        )
        .expect("record revocation");
    assert_eq!(
        admission(&agent, &peer, &peer.machine_id(), true).await,
        DmAdmission::not_accepted(TrustDecision::Unknown)
    );
}
