#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use x0x::contacts::{Contact, IdentityType, MachineRecord, TrustLevel};
use x0x::identity::{
    AgentCertificate, AgentId, AgentKeypair, MachineId, MachineKeypair, UserKeypair,
};
use x0x::revocation::{
    RevocationRecord, RevocationSet, RevokedSubject, ShareGrantRevocation, REVOCATION_CARRIER_V1,
};
use x0x::share_grant::{Grantee, ShareCap, ShareGrant, ShareGrantStore};

const GROUP: &str = "g-fwh";

struct ForeignProdRig {
    dir: tempfile::TempDir,
    state: Arc<AppState>,
    owner: UserKeypair,
    grants: Arc<ShareGrantStore>,
    claude_sub: AgentKeypair,
    claude_sub_hex: String,
    other_sub: AgentKeypair,
    other_sub_hex: String,
    history: Arc<x0x::history::Store>,
    inbox: Arc<crate::server::rider_inbox::RiderInboxStore>,
}

struct ForeignPeer {
    user: UserKeypair,
    user_hex: String,
    daemon_kp: AgentKeypair,
    daemon_id: AgentId,
    daemon_hex: String,
    machine_kp: MachineKeypair,
    machine_id: MachineId,
}

impl ForeignProdRig {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let owner = UserKeypair::generate().unwrap();
        let (pub_bytes, sec_bytes) = owner.to_bytes();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(AgentKeypair::generate().unwrap())
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_user_key(UserKeypair::from_bytes(&pub_bytes, &sec_bytes).unwrap())
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .build()
                .await
                .unwrap(),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            data_dir, agent,
        )
        .await
        .unwrap();
        let grants = Arc::new(ShareGrantStore::in_memory(
            state.agent.agent_id(),
            Some(owner.user_id()),
        ));
        state
            .agent
            .owner_trust()
            .install_share_grant_store(Arc::clone(&grants));

        let claude_sub = AgentKeypair::generate().unwrap();
        let claude_sub_hex = hex::encode(claude_sub.agent_id().as_bytes());
        let other_sub = AgentKeypair::generate().unwrap();
        let other_sub_hex = hex::encode(other_sub.agent_id().as_bytes());

        let history =
            Arc::new(x0x::history::Store::open(&data_dir.join("fwh-history.db")).unwrap());
        let inbox = Arc::new(
            crate::server::rider_inbox::RiderInboxStore::open(&data_dir.join("fwh-inbox.db"))
                .unwrap(),
        );

        Self {
            dir,
            state,
            owner,
            grants,
            claude_sub,
            claude_sub_hex,
            other_sub,
            other_sub_hex,
            history,
            inbox,
        }
    }

    fn claude_entry(&self) -> LocalHarnessEntry {
        let mut entry = test_entry("claude", &self.claude_sub_hex, GROUP, true);
        entry.wake_delay_secs = 0;
        entry
    }

    fn peer(&self) -> ForeignPeer {
        let user = UserKeypair::generate().unwrap();
        let user_hex = hex::encode(user.user_id().as_bytes());
        let daemon_kp = AgentKeypair::generate().unwrap();
        let daemon_id = daemon_kp.agent_id();
        let daemon_hex = hex::encode(daemon_id.as_bytes());
        let machine_kp = MachineKeypair::generate().unwrap();
        let machine_id = machine_kp.machine_id();
        ForeignPeer {
            user,
            user_hex,
            daemon_kp,
            daemon_id,
            daemon_hex,
            machine_kp,
            machine_id,
        }
    }

    async fn announce_and_bind(&self, peer: &ForeignPeer) {
        let now = unix_now_secs();
        let cert = AgentCertificate::issue(&peer.user, &peer.daemon_kp).unwrap();
        let mut seen = crate::discovered_agent_fixture(0, now, &[], Some(peer.user.user_id()));
        seen.agent_id = peer.daemon_id;
        seen.machine_id = peer.machine_id;
        seen.agent_public_key = peer.daemon_kp.public_key().as_bytes().to_vec();
        seen.agent_certificate = Some(cert);
        self.state
            .agent
            .identity_discovery_cache()
            .write()
            .await
            .insert(peer.daemon_id, seen);
        x0x::dm_inbox::record_authenticated_machine_binding(
            &self.state.agent.authenticated_machine_bindings(),
            peer.daemon_id,
            peer.machine_id,
            now,
        )
        .await;
    }

    async fn set_contact(&self, agent_id: AgentId, trust_level: TrustLevel) {
        self.state
            .agent
            .contacts()
            .write()
            .await
            .set_trust(&agent_id, trust_level);
    }

    async fn accept_grant(
        &self,
        grant_id: [u8; 32],
        grantee: Grantee,
        agents: Vec<AgentId>,
        caps: Vec<ShareCap>,
        not_before: u64,
        expiry: u64,
    ) -> ShareGrant {
        let grant = ShareGrant::sign(
            &self.owner,
            grant_id,
            grantee,
            agents,
            caps,
            not_before,
            expiry,
        )
        .unwrap();
        let mut reg_now = unix_now_secs();
        if reg_now >= expiry {
            // Test expired grant: accept in window or insert directly into store.
            let fresh = ShareGrant::sign(
                &self.owner,
                grant_id,
                grantee,
                vec![self.claude_sub.agent_id()],
                vec![ShareCap::Dm],
                reg_now.saturating_sub(60),
                reg_now + 60,
            )
            .unwrap();
            let _ = fresh;
        }
        reg_now = not_before.max(unix_now_secs());
        if reg_now < expiry {
            self.grants.accept(grant.clone(), reg_now).await.unwrap();
        }
        grant
    }

    async fn authorize(
        &self,
        entry: &LocalHarnessEntry,
        peer: &ForeignPeer,
        sub: Option<&str>,
    ) -> ForeignWakeDecision {
        let sender = WakeSender {
            label: peer.daemon_hex[..12].to_string(),
            reply_target: sub.unwrap_or(&peer.daemon_hex).to_string(),
            same_owner: false,
            daemon_agent_id: peer.daemon_hex.clone(),
            sub_agent_id: sub.map(str::to_string),
        };
        authorize_foreign_wake_in_state(&self.state, entry, &sender, Duration::from_millis(200))
            .await
    }
}

/// Executor that delegates owner-trust and foreign authorization to the real
/// production `ProdWakeExecutor` while recording wakes in memory without
/// spawning external processes.
struct ProdAuthRecordedExecutor {
    prod: ProdWakeExecutor,
    recorded: RecordedExecutor,
}

impl ProdAuthRecordedExecutor {
    fn new(state: Arc<AppState>) -> Self {
        Self {
            prod: ProdWakeExecutor { state },
            recorded: RecordedExecutor::default(),
        }
    }
}

#[async_trait::async_trait]
impl WakeActionExecutor for ProdAuthRecordedExecutor {
    async fn execute_wake(
        &self,
        registry: &Arc<Mutex<HarnessRegistry>>,
        job: &WakeJob,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        self.recorded.execute_wake(registry, job, shutdown_rx).await;
    }

    async fn send_failure_notice(&self, notice: WakeFailureNotice) {
        self.recorded.send_failure_notice(notice).await;
    }

    async fn is_same_owner_author(&self, author_agent_hex: &str) -> bool {
        self.prod.is_same_owner_author(author_agent_hex).await
    }

    async fn authorize_foreign_wake(
        &self,
        entry: &LocalHarnessEntry,
        sender: &WakeSender,
    ) -> ForeignWakeDecision {
        self.prod.authorize_foreign_wake(entry, sender).await
    }
}

#[tokio::test]
async fn untrusted_and_known_foreign_senders_do_not_wake_while_trusted_wakes() {
    let rig = ForeignProdRig::new().await;
    let entry = rig.claude_entry();

    let stranger = rig.peer();
    rig.announce_and_bind(&stranger).await;
    assert_eq!(
        rig.authorize(&entry, &stranger, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_untrusted_sender"
        }
    );

    let known = rig.peer();
    rig.announce_and_bind(&known).await;
    rig.set_contact(known.daemon_id, TrustLevel::Known).await;
    assert_eq!(
        rig.authorize(&entry, &known, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_untrusted_sender"
        }
    );

    let trusted = rig.peer();
    rig.announce_and_bind(&trusted).await;
    rig.set_contact(trusted.daemon_id, TrustLevel::Trusted)
        .await;
    assert_eq!(
        rig.authorize(&entry, &trusted, None).await,
        ForeignWakeDecision::Allow {
            sender_user_id: Some(trusted.user_hex.clone())
        }
    );

    // End-to-end supervisor loop with ProdAuthRecordedExecutor:
    let harnesses_path = rig.dir.path().join("loop-harnesses.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(entry).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(ProdAuthRecordedExecutor::new(Arc::clone(&rig.state)));
    let (wake_tx, _) = tokio::sync::broadcast::channel(32);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: hex::encode(rig.state.agent.agent_id().as_bytes()),
        registry: Arc::clone(&registry),
        wake_tx: wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
    }));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    insert_encrypted_mention_row(
        &rig.history,
        GROUP,
        "fwh-stranger",
        &stranger.daemon_hex,
        None,
        &rig.claude_sub_hex,
        "stranger ping",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    insert_encrypted_mention_row(
        &rig.history,
        GROUP,
        "fwh-known",
        &known.daemon_hex,
        None,
        &rig.claude_sub_hex,
        "known ping",
        now_ms + 1,
        now_ms + 1,
        Direction::Inbound,
    );
    insert_encrypted_mention_row(
        &rig.history,
        GROUP,
        "fwh-trusted",
        &trusted.daemon_hex,
        None,
        &rig.claude_sub_hex,
        "trusted ping",
        now_ms + 2,
        now_ms + 2,
        Direction::Inbound,
    );
    let _ = wake_tx.send(());

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "trusted ping");
    assert!(!wakes[0].same_owner);
    assert_eq!(wakes[0].daemon_agent_id, trusted.daemon_hex);
}

#[tokio::test]
async fn share_grant_dm_scopes_per_harness_and_does_not_fan_out_from_daemon_grant() {
    let rig = ForeignProdRig::new().await;
    let entry = rig.claude_entry();
    let now = unix_now_secs();

    // Verify owner-journal-certified sub-agent IDs can be shared via issue_share_grant.
    let claude_cert = AgentCertificate::issue(&rig.owner, &rig.claude_sub).unwrap();
    let journal_record = x0x::profile::IssuedCertRecord::from_cert_with_mode(
        &rig.owner.user_id(),
        &claude_cert,
        x0x::profile::CertMode::Acp,
        Some("claude".to_string()),
    )
    .unwrap();
    x0x::profile::IssuedCertRecord::append(
        rig.state.agent.cert_journal_path().unwrap(),
        &journal_record,
    )
    .await
    .unwrap();
    let issued_via_agent = rig
        .state
        .agent
        .issue_share_grant(
            Grantee::Agent(rig.peer().daemon_id),
            vec![rig.claude_sub.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 600,
        )
        .await
        .expect("issue_share_grant must accept owner-journal-certified harness sub_agent_id");
    assert_eq!(issued_via_agent.agents, vec![rig.claude_sub.agent_id()]);

    // 1. Grant covering ONLY another harness must NOT wake claude_sub.
    let other_harness_grantee = rig.peer();
    rig.announce_and_bind(&other_harness_grantee).await;
    rig.accept_grant(
        [0x11; 32],
        Grantee::Agent(other_harness_grantee.daemon_id),
        vec![rig.other_sub.agent_id()],
        vec![ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .await;
    assert_eq!(
        rig.authorize(&entry, &other_harness_grantee, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_untrusted_sender"
        }
    );

    // 2. Grant covering ONLY the daemon AgentId must NOT fan out to claude_sub.
    let daemon_grantee = rig.peer();
    rig.announce_and_bind(&daemon_grantee).await;
    rig.accept_grant(
        [0x12; 32],
        Grantee::Agent(daemon_grantee.daemon_id),
        vec![rig.state.agent.agent_id()],
        vec![ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .await;
    assert_eq!(
        rig.authorize(&entry, &daemon_grantee, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_untrusted_sender"
        }
    );

    // 3. Grant covering claude_sub with Exec (not Dm) must NOT wake claude_sub.
    let exec_grantee = rig.peer();
    rig.announce_and_bind(&exec_grantee).await;
    rig.accept_grant(
        [0x13; 32],
        Grantee::Agent(exec_grantee.daemon_id),
        vec![rig.claude_sub.agent_id()],
        vec![ShareCap::Exec],
        now.saturating_sub(10),
        now + 3_600,
    )
    .await;
    assert_eq!(
        rig.authorize(&entry, &exec_grantee, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_untrusted_sender"
        }
    );

    // 4. Grant with ShareCap::Dm explicitly naming claude_sub (Grantee::Agent) wakes claude_sub.
    let agent_grantee = rig.peer();
    rig.announce_and_bind(&agent_grantee).await;
    rig.accept_grant(
        [0x14; 32],
        Grantee::Agent(agent_grantee.daemon_id),
        vec![rig.claude_sub.agent_id()],
        vec![ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .await;
    assert_eq!(
        rig.authorize(&entry, &agent_grantee, None).await,
        ForeignWakeDecision::Allow {
            sender_user_id: Some(agent_grantee.user_hex.clone())
        }
    );

    // 5. Grant with ShareCap::Dm explicitly naming claude_sub (Grantee::User) wakes claude_sub.
    let user_grantee = rig.peer();
    rig.announce_and_bind(&user_grantee).await;
    rig.accept_grant(
        [0x15; 32],
        Grantee::User(user_grantee.user.user_id()),
        vec![rig.claude_sub.agent_id()],
        vec![ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .await;
    assert_eq!(
        rig.authorize(&entry, &user_grantee, None).await,
        ForeignWakeDecision::Allow {
            sender_user_id: Some(user_grantee.user_hex.clone())
        }
    );
}

#[tokio::test]
async fn wake_time_revocations_and_resync_quarantine_fail_closed() {
    let rig = ForeignProdRig::new().await;
    let entry = rig.claude_entry();
    let now = unix_now_secs();

    // 1. Contact revoked.
    let revoked_contact = rig.peer();
    rig.announce_and_bind(&revoked_contact).await;
    rig.set_contact(revoked_contact.daemon_id, TrustLevel::Trusted)
        .await;
    assert!(matches!(
        rig.authorize(&entry, &revoked_contact, None).await,
        ForeignWakeDecision::Allow { .. }
    ));
    rig.state
        .agent
        .contacts()
        .write()
        .await
        .revoke(&revoked_contact.daemon_id, "compromised");
    assert_eq!(
        rig.authorize(&entry, &revoked_contact, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_sender_revoked"
        }
    );

    // 2. Blocked contact / blocked rider sub-agent.
    let blocked_sub_peer = rig.peer();
    let blocked_sub = AgentKeypair::generate().unwrap().agent_id();
    let blocked_sub_hex = hex::encode(blocked_sub.as_bytes());
    rig.announce_and_bind(&blocked_sub_peer).await;
    rig.set_contact(blocked_sub_peer.daemon_id, TrustLevel::Trusted)
        .await;
    rig.set_contact(blocked_sub, TrustLevel::Blocked).await;
    assert_eq!(
        rig.authorize(&entry, &blocked_sub_peer, Some(&blocked_sub_hex))
            .await,
        ForeignWakeDecision::Deny {
            reason: "refused_sender_blocked"
        }
    );

    // 3. Pinned contact on wrong machine.
    let pinned = rig.peer();
    rig.announce_and_bind(&pinned).await;
    rig.state.agent.contacts().write().await.add(Contact {
        agent_id: pinned.daemon_id,
        trust_level: TrustLevel::Trusted,
        label: None,
        added_at: now,
        last_seen: None,
        identity_type: IdentityType::Pinned,
        machines: vec![MachineRecord {
            machine_id: MachineId([0x77; 32]),
            label: None,
            first_seen: now,
            last_seen: now,
            pinned: true,
        }],
        dm_capabilities: None,
    });
    assert_eq!(
        rig.authorize(&entry, &pinned, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_machine_mismatch"
        }
    );

    // 4. Agent & Machine revocation in RevocationSet.
    let revoked_machine_peer = rig.peer();
    rig.announce_and_bind(&revoked_machine_peer).await;
    rig.set_contact(revoked_machine_peer.daemon_id, TrustLevel::Trusted)
        .await;
    {
        let rev_set = rig.state.agent.revocation_set();
        let mut r = rev_set.write().await;
        let rec = RevocationRecord::sign(
            RevokedSubject::Machine(revoked_machine_peer.machine_id),
            revoked_machine_peer.machine_kp.public_key(),
            revoked_machine_peer.machine_kp.secret_key(),
            now,
            Some("stolen laptop".to_string()),
        )
        .unwrap();
        r.verify_and_insert(rec, None).unwrap();
    }
    assert_eq!(
        rig.authorize(&entry, &revoked_machine_peer, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_sender_revoked"
        }
    );

    let revoked_agent_peer = rig.peer();
    rig.announce_and_bind(&revoked_agent_peer).await;
    rig.set_contact(revoked_agent_peer.daemon_id, TrustLevel::Trusted)
        .await;
    {
        let rev_set = rig.state.agent.revocation_set();
        let mut r = rev_set.write().await;
        let rec = RevocationRecord::sign(
            RevokedSubject::Agent(revoked_agent_peer.daemon_id),
            revoked_agent_peer.daemon_kp.public_key(),
            revoked_agent_peer.daemon_kp.secret_key(),
            now,
            Some("compromised agent".to_string()),
        )
        .unwrap();
        r.verify_and_insert(rec, None).unwrap();
    }
    assert_eq!(
        rig.authorize(&entry, &revoked_agent_peer, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_sender_revoked"
        }
    );

    // 5. ShareGrant revoked in RevocationSet.
    let grant_peer = rig.peer();
    rig.announce_and_bind(&grant_peer).await;
    let grant = rig
        .accept_grant(
            [0x21; 32],
            Grantee::Agent(grant_peer.daemon_id),
            vec![rig.claude_sub.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 3_600,
        )
        .await;
    assert!(matches!(
        rig.authorize(&entry, &grant_peer, None).await,
        ForeignWakeDecision::Allow { .. }
    ));
    {
        let rev_set = rig.state.agent.revocation_set();
        let mut r = rev_set.write().await;
        let rec = RevocationRecord::sign(
            RevokedSubject::ShareGrant(ShareGrantRevocation {
                grant_id: grant.grant_id,
                owner: rig.owner.user_id(),
                grant_expiry: grant.expiry,
            }),
            rig.owner.public_key(),
            rig.owner.secret_key(),
            now,
            Some("revoked grant".to_string()),
        )
        .unwrap();
        r.verify_and_insert(rec, None).unwrap();
    }
    assert_eq!(
        rig.authorize(&entry, &grant_peer, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_untrusted_sender"
        }
    );

    // 6. Expired / not-yet-valid ShareGrant does not wake.
    let expired_peer = rig.peer();
    rig.announce_and_bind(&expired_peer).await;
    let expired_grant = ShareGrant::sign(
        &rig.owner,
        [0x22; 32],
        Grantee::Agent(expired_peer.daemon_id),
        vec![rig.claude_sub.agent_id()],
        vec![ShareCap::Dm],
        now.saturating_sub(100),
        now.saturating_sub(10),
    )
    .unwrap();
    // Accept in the past window so it sits in the store, then evaluate at present time.
    rig.grants
        .accept(expired_grant, now.saturating_sub(50))
        .await
        .unwrap();
    assert_eq!(
        rig.authorize(&entry, &expired_peer, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_untrusted_sender"
        }
    );

    // 7. revocation_resync_required fails closed for both Trusted and ShareGrant.
    let live_trusted = rig.peer();
    rig.announce_and_bind(&live_trusted).await;
    rig.set_contact(live_trusted.daemon_id, TrustLevel::Trusted)
        .await;
    let live_grant = rig.peer();
    rig.announce_and_bind(&live_grant).await;
    rig.accept_grant(
        [0x23; 32],
        Grantee::Agent(live_grant.daemon_id),
        vec![rig.claude_sub.agent_id()],
        vec![ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .await;
    assert!(matches!(
        rig.authorize(&entry, &live_trusted, None).await,
        ForeignWakeDecision::Allow { .. }
    ));
    assert!(matches!(
        rig.authorize(&entry, &live_grant, None).await,
        ForeignWakeDecision::Allow { .. }
    ));

    let saved_revocations = rig.state.agent.revocation_set().read().await.clone();
    *rig.state.agent.revocation_set().write().await =
        RevocationSet::quarantined_carrier(REVOCATION_CARRIER_V1);
    assert_eq!(
        rig.authorize(&entry, &live_trusted, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_revocation_resync"
        }
    );
    assert_eq!(
        rig.authorize(&entry, &live_grant, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_revocation_resync"
        }
    );
    *rig.state.agent.revocation_set().write().await = saved_revocations;
}

#[tokio::test]
async fn wake_time_recheck_blocks_sender_revoked_during_wake_delay() {
    let rig = ForeignProdRig::new().await;
    let delayed_sender = rig.peer();
    rig.announce_and_bind(&delayed_sender).await;
    rig.set_contact(delayed_sender.daemon_id, TrustLevel::Trusted)
        .await;

    let mut entry = rig.claude_entry();
    entry.wake_delay_secs = 1;

    let harnesses_path = rig.dir.path().join("delay-revoke-harnesses.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(entry).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(ProdAuthRecordedExecutor::new(Arc::clone(&rig.state)));
    let (wake_tx, _) = tokio::sync::broadcast::channel(32);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: hex::encode(rig.state.agent.agent_id().as_bytes()),
        registry: Arc::clone(&registry),
        wake_tx: wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
    }));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let row = insert_encrypted_mention_row(
        &rig.history,
        GROUP,
        "delay-revoke-1",
        &delayed_sender.daemon_hex,
        None,
        &rig.claude_sub_hex,
        "queued before revoke",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = wake_tx.send(());

    // Wait until the job is queued in-flight during its 1s wake_delay_secs, then revoke!
    let row_u64 = u64::try_from(row).unwrap();
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if registry
            .lock()
            .await
            .in_flight_snapshot()
            .iter()
            .any(|r| r.row_id == row_u64)
        {
            break;
        }
        assert!(tokio::time::Instant::now() < wait_deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    rig.state
        .agent
        .contacts()
        .write()
        .await
        .revoke(&delayed_sender.daemon_id, "revoked mid-delay");

    // Wait past the 1s wake delay so the worker wakes up, re-checks, and drops the job.
    let clear_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if registry.lock().await.in_flight_snapshot().is_empty() {
            break;
        }
        assert!(tokio::time::Instant::now() < clear_deadline);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    assert!(
        exec.recorded.wakes.lock().unwrap().is_empty(),
        "revoked sender must not wake after wake_delay_secs"
    );
    assert!(
        registry
            .lock()
            .await
            .wake_timestamps
            .get("claude")
            .is_none_or(Vec::is_empty),
        "wake-time revocation must not consume rate-limit budget"
    );
}

#[tokio::test]
async fn per_sender_agent_and_user_budgets_isolate_exhaustion_and_persist() {
    let dir = tempfile::tempdir().unwrap();
    let harnesses_path = dir.path().join(HARNESSES_FILE);
    let mut reg = HarnessRegistry::load(harnesses_path.clone()).await;

    let mut entry = test_entry("claude", &"aa".repeat(32), GROUP, true);
    entry.wake_delay_secs = 0;
    entry.max_wakes_per_hour = 6;
    entry.max_wakes_per_day = 40;
    entry.max_foreign_wakes_per_sender_hour = 2;
    entry.max_foreign_wakes_per_sender_day = 3;
    reg.upsert(entry.clone()).await.unwrap();

    let agent_a1 = "11".repeat(32);
    let agent_a2 = "22".repeat(32);
    let agent_b = "33".repeat(32);
    let user_a = "aa".repeat(32);
    let user_b = "bb".repeat(32);

    let t0 = unix_now_secs().saturating_sub(5_000);
    // Sender agent_a1 / user_a uses 2 wakes in hour 1 -> succeeds.
    assert_eq!(
        reg.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_a1,
                sender_user_id: Some(&user_a),
            }),
            t0,
        ),
        WakeAcquireOutcome::Acquired
    );
    reg.release_wake("claude");
    assert_eq!(
        reg.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_a1,
                sender_user_id: Some(&user_a),
            }),
            t0 + 10,
        ),
        WakeAcquireOutcome::Acquired
    );
    reg.release_wake("claude");

    // 3rd attempt from agent_a1 hits per-sender agent hourly limit.
    assert_eq!(
        reg.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_a1,
                sender_user_id: Some(&user_a),
            }),
            t0 + 20,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderAgent,
            kind: RateLimitKind::Hourly,
            limit: 2,
            retry_after_secs: 3_580,
        })
    );

    // Distinct agent_a2 under the SAME user_a hits per-sender user hourly limit.
    assert_eq!(
        reg.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_a2,
                sender_user_id: Some(&user_a),
            }),
            t0 + 30,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderUser,
            kind: RateLimitKind::Hourly,
            limit: 2,
            retry_after_secs: 3_570,
        })
    );

    // Sender B (different agent & user) is NOT blocked.
    assert_eq!(
        reg.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_b,
                sender_user_id: Some(&user_b),
            }),
            t0 + 40,
        ),
        WakeAcquireOutcome::Acquired
    );
    reg.release_wake("claude");

    // Same-owner wake is NOT blocked by foreign sender A's exhaustion.
    assert_eq!(
        reg.try_acquire_wake_for_sender(&entry, None, t0 + 50),
        WakeAcquireOutcome::Acquired
    );
    reg.release_wake("claude");

    // 1+ hour later: agent_a1 gets 1 more wake (total 3/day), then hits daily cap (3/day).
    let t1 = t0 + 3_700;
    assert_eq!(
        reg.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_a1,
                sender_user_id: Some(&user_a),
            }),
            t1,
        ),
        WakeAcquireOutcome::Acquired
    );
    reg.release_wake("claude");
    assert!(matches!(
        reg.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_a1,
                sender_user_id: Some(&user_a),
            }),
            t1 + 10,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderAgent,
            kind: RateLimitKind::Daily,
            limit: 3,
            ..
        })
    ));
    // Persist and reload: agent_a1 stays daily-capped while agent_b still has remaining daily budget.
    reg.persist_wake_state(unix_now_secs()).await.unwrap();
    let mut reloaded = HarnessRegistry::load(harnesses_path).await;
    assert!(matches!(
        reloaded.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_a1,
                sender_user_id: Some(&user_a),
            }),
            t1 + 20,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderAgent,
            kind: RateLimitKind::Daily,
            limit: 3,
            ..
        })
    ));
    assert_eq!(
        reloaded.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_b,
                sender_user_id: Some(&user_b),
            }),
            t1 + 30,
        ),
        WakeAcquireOutcome::Acquired
    );
}

#[tokio::test]
async fn upgrade_preserves_existing_harnesses_json_and_rest_defaults_claude_only() {
    let dir = tempfile::tempdir().unwrap();
    let harnesses_path = dir.path().join(HARNESSES_FILE);
    let legacy_or_rc1 = serde_json::json!({
        "harnesses": {
            "claude-off": {
                "label": "claude-off",
                "sub_agent_id": "11".repeat(32),
                "group_id": "g1",
                "bin": "claude",
                "auto_wake": true,
                "allow_foreign_wake": false,
                "foreign_wake_profile": "off",
                "wake_delay_secs": 30,
                "max_wakes_per_hour": 6,
                "max_wakes_per_day": 40
            },
            "claude-on": {
                "label": "claude-on",
                "sub_agent_id": "22".repeat(32),
                "group_id": "g1",
                "bin": "claude",
                "auto_wake": true,
                "allow_foreign_wake": true,
                "foreign_wake_profile": "text_only",
                "wake_delay_secs": 30,
                "max_wakes_per_hour": 6,
                "max_wakes_per_day": 40
            },
            "gemini": {
                "label": "gemini",
                "sub_agent_id": "33".repeat(32),
                "group_id": "g1",
                "bin": "gemini",
                "auto_wake": true,
                "allow_foreign_wake": false,
                "foreign_wake_profile": "off"
            }
        }
    });
    std::fs::write(
        &harnesses_path,
        serde_json::to_vec_pretty(&legacy_or_rc1).unwrap(),
    )
    .unwrap();

    let reg = HarnessRegistry::load(harnesses_path).await;
    let claude_off = reg.get("claude-off").unwrap();
    assert!(!claude_off.allows_foreign_wake());
    assert_eq!(claude_off.max_foreign_wakes_per_sender_hour, 2);
    assert_eq!(claude_off.max_foreign_wakes_per_sender_day, 10);

    let claude_on = reg.get("claude-on").unwrap();
    assert!(claude_on.allows_foreign_wake());
    assert_eq!(claude_on.max_foreign_wakes_per_sender_hour, 2);
    assert_eq!(claude_on.max_foreign_wakes_per_sender_day, 10);

    let gemini = reg.get("gemini").unwrap();
    assert!(!gemini.allows_foreign_wake());

    // REST handler contract on /owner/harnesses:
    let rig = ForeignProdRig::new().await;
    let durable_actor = ActorContext::Owner { durable: true };
    let session_actor = ActorContext::Owner { durable: false };

    // Non-durable token rejected with 403.
    let (status_403, _) = owner_harnesses_register(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(session_actor),
        Json(
            serde_json::from_value(serde_json::json!({
                "label": "claude",
                "sub_agent_id": rig.claude_sub_hex,
                "group_id": GROUP,
                "bin": "claude"
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(status_403, StatusCode::FORBIDDEN);

    // Omitted allow_foreign_wake/profile for bin="claude" defaults ON (text_only) + 2/h, 10/day.
    let (status_claude, Json(body_claude)) = owner_harnesses_register(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(durable_actor.clone()),
        Json(
            serde_json::from_value(serde_json::json!({
                "label": "claude",
                "sub_agent_id": rig.claude_sub_hex,
                "group_id": GROUP,
                "bin": "claude"
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(status_claude, StatusCode::OK);
    assert_eq!(body_claude["harness"]["allow_foreign_wake"], true);
    assert_eq!(body_claude["harness"]["foreign_wake_profile"], "text_only");
    assert_eq!(
        body_claude["harness"]["max_foreign_wakes_per_sender_hour"],
        2
    );
    assert_eq!(
        body_claude["harness"]["max_foreign_wakes_per_sender_day"],
        10
    );

    // Explicit opt-out for claude is respected, and custom per-sender limits round-trip.
    let (status_optout, Json(body_optout)) = owner_harnesses_register(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(durable_actor.clone()),
        Json(
            serde_json::from_value(serde_json::json!({
                "label": "claude-optout",
                "sub_agent_id": rig.claude_sub_hex,
                "group_id": GROUP,
                "bin": "claude",
                "allow_foreign_wake": false,
                "max_foreign_wakes_per_sender_hour": 1,
                "max_foreign_wakes_per_sender_day": 4
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(status_optout, StatusCode::OK);
    assert_eq!(body_optout["harness"]["allow_foreign_wake"], false);
    assert_eq!(body_optout["harness"]["foreign_wake_profile"], "off");
    assert_eq!(
        body_optout["harness"]["max_foreign_wakes_per_sender_hour"],
        1
    );
    assert_eq!(
        body_optout["harness"]["max_foreign_wakes_per_sender_day"],
        4
    );

    // Non-claude bins default OFF.
    for bin in ["gemini", "agy", "grok", "codex", "cursor"] {
        let (st, Json(b)) = owner_harnesses_register(
            State(Arc::clone(&rig.state)),
            axum::extract::Extension(durable_actor.clone()),
            Json(
                serde_json::from_value(serde_json::json!({
                    "label": bin,
                    "sub_agent_id": rig.other_sub_hex,
                    "group_id": GROUP,
                    "bin": bin
                }))
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(b["harness"]["allow_foreign_wake"], false, "{bin}");
        assert_eq!(b["harness"]["foreign_wake_profile"], "off", "{bin}");
    }

    // Invalid bin rejected with 400.
    let (status_bad, _) = owner_harnesses_register(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(durable_actor.clone()),
        Json(
            serde_json::from_value(serde_json::json!({
                "label": "bad",
                "sub_agent_id": rig.other_sub_hex,
                "group_id": GROUP,
                "bin": "bash"
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(status_bad, StatusCode::BAD_REQUEST);

    // GET /owner/harnesses returns the registered entries and additive fields.
    let (status_list, Json(list_body)) = owner_harnesses_list(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(durable_actor),
    )
    .await;
    assert_eq!(status_list, StatusCode::OK);
    let harnesses = list_body["harnesses"].as_array().unwrap();
    let optout_view = harnesses
        .iter()
        .find(|h| h["label"] == "claude-optout")
        .unwrap();
    assert_eq!(optout_view["max_foreign_wakes_per_sender_hour"], 1);
    assert_eq!(optout_view["max_foreign_wakes_per_sender_day"], 4);
}

#[tokio::test]
async fn grant_dm_with_harness_flag_wakes_only_named_harness_and_errors_on_unknown_label() {
    let rig = ForeignProdRig::new().await;
    let grantee = rig.peer();
    rig.announce_and_bind(&grantee).await;

    // Certify both harness sub-agents in the owner issuance journal, as `x0x harness enrol` does.
    let jp = rig.state.agent.cert_journal_path().unwrap();
    for (label, kp) in [("claude", &rig.claude_sub), ("other", &rig.other_sub)] {
        let cert = AgentCertificate::issue(&rig.owner, kp).unwrap();
        let rec = x0x::profile::IssuedCertRecord::from_cert_with_mode(
            &rig.owner.user_id(),
            &cert,
            x0x::profile::CertMode::Acp,
            Some(label.to_string()),
        )
        .unwrap();
        x0x::profile::IssuedCertRecord::append(jp, &rec)
            .await
            .unwrap();
    }

    let mut claude_entry = test_entry("claude", &rig.claude_sub_hex, GROUP, true);
    claude_entry.wake_delay_secs = 0;
    let mut other_entry = test_entry("other", &rig.other_sub_hex, GROUP, true);
    other_entry.wake_delay_secs = 0;

    {
        let mut reg = rig.state.harness_registry.lock().await;
        reg.upsert(claude_entry.clone()).await.unwrap();
        reg.upsert(other_entry.clone()).await.unwrap();
    }

    let app = axum::Router::new()
        .route("/owner/harnesses", axum::routing::get(owner_harnesses_list))
        .route(
            "/grants",
            axum::routing::post(crate::server::routes::grants_issue),
        )
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&rig.state),
            crate::server::auth::auth_middleware,
        ))
        .with_state(Arc::clone(&rig.state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let client = crate::cli::DaemonClient::new_in(
        None,
        Some(&url),
        Some("test-token"),
        rig.dir.path(),
        crate::cli::OutputFormat::Text,
    )
    .unwrap();

    // Unknown harness label must error clearly and issue no grant.
    let err = crate::cli::commands::grant::dm(
        &client,
        Some(&grantee.user_hex),
        None,
        None,
        &[],
        &["unknown-label".to_string()],
        false,
        true,
    )
    .await
    .expect_err("unknown harness label must fail");
    assert!(err.to_string().contains("unknown-label"), "{err}");
    assert!(
        rig.grants
            .grants(x0x::share_grant::GrantRole::Issued)
            .is_empty(),
        "unknown harness label must not issue a grant"
    );

    // Grant DM access naming only `--harness claude`.
    crate::cli::commands::grant::dm(
        &client,
        Some(&grantee.user_hex),
        None,
        None,
        &[],
        &["claude".to_string()],
        false,
        true,
    )
    .await
    .expect("grant dm --harness claude succeeds");

    server.abort();

    let issued = rig.grants.grants(x0x::share_grant::GrantRole::Issued);
    assert_eq!(issued.len(), 1);
    assert!(issued[0].agents.contains(&rig.state.agent.agent_id()));
    assert!(issued[0].agents.contains(&rig.claude_sub.agent_id()));
    assert!(!issued[0].agents.contains(&rig.other_sub.agent_id()));

    assert_eq!(
        rig.authorize(&claude_entry, &grantee, None).await,
        ForeignWakeDecision::Allow {
            sender_user_id: Some(grantee.user_hex.clone())
        }
    );
    assert_eq!(
        rig.authorize(&other_entry, &grantee, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_untrusted_sender"
        }
    );

    // Drive the production supervisor loop with mentions to BOTH harnesses.
    let harnesses_path = rig.dir.path().join("grant-dm-harness-wake.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(claude_entry).await.unwrap();
    reg.upsert(other_entry).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(ProdAuthRecordedExecutor::new(Arc::clone(&rig.state)));
    let (wake_tx, _) = tokio::sync::broadcast::channel(32);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: hex::encode(rig.state.agent.agent_id().as_bytes()),
        registry: Arc::clone(&registry),
        wake_tx: wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
    }));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    insert_encrypted_mention_row(
        &rig.history,
        GROUP,
        "grant-dm-other",
        &grantee.daemon_hex,
        None,
        &rig.other_sub_hex,
        "ping other",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    insert_encrypted_mention_row(
        &rig.history,
        GROUP,
        "grant-dm-claude",
        &grantee.daemon_hex,
        None,
        &rig.claude_sub_hex,
        "ping claude",
        now_ms + 1,
        now_ms + 1,
        Direction::Inbound,
    );
    let _ = wake_tx.send(());

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1, "{wakes:?}");
    assert!(!wakes[0].same_owner);
    assert_eq!(wakes[0].body, "ping claude");
    assert_eq!(wakes[0].daemon_agent_id, grantee.daemon_hex);
    {
        let reg_guard = registry.lock().await;
        assert_eq!(
            reg_guard.wake_timestamps.get("claude").map(Vec::len),
            Some(1)
        );
        assert!(reg_guard
            .wake_timestamps
            .get("other")
            .is_none_or(Vec::is_empty));
    }
}
