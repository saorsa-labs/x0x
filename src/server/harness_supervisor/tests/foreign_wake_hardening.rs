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
        let reg_now = not_before.max(unix_now_secs());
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
        auth_witness: Option<crate::harness_adapter::AuthorizedForeignSender>,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        self.recorded
            .execute_wake(registry, job, auth_witness, shutdown_rx)
            .await;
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

    async fn authorize_foreign_wake_for_enqueue(
        &self,
        entry: &LocalHarnessEntry,
        sender: &WakeSender,
    ) -> ForeignWakeDecision {
        self.prod
            .authorize_foreign_wake_for_enqueue(entry, sender)
            .await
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
    match rig.authorize(&entry, &trusted, None).await {
        ForeignWakeDecision::Allow {
            sender_user_id,
            auth_source,
            ..
        } => {
            assert_eq!(sender_user_id, Some(trusted.user_hex.clone()));
            assert_eq!(auth_source, ForeignWakeAuthSource::Trusted);
        }
        other => panic!("expected Allow, got {other:?}"),
    }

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
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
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
    match rig.authorize(&entry, &agent_grantee, None).await {
        ForeignWakeDecision::Allow {
            sender_user_id,
            auth_source,
            ..
        } => {
            assert_eq!(sender_user_id, Some(agent_grantee.user_hex.clone()));
            assert_eq!(
                auth_source,
                ForeignWakeAuthSource::Grant {
                    grant_ids: vec![hex::encode([0x14; 32])],
                }
            );
        }
        other => panic!("expected Allow, got {other:?}"),
    }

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
    match rig.authorize(&entry, &user_grantee, None).await {
        ForeignWakeDecision::Allow {
            sender_user_id,
            auth_source,
            ..
        } => {
            assert_eq!(sender_user_id, Some(user_grantee.user_hex.clone()));
            assert_eq!(
                auth_source,
                ForeignWakeAuthSource::Grant {
                    grant_ids: vec![hex::encode([0x15; 32])],
                }
            );
        }
        other => panic!("expected Allow, got {other:?}"),
    }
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
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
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
                sender_sub_agent_id: None,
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
                sender_sub_agent_id: None,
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
                sender_sub_agent_id: None,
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
                sender_sub_agent_id: None,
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
                sender_sub_agent_id: None,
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
                sender_sub_agent_id: None,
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
                sender_sub_agent_id: None,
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
                sender_sub_agent_id: None,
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
                sender_sub_agent_id: None,
                sender_user_id: Some(&user_b),
            }),
            t1 + 30,
        ),
        WakeAcquireOutcome::Acquired
    );
}

#[tokio::test]
async fn upgrade_preserves_existing_harnesses_json_and_rest_defaults_verified_specs_only() {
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
    assert_eq!(claude_off.max_wakes_per_hour, 40);
    assert_eq!(claude_off.max_wakes_per_day, 200);
    assert_eq!(claude_off.max_foreign_wakes_per_sender_hour, 20);
    assert_eq!(claude_off.max_foreign_wakes_per_sender_day, 100);

    let claude_on = reg.get("claude-on").unwrap();
    assert!(claude_on.allows_foreign_wake());
    assert_eq!(claude_on.max_wakes_per_hour, 40);
    assert_eq!(claude_on.max_wakes_per_day, 200);
    assert_eq!(claude_on.max_foreign_wakes_per_sender_hour, 20);
    assert_eq!(claude_on.max_foreign_wakes_per_sender_day, 100);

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

    // Omitted allow_foreign_wake/profile for bin="claude" defaults ON (text_only) + 20/h, 100/day.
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
        20
    );
    assert_eq!(
        body_claude["harness"]["max_foreign_wakes_per_sender_day"],
        100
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

    // Only claude and pi default ON; omp (opt-in) and unsupported bins default OFF.
    for (bin, allow, profile) in [
        ("pi", true, "text_only"),
        ("gemini", false, "off"),
        ("grok", false, "off"),
        ("omp", false, "off"),
        ("agy", false, "off"),
        ("codex", false, "off"),
        ("droid", false, "off"),
        ("cursor", false, "off"),
    ] {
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
        assert_eq!(b["harness"]["allow_foreign_wake"], allow, "{bin}");
        assert_eq!(b["harness"]["foreign_wake_profile"], profile, "{bin}");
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
async fn enqueue_time_per_sender_budget_precheck_prevents_queue_starvation() {
    let dir = tempfile::tempdir().unwrap();
    let history = Arc::new(x0x::history::Store::open(&dir.path().join("history.db")).unwrap());
    let inbox = Arc::new(
        crate::server::rider_inbox::RiderInboxStore::open(&dir.path().join("rider_inbox.db"))
            .unwrap(),
    );
    let local_hex = "11".repeat(32);
    let flooder_hex = "22".repeat(32);
    let fair_foreign_hex = "33".repeat(32);
    let target_sub = "44".repeat(32);
    let harnesses_path = dir.path().join(HARNESSES_FILE);

    let mut entry = test_entry("claude", &target_sub, GROUP, true);
    entry.wake_delay_secs = 0;
    entry.max_wakes_per_hour = 20;
    entry.max_wakes_per_day = 40;
    entry.max_foreign_wakes_per_sender_hour = 2;
    entry.max_foreign_wakes_per_sender_day = 10;

    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(entry).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));

    let first_started = Arc::new(tokio::sync::Notify::new());
    let first_release = Arc::new(tokio::sync::Notify::new());
    let exec = RecordedExecutor {
        first_wake_started: Some(Arc::clone(&first_started)),
        first_wake_release: Some(Arc::clone(&first_release)),
        persist_in_flight: true,
        ..Default::default()
    };
    exec.trusted_foreign_senders
        .lock()
        .unwrap()
        .insert(flooder_hex.clone());
    exec.trusted_foreign_senders
        .lock()
        .unwrap()
        .insert(fair_foreign_hex.clone());
    let exec = Arc::new(exec);

    let (wake_tx, _) = tokio::sync::broadcast::channel(32);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&history),
        rider_inbox: Arc::clone(&inbox),
        local_agent_hex: local_hex.clone(),
        registry: Arc::clone(&registry),
        wake_tx: wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: 4,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Hold the first same-owner wake while flooder bursts 10 mentions into a capacity-4 queue.
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    insert_encrypted_mention_row(
        &history,
        GROUP,
        "hold-1",
        &local_hex,
        None,
        &target_sub,
        "hold worker",
        now_ms,
        now_ms,
        Direction::Outbound,
    );
    let _ = wake_tx.send(());
    tokio::time::timeout(Duration::from_secs(3), first_started.notified())
        .await
        .unwrap();

    for i in 0..10 {
        insert_encrypted_mention_row(
            &history,
            GROUP,
            &format!("flood-{i}"),
            &flooder_hex,
            None,
            &target_sub,
            &format!("flood-{i}"),
            now_ms + 10 + i,
            now_ms + 10 + i,
            Direction::Inbound,
        );
    }
    insert_encrypted_mention_row(
        &history,
        GROUP,
        "fair-foreign",
        &fair_foreign_hex,
        None,
        &target_sub,
        "fair foreign",
        now_ms + 30,
        now_ms + 30,
        Direction::Inbound,
    );
    insert_encrypted_mention_row(
        &history,
        GROUP,
        "fair-owner",
        &local_hex,
        None,
        &target_sub,
        "fair owner",
        now_ms + 31,
        now_ms + 31,
        Direction::Outbound,
    );
    let _ = wake_tx.send(());

    // Wait until the batch is processed while worker is still held: only 2 flooder jobs + 2 fair jobs in flight.
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let snap = registry.lock().await.in_flight_snapshot();
        if snap
            .iter()
            .any(|r| r.sender_id == local_hex && r.attempts == 0)
        {
            assert!(
                snap.iter().filter(|r| r.sender_id == flooder_hex).count() <= 2,
                "flooder must never hold more than 2 in-flight slots: {snap:?}"
            );
            break;
        }
        assert!(tokio::time::Instant::now() < wait_deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Subsequent burst from already-exhausted flooder must also drop before queueing.
    for i in 10..20 {
        insert_encrypted_mention_row(
            &history,
            GROUP,
            &format!("flood-{i}"),
            &flooder_hex,
            None,
            &target_sub,
            &format!("flood-{i}"),
            now_ms + 40 + i,
            now_ms + 40 + i,
            Direction::Inbound,
        );
    }
    let _ = wake_tx.send(());
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        registry
            .lock()
            .await
            .in_flight_snapshot()
            .iter()
            .filter(|r| r.sender_id == flooder_hex)
            .count()
            <= 2
    );

    first_release.notify_one();
    wait_for_len(&exec.wakes, &exec.wake_notify, 5).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 5);
    assert_eq!(
        wakes
            .iter()
            .filter(|w| w.daemon_agent_id == flooder_hex)
            .count(),
        2
    );
    assert!(wakes.iter().any(|w| w.body == "fair foreign"));
    assert!(wakes.iter().any(|w| w.body == "fair owner"));
    assert!(exec.notices.lock().unwrap().is_empty());
    assert!(registry.lock().await.list_views()[0]
        .last_wake_error
        .is_none());
}

#[tokio::test]
async fn some_none_branch_enforces_sub_binding_revocation_and_grantee_sub_agent() {
    let rig = ForeignProdRig::new().await;
    let entry = rig.claude_entry();
    let now = unix_now_secs();

    // 1. Trusted contact with discovery-cache machine only (no authority binding => Some(None) branch):
    //    binding revocation on sender_sub must deny with refused_sender_revoked.
    let peer = rig.peer();
    let sub_kp = AgentKeypair::generate().unwrap();
    let sub_hex = hex::encode(sub_kp.agent_id().as_bytes());
    let cert = AgentCertificate::issue(&peer.user, &peer.daemon_kp).unwrap();
    let mut seen = crate::discovered_agent_fixture(0, now, &[], Some(peer.user.user_id()));
    seen.agent_id = peer.daemon_id;
    seen.machine_id = peer.machine_id;
    seen.agent_public_key = peer.daemon_kp.public_key().as_bytes().to_vec();
    seen.agent_certificate = Some(cert);
    rig.state
        .agent
        .identity_discovery_cache()
        .write()
        .await
        .insert(peer.daemon_id, seen);
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;
    assert!(matches!(
        rig.authorize(&entry, &peer, Some(&sub_hex)).await,
        ForeignWakeDecision::Allow { .. }
    ));

    let sub_cert = AgentCertificate::issue(&peer.user, &sub_kp).unwrap();
    {
        let rev_set = rig.state.agent.revocation_set();
        let mut r = rev_set.write().await;
        let rec = RevocationRecord::sign(
            RevokedSubject::AgentMachineBinding(x0x::revocation::AgentMachineBinding {
                agent: sub_kp.agent_id(),
                machine: peer.machine_id,
                move_epoch: 1,
            }),
            peer.user.public_key(),
            peer.user.secret_key(),
            now,
            Some("unbound rider compromised".to_string()),
        )
        .unwrap();
        r.verify_and_insert(rec, Some(&sub_cert)).unwrap();
    }
    assert_eq!(
        rig.authorize(&entry, &peer, Some(&sub_hex)).await,
        ForeignWakeDecision::Deny {
            reason: "refused_sender_revoked"
        }
    );

    // 2. Grant issued directly to Grantee::Agent(sender_sub) allows wake, and revoking sender_sub denies.
    let grant_peer = rig.peer();
    let grant_sub_kp = AgentKeypair::generate().unwrap();
    let grant_sub_hex = hex::encode(grant_sub_kp.agent_id().as_bytes());
    rig.announce_and_bind(&grant_peer).await;
    rig.accept_grant(
        [0x41; 32],
        Grantee::Agent(grant_sub_kp.agent_id()),
        vec![rig.claude_sub.agent_id()],
        vec![ShareCap::Dm],
        now.saturating_sub(10),
        now + 3_600,
    )
    .await;
    assert!(matches!(
        rig.authorize(&entry, &grant_peer, Some(&grant_sub_hex))
            .await,
        ForeignWakeDecision::Allow { .. }
    ));

    {
        let rev_set = rig.state.agent.revocation_set();
        let mut r = rev_set.write().await;
        let rec = RevocationRecord::sign(
            RevokedSubject::Agent(grant_sub_kp.agent_id()),
            grant_sub_kp.public_key(),
            grant_sub_kp.secret_key(),
            now,
            Some("sender sub revoked".to_string()),
        )
        .unwrap();
        r.verify_and_insert(rec, None).unwrap();
    }
    assert_eq!(
        rig.authorize(&entry, &grant_peer, Some(&grant_sub_hex))
            .await,
        ForeignWakeDecision::Deny {
            reason: "refused_sender_revoked"
        }
    );
}

#[tokio::test]
async fn revoked_target_harness_rejected_for_share_grant_issue_and_foreign_wake() {
    let rig = ForeignProdRig::new().await;
    let entry = rig.claude_entry();
    let now = unix_now_secs();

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

    let peer = rig.peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;
    assert!(rig
        .state
        .agent
        .issue_share_grant(
            Grantee::Agent(peer.daemon_id),
            vec![rig.claude_sub.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 600,
        )
        .await
        .is_ok());

    {
        let rev_set = rig.state.agent.revocation_set();
        let mut r = rev_set.write().await;
        let rec = RevocationRecord::sign(
            RevokedSubject::Agent(rig.claude_sub.agent_id()),
            rig.claude_sub.public_key(),
            rig.claude_sub.secret_key(),
            now,
            Some("revoked target harness".to_string()),
        )
        .unwrap();
        r.verify_and_insert(rec, None).unwrap();
    }

    assert!(rig
        .state
        .agent
        .issue_share_grant(
            Grantee::Agent(peer.daemon_id),
            vec![rig.claude_sub.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 600,
        )
        .await
        .is_err());

    assert_eq!(
        rig.authorize(&entry, &peer, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_target_harness_revoked"
        }
    );
}

#[tokio::test]
async fn restart_recovery_drops_revoked_foreign_sender_without_wake() {
    let rig = ForeignProdRig::new().await;
    let peer = rig.peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let entry = rig.claude_entry();
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let row = insert_encrypted_mention_row(
        &rig.history,
        GROUP,
        "revoked-rec-1",
        &peer.daemon_hex,
        None,
        &rig.claude_sub_hex,
        "queued before revoke and restart",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let harnesses_path = rig.dir.path().join("rec-revoked-harnesses.json");
    let mut reg = HarnessRegistry::load(harnesses_path.clone()).await;
    reg.upsert(entry).await.unwrap();
    reg.advance_cursor(row, unix_now_secs()).await.unwrap();
    reg.record_in_flight(
        InFlightWakeRecord {
            row_id: u64::try_from(row).unwrap(),
            harness_label: "claude".to_string(),
            sender_id: peer.daemon_hex.clone(),
            same_owner: false,
            sender_daemon_id: Some(peer.daemon_hex.clone()),
            sender_user_id: None,
            reply_channel: ReplyChannel::Group,
            attempts: 1,
            started_unix: unix_now_secs(),
        },
        unix_now_secs(),
    )
    .await
    .unwrap();

    // Revoke before restart recovery runs.
    rig.state
        .agent
        .contacts()
        .write()
        .await
        .revoke(&peer.daemon_id, "revoked before restart");

    let registry = Arc::new(Mutex::new(HarnessRegistry::load(harnesses_path).await));
    let exec = Arc::new(ProdAuthRecordedExecutor::new(Arc::clone(&rig.state)));
    let (wake_tx, _) = tokio::sync::broadcast::channel(32);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: hex::encode(rig.state.agent.agent_id().as_bytes()),
        registry: Arc::clone(&registry),
        wake_tx,
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));

    let clear_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if registry.lock().await.in_flight_snapshot().is_empty() {
            break;
        }
        assert!(tokio::time::Instant::now() < clear_deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    assert!(exec.recorded.wakes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn enqueue_time_foreign_auth_bounds_busy_evidence_stall() {
    let rig = ForeignProdRig::new().await;
    let evidence = rig.state.agent.peer_evidence();
    rig.state
        .agent
        .start_peer_evidence(
            rig.dir.path().join("evidence"),
            x0x::peer_evidence::EvidenceConfig::default(),
            Arc::new(|_| Some(true)),
        )
        .unwrap();
    assert!(evidence.wait(0).await);
    let store = evidence.store().unwrap();

    let entry = rig.claude_entry();
    let harnesses_path = rig.dir.path().join("busy-harnesses.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(entry.clone()).await.unwrap();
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
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sample_peer = rig.peer();
    let sample_sender = WakeSender {
        label: sample_peer.daemon_hex[..12].to_string(),
        reply_target: sample_peer.daemon_hex.clone(),
        same_owner: false,
        daemon_agent_id: sample_peer.daemon_hex.clone(),
        sub_agent_id: None,
    };

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let mut last_row = 0;
    for i in 0..5 {
        let peer = rig.peer();
        last_row = insert_encrypted_mention_row(
            &rig.history,
            GROUP,
            &format!("busy-{i}"),
            &peer.daemon_hex,
            None,
            &rig.claude_sub_hex,
            &format!("busy-{i}"),
            now_ms + i,
            now_ms + i,
            Direction::Inbound,
        );
    }

    let held = store.hold_state_for_testing();
    let direct_start = tokio::time::Instant::now();
    assert_eq!(
        exec.authorize_foreign_wake_for_enqueue(&entry, &sample_sender)
            .await,
        ForeignWakeDecision::Deny {
            reason: "refused_evidence_busy"
        }
    );
    assert!(
        direct_start.elapsed() < Duration::from_millis(600),
        "enqueue foreign auth must use short wait (~200ms), took {:?}",
        direct_start.elapsed()
    );

    let start = tokio::time::Instant::now();
    let _ = wake_tx.send(());
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_500);
    loop {
        if registry.lock().await.persisted_cursor() == Some(last_row) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "supervisor batch stalled past bounded concurrent enqueue wait"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(start.elapsed() < Duration::from_millis(3_500));
    drop(held);

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();
    assert!(exec.recorded.wakes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn foreign_sender_override_raises_named_sender_on_one_harness_only_and_keeps_gate() {
    let rig = ForeignProdRig::new().await;
    let now = unix_now_secs();

    let sender_a = rig.peer();
    let sender_a_same_user = rig.peer();
    // Give sender_a_same_user the same user_id as sender_a via a cert from sender_a.user.
    let cert_same_user =
        AgentCertificate::issue(&sender_a.user, &sender_a_same_user.daemon_kp).unwrap();
    rig.announce_and_bind(&sender_a).await;
    {
        let mut seen = crate::discovered_agent_fixture(0, now, &[], Some(sender_a.user.user_id()));
        seen.agent_id = sender_a_same_user.daemon_id;
        seen.machine_id = sender_a_same_user.machine_id;
        seen.agent_public_key = sender_a_same_user
            .daemon_kp
            .public_key()
            .as_bytes()
            .to_vec();
        seen.agent_certificate = Some(cert_same_user);
        rig.state
            .agent
            .identity_discovery_cache()
            .write()
            .await
            .insert(sender_a_same_user.daemon_id, seen);
        x0x::dm_inbox::record_authenticated_machine_binding(
            &rig.state.agent.authenticated_machine_bindings(),
            sender_a_same_user.daemon_id,
            sender_a_same_user.machine_id,
            now,
        )
        .await;
    }
    let sender_b = rig.peer();
    rig.announce_and_bind(&sender_b).await;
    let ungranted_with_override = rig.peer();
    rig.announce_and_bind(&ungranted_with_override).await;

    // Grant DM access to claude_sub and other_sub for sender_a, sender_a_same_user, sender_b (NOT ungranted_with_override).
    for (idx, p) in [&sender_a, &sender_a_same_user, &sender_b]
        .into_iter()
        .enumerate()
    {
        rig.accept_grant(
            [0x50 + idx as u8; 32],
            Grantee::Agent(p.daemon_id),
            vec![rig.claude_sub.agent_id(), rig.other_sub.agent_id()],
            vec![ShareCap::Dm],
            now.saturating_sub(10),
            now + 3_600,
        )
        .await;
    }

    let mut claude_entry = rig.claude_entry();
    claude_entry.max_wakes_per_hour = 46;
    claude_entry.max_wakes_per_day = 200;
    claude_entry.foreign_sender_overrides = vec![
        x0x_api::harness::ForeignSenderWakeOverride {
            sender_agent_id: sender_a.daemon_hex.clone(),
            max_wakes_per_hour: 25,
            max_wakes_per_day: 120,
        },
        x0x_api::harness::ForeignSenderWakeOverride {
            sender_agent_id: ungranted_with_override.daemon_hex.clone(),
            max_wakes_per_hour: 50,
            max_wakes_per_day: 150,
        },
        // Attempted lower override must never reduce shipped defaults (20/h, 100/day).
        x0x_api::harness::ForeignSenderWakeOverride {
            sender_agent_id: sender_b.daemon_hex.clone(),
            max_wakes_per_hour: 1,
            max_wakes_per_day: 1,
        },
    ];
    let mut other_entry = test_entry("claude-other", &rig.other_sub_hex, GROUP, true);
    other_entry.wake_delay_secs = 0;

    // Gate is still enforced even when sender has an override.
    assert_eq!(
        rig.authorize(&claude_entry, &ungranted_with_override, None)
            .await,
        ForeignWakeDecision::Deny {
            reason: "refused_untrusted_sender"
        }
    );

    let dir = tempfile::tempdir().unwrap();
    let mut reg = HarnessRegistry::load(dir.path().join(HARNESSES_FILE)).await;
    reg.upsert(claude_entry.clone()).await.unwrap();
    reg.upsert(other_entry.clone()).await.unwrap();
    let t0 = now.saturating_sub(3_000);

    // sender_a gets 25 wakes on claude_entry (override 25/120, bounded by harness cap 46/200)
    // when paced 100 s apart (> 75 s so the inclusive 4/300s burst breaker does not trip).
    for i in 0..25u64 {
        assert_eq!(
            reg.try_acquire_wake_for_sender(
                &claude_entry,
                Some(ForeignSenderBudgetKey {
                    sender_agent_id: &sender_a.daemon_hex,
                    sender_sub_agent_id: None,
                    sender_user_id: Some(&sender_a.user_hex),
                }),
                t0 + i * 100,
            ),
            WakeAcquireOutcome::Acquired
        );
        reg.release_wake(&claude_entry.label);
        // After 4 wakes in [t0, t0 + 300], a 5th wake at t0 + 300 (inclusive boundary) must trip the burst breaker despite the override.
        if i == 3 {
            assert_eq!(
                reg.try_acquire_wake_for_sender(
                    &claude_entry,
                    Some(ForeignSenderBudgetKey {
                        sender_agent_id: &sender_a.daemon_hex,
                        sender_sub_agent_id: None,
                        sender_user_id: Some(&sender_a.user_hex),
                    }),
                    t0 + 300,
                ),
                WakeAcquireOutcome::RateLimited(RateLimitExceeded {
                    scope: RateLimitScope::SenderAgent,
                    kind: RateLimitKind::Burst,
                    limit: 4,
                    retry_after_secs: 1,
                })
            );
        }
    }
    assert_eq!(
        reg.try_acquire_wake_for_sender(
            &claude_entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &sender_a.daemon_hex,
                sender_sub_agent_id: None,
                sender_user_id: Some(&sender_a.user_hex),
            }),
            t0 + 25 * 100,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderAgent,
            kind: RateLimitKind::Hourly,
            limit: 25,
            retry_after_secs: 3_600 - 25 * 100,
        })
    );

    // Another agent of the same user without an override still uses default 20/h (already exceeded by sender_a's 25 wakes).
    assert_eq!(
        reg.try_acquire_wake_for_sender(
            &claude_entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &sender_a_same_user.daemon_hex,
                sender_sub_agent_id: None,
                sender_user_id: Some(&sender_a.user_hex),
            }),
            t0 + 25 * 100 + 1,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderUser,
            kind: RateLimitKind::Hourly,
            limit: 20,
            retry_after_secs: 3_600 - (25 * 100 + 1),
        })
    );

    // sender_a on a DIFFERENT harness still gets only the default 20/h.
    for i in 0..20u64 {
        assert_eq!(
            reg.try_acquire_wake_for_sender(
                &other_entry,
                Some(ForeignSenderBudgetKey {
                    sender_agent_id: &sender_a.daemon_hex,
                    sender_sub_agent_id: None,
                    sender_user_id: Some(&sender_a.user_hex),
                }),
                t0 + i * 100,
            ),
            WakeAcquireOutcome::Acquired
        );
        reg.release_wake(&other_entry.label);
    }
    assert!(matches!(
        reg.try_acquire_wake_for_sender(
            &other_entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &sender_a.daemon_hex,
                sender_sub_agent_id: None,
                sender_user_id: Some(&sender_a.user_hex),
            }),
            t0 + 20 * 100,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderAgent,
            kind: RateLimitKind::Hourly,
            limit: 20,
            ..
        })
    ));

    // sender_b keeps shipped default 20/h (cannot be lowered to 1) and pushes harness total to 45/46.
    for i in 0..20u64 {
        assert_eq!(
            reg.try_acquire_wake_for_sender(
                &claude_entry,
                Some(ForeignSenderBudgetKey {
                    sender_agent_id: &sender_b.daemon_hex,
                    sender_sub_agent_id: None,
                    sender_user_id: Some(&sender_b.user_hex),
                }),
                t0 + i * 100,
            ),
            WakeAcquireOutcome::Acquired
        );
        reg.release_wake(&claude_entry.label);
    }
    assert!(matches!(
        reg.try_acquire_wake_for_sender(
            &claude_entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &sender_b.daemon_hex,
                sender_sub_agent_id: None,
                sender_user_id: Some(&sender_b.user_hex),
            }),
            t0 + 20 * 100,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderAgent,
            kind: RateLimitKind::Hourly,
            limit: 20,
            ..
        })
    ));

    // Per-harness cap still bounds overridden sender even if override exceeds harness cap.
    let mut capped_entry = claude_entry.clone();
    capped_entry.max_wakes_per_hour = 45;
    assert_eq!(
        reg.try_acquire_wake_for_sender(
            &capped_entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &sender_a.daemon_hex,
                sender_sub_agent_id: None,
                sender_user_id: Some(&sender_a.user_hex),
            }),
            t0 + 25 * 100 + 2,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::Harness,
            kind: RateLimitKind::Hourly,
            limit: 45,
            retry_after_secs: 3_600 - (25 * 100 + 2),
        })
    );

    // Revoking sender_a denies even with override.
    rig.state
        .agent
        .contacts()
        .write()
        .await
        .revoke(&sender_a.daemon_id, "revoked soak sender");
    assert_eq!(
        rig.authorize(&claude_entry, &sender_a, None).await,
        ForeignWakeDecision::Deny {
            reason: "refused_sender_revoked"
        }
    );
}

#[tokio::test]
async fn rest_foreign_sender_overrides_and_caps_round_trip_and_validate() {
    let rig = ForeignProdRig::new().await;
    let durable = ActorContext::Owner { durable: true };
    let sender_upper = "AB".repeat(32);

    let (status_ok, Json(body_ok)) = owner_harnesses_register(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(durable.clone()),
        Json(
            serde_json::from_value(serde_json::json!({
                "label": "claude-soak",
                "sub_agent_id": rig.claude_sub_hex,
                "group_id": GROUP,
                "bin": "claude",
                "max_wakes_per_hour": 30,
                "max_wakes_per_day": 200,
                "foreign_sender_overrides": [{
                    "sender_agent_id": sender_upper,
                    "max_wakes_per_hour": 20,
                    "max_wakes_per_day": 100
                }]
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(status_ok, StatusCode::OK);
    assert_eq!(body_ok["harness"]["max_wakes_per_hour"], 30);
    assert_eq!(body_ok["harness"]["max_wakes_per_day"], 200);
    assert_eq!(body_ok["harness"]["max_foreign_wakes_per_sender_hour"], 20);
    assert_eq!(body_ok["harness"]["max_foreign_wakes_per_sender_day"], 100);
    assert_eq!(
        body_ok["harness"]["foreign_sender_overrides"][0]["sender_agent_id"],
        "ab".repeat(32)
    );
    assert_eq!(
        body_ok["harness"]["foreign_sender_overrides"][0]["max_wakes_per_hour"],
        20
    );
    assert_eq!(
        body_ok["harness"]["foreign_sender_overrides"][0]["max_wakes_per_day"],
        100
    );

    let (status_list, Json(list_body)) = owner_harnesses_list(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(durable.clone()),
    )
    .await;
    assert_eq!(status_list, StatusCode::OK);
    let soak_view = list_body["harnesses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["label"] == "claude-soak")
        .unwrap();
    assert_eq!(
        soak_view["foreign_sender_overrides"][0]["sender_agent_id"],
        "ab".repeat(32)
    );

    for bad_overrides in [
        serde_json::json!([{"sender_agent_id": "not-hex", "max_wakes_per_hour": 5, "max_wakes_per_day": 10}]),
        serde_json::json!([{"sender_agent_id": "aa".repeat(32), "max_wakes_per_hour": 0, "max_wakes_per_day": 10}]),
        serde_json::json!([{"sender_agent_id": "aa".repeat(32), "max_wakes_per_hour": 10, "max_wakes_per_day": 5}]),
        serde_json::json!([
            {"sender_agent_id": "aa".repeat(32), "max_wakes_per_hour": 5, "max_wakes_per_day": 10},
            {"sender_agent_id": "AA".repeat(32), "max_wakes_per_hour": 6, "max_wakes_per_day": 12}
        ]),
    ] {
        let (st, _) = owner_harnesses_register(
            State(Arc::clone(&rig.state)),
            axum::extract::Extension(durable.clone()),
            Json(
                serde_json::from_value(serde_json::json!({
                    "label": "claude-bad",
                    "sub_agent_id": rig.claude_sub_hex,
                    "group_id": GROUP,
                    "bin": "claude",
                    "foreign_sender_overrides": bad_overrides
                }))
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn mention_during_executing_foreign_wake_is_accepted_and_third_refused() {
    let dir = tempfile::tempdir().unwrap();
    let history = Arc::new(x0x::history::Store::open(&dir.path().join("history.db")).unwrap());
    let inbox = Arc::new(
        crate::server::rider_inbox::RiderInboxStore::open(&dir.path().join("rider_inbox.db"))
            .unwrap(),
    );
    let local_hex = "11".repeat(32);
    let foreign_hex = "22".repeat(32);
    let foreign_user_hex = "99".repeat(32);
    let target_sub = "44".repeat(32);
    let harnesses_path = dir.path().join(HARNESSES_FILE);

    let mut entry = test_entry("claude", &target_sub, GROUP, true);
    entry.wake_delay_secs = 0;
    entry.max_wakes_per_hour = 6;
    entry.max_wakes_per_day = 40;
    entry.max_foreign_wakes_per_sender_hour = 2;
    entry.max_foreign_wakes_per_sender_day = 10;

    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(entry).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));

    let first_started = Arc::new(tokio::sync::Notify::new());
    let first_release = Arc::new(tokio::sync::Notify::new());
    let exec = RecordedExecutor {
        first_wake_started: Some(Arc::clone(&first_started)),
        first_wake_release: Some(Arc::clone(&first_release)),
        persist_in_flight: true,
        ..Default::default()
    };
    exec.trusted_foreign_senders
        .lock()
        .unwrap()
        .insert(foreign_hex.clone());
    exec.foreign_sender_users
        .lock()
        .unwrap()
        .insert(foreign_hex.clone(), foreign_user_hex);
    let exec = Arc::new(exec);

    let (wake_tx, _) = tokio::sync::broadcast::channel(32);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&history),
        rider_inbox: Arc::clone(&inbox),
        local_agent_hex: local_hex,
        registry: Arc::clone(&registry),
        wake_tx: wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: 8,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    insert_encrypted_mention_row(
        &history,
        GROUP,
        "exec-m1",
        &foreign_hex,
        None,
        &target_sub,
        "mention-1",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = wake_tx.send(());
    tokio::time::timeout(Duration::from_secs(3), first_started.notified())
        .await
        .unwrap();

    // Mention #2 arrives while foreign wake #1 is executing: must NOT be double-counted and must enqueue.
    let row2 = insert_encrypted_mention_row(
        &history,
        GROUP,
        "exec-m2",
        &foreign_hex,
        None,
        &target_sub,
        "mention-2",
        now_ms + 10,
        now_ms + 10,
        Direction::Inbound,
    );
    let row2_u64 = u64::try_from(row2).unwrap();
    let _ = wake_tx.send(());

    let wait_row2 = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let snap = registry.lock().await.in_flight_snapshot();
        if snap
            .iter()
            .any(|r| r.row_id == row2_u64 && r.sender_id == foreign_hex && r.attempts == 0)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < wait_row2,
            "mention #2 was falsely dropped while foreign wake #1 was executing: {snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Mention #3 arrives while wake #1 is still executing: must be refused at 2/h.
    let row3 = insert_encrypted_mention_row(
        &history,
        GROUP,
        "exec-m3",
        &foreign_hex,
        None,
        &target_sub,
        "mention-3",
        now_ms + 20,
        now_ms + 20,
        Direction::Inbound,
    );
    let _ = wake_tx.send(());

    let wait_row3 = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let reg = registry.lock().await;
        if reg.persisted_cursor() >= Some(row3) {
            let snap = reg.in_flight_snapshot();
            assert_eq!(
                snap.iter().filter(|r| r.sender_id == foreign_hex).count(),
                2,
                "mention #3 must be refused at 2/h: {snap:?}"
            );
            break;
        }
        assert!(tokio::time::Instant::now() < wait_row3);
        drop(reg);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    first_release.notify_one();
    wait_for_len(&exec.wakes, &exec.wake_notify, 2).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 2, "{wakes:?}");
    assert_eq!(wakes[0].body, "mention-1");
    assert_eq!(wakes[1].body, "mention-2");
}

#[tokio::test]
async fn some_some_machine_final_contact_recheck_denies_downgraded_trusted_contact() {
    let rig = ForeignProdRig::new().await;
    let entry = rig.claude_entry();
    let peer = rig.peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    // Hold discovery_cache write lock so authorize_foreign_wake_in_state passes the
    // initial Trusted contact check and blocks in try_verified_sender_owner.
    let discovery_cache = rig.state.agent.identity_discovery_cache();
    let cache_write = discovery_cache.write().await;
    let state = Arc::clone(&rig.state);
    let entry_cloned = entry.clone();
    let sender = WakeSender {
        label: peer.daemon_hex[..12].to_string(),
        reply_target: peer.daemon_hex.clone(),
        same_owner: false,
        daemon_agent_id: peer.daemon_hex.clone(),
        sub_agent_id: None,
    };
    let handle = tokio::spawn(async move {
        authorize_foreign_wake_in_state(&state, &entry_cloned, &sender, Duration::from_secs(5))
            .await
    });

    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !handle.is_finished(),
        "expected auth task to pause on discovery_cache write lock"
    );

    // Downgrade contact mid-evaluation (Known without any ShareGrant) before releasing cache lock.
    rig.set_contact(peer.daemon_id, TrustLevel::Known).await;
    drop(cache_write);

    let decision = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        decision,
        ForeignWakeDecision::Deny {
            reason: "refused_untrusted_sender"
        }
    );

    // A bound Known sender holding an active ShareGrant(ShareCap::Dm) still gets Ok(false)
    // from check_foreign_contacts_with_machine and must continue to be allowed.
    let grant_peer = rig.peer();
    rig.announce_and_bind(&grant_peer).await;
    rig.set_contact(grant_peer.daemon_id, TrustLevel::Known)
        .await;
    let now = unix_now_secs();
    rig.accept_grant(
        [0x77; 32],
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
}

#[tokio::test]
async fn rest_validates_wake_budget_caps_and_keeps_existing_saved_entries() {
    let rig = ForeignProdRig::new().await;
    let durable = ActorContext::Owner { durable: true };
    let over_ceiling = MAX_WAKE_BUDGET_CEILING + 1;

    let (st_ceiling, Json(body_ceiling)) = owner_harnesses_register(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(durable.clone()),
        Json(
            serde_json::from_value(serde_json::json!({
                "label": "claude-ceiling",
                "sub_agent_id": rig.claude_sub_hex,
                "group_id": GROUP,
                "bin": "claude",
                "max_wakes_per_hour": MAX_WAKE_BUDGET_CEILING,
                "max_wakes_per_day": MAX_WAKE_BUDGET_CEILING,
                "max_foreign_wakes_per_sender_hour": MAX_WAKE_BUDGET_CEILING,
                "max_foreign_wakes_per_sender_day": MAX_WAKE_BUDGET_CEILING,
                "foreign_sender_overrides": [{
                    "sender_agent_id": "aa".repeat(32),
                    "max_wakes_per_hour": MAX_WAKE_BUDGET_CEILING,
                    "max_wakes_per_day": MAX_WAKE_BUDGET_CEILING
                }]
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_ceiling, StatusCode::OK);
    assert_eq!(
        body_ceiling["harness"]["max_wakes_per_hour"],
        MAX_WAKE_BUDGET_CEILING
    );
    assert_eq!(
        body_ceiling["harness"]["max_foreign_wakes_per_sender_day"],
        MAX_WAKE_BUDGET_CEILING
    );

    let invalid_payloads = [
        serde_json::json!({
            "label": "bad-h0",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "max_wakes_per_hour": 0,
            "max_wakes_per_day": 40
        }),
        serde_json::json!({
            "label": "bad-d0",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "max_wakes_per_hour": 6,
            "max_wakes_per_day": 0
        }),
        serde_json::json!({
            "label": "bad-d-lt-h",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "max_wakes_per_hour": 10,
            "max_wakes_per_day": 5
        }),
        serde_json::json!({
            "label": "bad-h-ceil",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "max_wakes_per_hour": over_ceiling,
            "max_wakes_per_day": over_ceiling
        }),
        serde_json::json!({
            "label": "bad-d-ceil",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "max_wakes_per_hour": 6,
            "max_wakes_per_day": over_ceiling
        }),
        serde_json::json!({
            "label": "bad-fh0",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "max_foreign_wakes_per_sender_hour": 0,
            "max_foreign_wakes_per_sender_day": 10
        }),
        serde_json::json!({
            "label": "bad-fd0",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "max_foreign_wakes_per_sender_hour": 2,
            "max_foreign_wakes_per_sender_day": 0
        }),
        serde_json::json!({
            "label": "bad-fd-lt-fh",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "max_foreign_wakes_per_sender_hour": 10,
            "max_foreign_wakes_per_sender_day": 5
        }),
        serde_json::json!({
            "label": "bad-fh-ceil",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "max_foreign_wakes_per_sender_hour": over_ceiling,
            "max_foreign_wakes_per_sender_day": over_ceiling
        }),
        serde_json::json!({
            "label": "bad-fd-ceil",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "max_foreign_wakes_per_sender_hour": 2,
            "max_foreign_wakes_per_sender_day": over_ceiling
        }),
        serde_json::json!({
            "label": "bad-ov-h-ceil",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "foreign_sender_overrides": [{
                "sender_agent_id": "aa".repeat(32),
                "max_wakes_per_hour": over_ceiling,
                "max_wakes_per_day": over_ceiling
            }]
        }),
        serde_json::json!({
            "label": "bad-ov-d-ceil",
            "sub_agent_id": rig.claude_sub_hex,
            "group_id": GROUP,
            "bin": "claude",
            "foreign_sender_overrides": [{
                "sender_agent_id": "aa".repeat(32),
                "max_wakes_per_hour": 20,
                "max_wakes_per_day": over_ceiling
            }]
        }),
    ];
    for payload in invalid_payloads {
        let (st, _) = owner_harnesses_register(
            State(Arc::clone(&rig.state)),
            axum::extract::Extension(durable.clone()),
            Json(serde_json::from_value(payload).unwrap()),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    // Existing saved harnesses.json entries outside 1..=10000 still load intact and
    // zero caps continue to fail closed at runtime.
    let saved_dir = tempfile::tempdir().unwrap();
    let saved_path = saved_dir.path().join(HARNESSES_FILE);
    std::fs::write(
        &saved_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "harnesses": {
                "saved-zero": {
                    "label": "saved-zero",
                    "sub_agent_id": rig.claude_sub_hex,
                    "group_id": GROUP,
                    "bin": "claude",
                    "allow_foreign_wake": true,
                    "foreign_wake_profile": "text_only",
                    "max_wakes_per_hour": 0,
                    "max_wakes_per_day": 0,
                    "max_foreign_wakes_per_sender_hour": 0,
                    "max_foreign_wakes_per_sender_day": 0
                },
                "saved-high": {
                    "label": "saved-high",
                    "sub_agent_id": rig.other_sub_hex,
                    "group_id": GROUP,
                    "bin": "claude",
                    "allow_foreign_wake": true,
                    "foreign_wake_profile": "text_only",
                    "max_wakes_per_hour": 20_000,
                    "max_wakes_per_day": 30_000,
                    "max_foreign_wakes_per_sender_hour": 15_000,
                    "max_foreign_wakes_per_sender_day": 25_000
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let mut reg = HarnessRegistry::load(saved_path).await;
    let zero_entry = reg.get("saved-zero").unwrap().clone();
    assert_eq!(zero_entry.max_wakes_per_hour, 0);
    assert_eq!(zero_entry.max_foreign_wakes_per_sender_day, 0);
    let high_entry = reg.get("saved-high").unwrap().clone();
    assert_eq!(high_entry.max_wakes_per_hour, 20_000);
    assert_eq!(high_entry.max_foreign_wakes_per_sender_day, 25_000);
    assert!(matches!(
        reg.try_acquire_wake_for_sender(&zero_entry, None, unix_now_secs()),
        WakeAcquireOutcome::RateLimited(_)
    ));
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

    match rig.authorize(&claude_entry, &grantee, None).await {
        ForeignWakeDecision::Allow {
            sender_user_id,
            auth_source,
            ..
        } => {
            assert_eq!(sender_user_id, Some(grantee.user_hex.clone()));
            assert_eq!(
                auth_source,
                ForeignWakeAuthSource::Grant {
                    grant_ids: vec![hex::encode(issued[0].grant_id)],
                }
            );
        }
        other => panic!("expected Allow, got {other:?}"),
    }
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
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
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

#[test]
fn grant_dm_with_harness_flag_refuses_revoked_local_harness_with_audit_and_no_wake() {
    use tracing_subscriber::prelude::*;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let (rig, claude_entry, grantee) = rt.block_on(async {
        let rig = ForeignProdRig::new().await;
        let grantee = rig.peer();
        rig.announce_and_bind(&grantee).await;

        let jp = rig.state.agent.cert_journal_path().unwrap();
        let cert = AgentCertificate::issue(&rig.owner, &rig.claude_sub).unwrap();
        let rec = x0x::profile::IssuedCertRecord::from_cert_with_mode(
            &rig.owner.user_id(),
            &cert,
            x0x::profile::CertMode::Acp,
            Some("claude".to_string()),
        )
        .unwrap();
        x0x::profile::IssuedCertRecord::append(jp, &rec)
            .await
            .unwrap();

        let mut claude_entry = test_entry("claude", &rig.claude_sub_hex, GROUP, true);
        claude_entry.wake_delay_secs = 0;
        rig.state
            .harness_registry
            .lock()
            .await
            .upsert(claude_entry.clone())
            .await
            .unwrap();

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
        assert!(issued[0].agents.contains(&rig.claude_sub.agent_id()));
        match rig.authorize(&claude_entry, &grantee, None).await {
            ForeignWakeDecision::Allow {
                sender_user_id,
                auth_source,
                ..
            } => {
                assert_eq!(sender_user_id, Some(grantee.user_hex.clone()));
                assert_eq!(
                    auth_source,
                    ForeignWakeAuthSource::Grant {
                        grant_ids: vec![hex::encode(issued[0].grant_id)],
                    }
                );
            }
            other => panic!("expected Allow, got {other:?}"),
        }

        {
            let rev_set = rig.state.agent.revocation_set();
            let mut r = rev_set.write().await;
            let rev = RevocationRecord::sign(
                RevokedSubject::Agent(rig.claude_sub.agent_id()),
                rig.claude_sub.public_key(),
                rig.claude_sub.secret_key(),
                unix_now_secs(),
                Some("revoked local harness".to_string()),
            )
            .unwrap();
            r.verify_and_insert(rev, None).unwrap();
        }

        assert_eq!(
            rig.authorize(&claude_entry, &grantee, None).await,
            ForeignWakeDecision::Deny {
                reason: "refused_target_harness_revoked"
            }
        );

        (rig, claude_entry, grantee)
    });

    // Ensure the audit callsite is registered before `with_default` rebuilds interest.
    tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
        emit_foreign_wake_audit_event(
            "prime",
            "prime",
            ForeignWakeProfile::TextOnly,
            &[],
            "prime",
            0,
        );
    });

    let capture = AuditEventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());

    tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let harnesses_path = rig.dir.path().join("grant-dm-revoked-harness.json");
            let mut reg = HarnessRegistry::load(harnesses_path).await;
            reg.upsert(claude_entry).await.unwrap();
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
                event_tx: tokio::sync::broadcast::channel(16).0,
                manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
            }));
            tokio::time::sleep(Duration::from_millis(50)).await;

            let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
            let row_id = insert_encrypted_mention_row(
                &rig.history,
                GROUP,
                "grant-dm-revoked-claude",
                &grantee.daemon_hex,
                None,
                &rig.claude_sub_hex,
                "ping revoked claude",
                now_ms,
                now_ms,
                Direction::Inbound,
            );
            tracing::callsite::rebuild_interest_cache();
            let _ = wake_tx.send(());

            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                if registry.lock().await.persisted_cursor() >= Some(row_id) {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "supervisor did not advance cursor past mention to revoked harness"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = shutdown_tx.send(true);
            tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .unwrap()
                .unwrap();

            assert!(exec.recorded.wakes.lock().unwrap().is_empty());
            assert!(registry
                .lock()
                .await
                .wake_timestamps
                .get("claude")
                .is_none_or(Vec::is_empty));

            let events = capture.events.lock().unwrap();
            assert_eq!(events.len(), 1, "expected one audit event: {events:?}");
            assert_eq!(events[0].get("harness").map(String::as_str), Some("claude"));
            assert_eq!(
                events[0].get("sender_agent_id").map(String::as_str),
                Some(grantee.daemon_hex.as_str())
            );
            assert_eq!(
                events[0].get("profile").map(String::as_str),
                Some("text_only")
            );
            assert_eq!(
                events[0].get("outcome").map(String::as_str),
                Some("refused_target_harness_revoked")
            );
        });
    });
}

#[tokio::test]
async fn foreign_burst_breaker_refuses_fifth_wake_within_five_minutes_and_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let harnesses_path = dir.path().join(HARNESSES_FILE);
    let mut reg = HarnessRegistry::load(harnesses_path.clone()).await;

    let entry = test_entry("claude", &"aa".repeat(32), GROUP, true);
    assert_eq!(entry.max_wakes_per_hour, 40);
    assert_eq!(entry.max_wakes_per_day, 200);
    assert_eq!(entry.max_foreign_wakes_per_sender_hour, 20);
    assert_eq!(entry.max_foreign_wakes_per_sender_day, 100);
    reg.upsert(entry.clone()).await.unwrap();

    let agent_a1 = "11".repeat(32);
    let agent_a2 = "22".repeat(32);
    let user_a = "aa".repeat(32);
    let t0 = unix_now_secs().saturating_sub(1_000);

    for i in 0..4u64 {
        assert_eq!(
            reg.try_acquire_wake_for_sender(
                &entry,
                Some(ForeignSenderBudgetKey {
                    sender_agent_id: &agent_a1,
                    sender_sub_agent_id: None,
                    sender_user_id: Some(&user_a),
                }),
                t0 + i * 10,
            ),
            WakeAcquireOutcome::Acquired
        );
        reg.release_wake(&entry.label);
    }

    let fifth = reg.try_acquire_wake_for_sender(
        &entry,
        Some(ForeignSenderBudgetKey {
            sender_agent_id: &agent_a1,
            sender_sub_agent_id: None,
            sender_user_id: Some(&user_a),
        }),
        t0 + 40,
    );
    let expected_agent_burst = RateLimitExceeded {
        scope: RateLimitScope::SenderAgent,
        kind: RateLimitKind::Burst,
        limit: 4,
        retry_after_secs: 260,
    };
    assert_eq!(fifth, WakeAcquireOutcome::RateLimited(expected_agent_burst));
    assert_eq!(
        rate_limit_audit_reason(expected_agent_burst),
        "burst_limited_sender"
    );
    assert!(is_rate_limited_audit_outcome("burst_limited_sender"));
    assert_eq!(
        reg.check_foreign_sender_budget_available(
            &entry,
            ForeignSenderBudgetKey {
                sender_agent_id: &agent_a1,
                sender_sub_agent_id: None,
                sender_user_id: Some(&user_a),
            },
            0,
            0,
            t0 + 40,
        ),
        Err(expected_agent_burst)
    );

    // Distinct agent of the same user also trips the shared user burst breaker.
    let same_user_fifth = reg.try_acquire_wake_for_sender(
        &entry,
        Some(ForeignSenderBudgetKey {
            sender_agent_id: &agent_a2,
            sender_sub_agent_id: None,
            sender_user_id: Some(&user_a),
        }),
        t0 + 50,
    );
    assert_eq!(
        same_user_fifth,
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderUser,
            kind: RateLimitKind::Burst,
            limit: 4,
            retry_after_secs: 250,
        })
    );

    // Same-owner wakes are unaffected by the foreign burst breaker.
    for i in 0..10u64 {
        assert_eq!(
            reg.try_acquire_wake_for_sender(&entry, None, t0 + 60 + i),
            WakeAcquireOutcome::Acquired
        );
        reg.release_wake(&entry.label);
    }

    // Existing [auto] loop guard remains unchanged.
    assert!(is_auto_reply_body("[auto] pong"));
    assert!(is_auto_reply_body("claude [auto]: pong"));
    assert!(is_auto_reply_body("claude → @gemini [auto]: pong"));
    assert!(!is_auto_reply_body("hello\n[auto]: quoted"));

    // Persisted wake-state.json reuses existing timestamp maps with no new fields and survives reload.
    reg.persist_wake_state(t0 + 70).await.unwrap();
    let wake_state_raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join(WAKE_STATE_FILE)).unwrap()).unwrap();
    let obj = wake_state_raw.as_object().unwrap();
    assert!(obj.contains_key("foreign_sender_agent_wake_timestamps"));
    assert!(obj.contains_key("foreign_sender_user_wake_timestamps"));
    for key in obj.keys() {
        assert!(
            matches!(
                key.as_str(),
                "cursor"
                    | "wake_timestamps"
                    | "foreign_sender_agent_wake_timestamps"
                    | "foreign_sender_user_wake_timestamps"
                    | "in_flight"
                    | "pending_unverified_dm_rows"
            ),
            "unexpected WakeStateFile field: {key}"
        );
    }

    let mut reloaded = HarnessRegistry::load(harnesses_path).await;
    assert_eq!(
        reloaded.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_a1,
                sender_sub_agent_id: None,
                sender_user_id: Some(&user_a),
            }),
            t0 + 300,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderAgent,
            kind: RateLimitKind::Burst,
            limit: 4,
            retry_after_secs: 1,
        })
    );
    assert_eq!(
        reloaded.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_a1,
                sender_sub_agent_id: None,
                sender_user_id: Some(&user_a),
            }),
            t0 + 301,
        ),
        WakeAcquireOutcome::Acquired
    );
}

#[tokio::test]
async fn foreign_burst_breaker_enforced_when_sender_user_id_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let mut reg = HarnessRegistry::load(dir.path().join(HARNESSES_FILE)).await;
    let entry = test_entry("claude", &"aa".repeat(32), GROUP, true);
    reg.upsert(entry.clone()).await.unwrap();

    let agent_hex = "AB".repeat(32);
    let t0 = unix_now_secs().saturating_sub(1_000);
    let key = ForeignSenderBudgetKey {
        sender_agent_id: &agent_hex,
        sender_sub_agent_id: None,
        sender_user_id: None,
    };

    for i in 0..4u64 {
        assert_eq!(
            reg.try_acquire_wake_for_sender(&entry, Some(key), t0 + i * 20),
            WakeAcquireOutcome::Acquired
        );
        reg.release_wake(&entry.label);
    }

    let expected = RateLimitExceeded {
        scope: RateLimitScope::SenderAgent,
        kind: RateLimitKind::Burst,
        limit: 4,
        retry_after_secs: 230,
    };
    assert_eq!(rate_limit_audit_reason(expected), "burst_limited_sender");
    assert_eq!(
        reg.check_foreign_sender_budget_available(&entry, key, 0, 0, t0 + 70),
        Err(expected)
    );
    assert_eq!(
        reg.try_acquire_wake_for_sender(&entry, Some(key), t0 + 70),
        WakeAcquireOutcome::RateLimited(expected)
    );

    let expected_boundary = RateLimitExceeded {
        scope: RateLimitScope::SenderAgent,
        kind: RateLimitKind::Burst,
        limit: 4,
        retry_after_secs: 1,
    };
    assert_eq!(
        reg.check_foreign_sender_budget_available(&entry, key, 0, 0, t0 + 300),
        Err(expected_boundary)
    );
    assert_eq!(
        reg.try_acquire_wake_for_sender(&entry, Some(key), t0 + 300),
        WakeAcquireOutcome::RateLimited(expected_boundary)
    );

    assert_eq!(
        reg.check_foreign_sender_budget_available(&entry, key, 0, 0, t0 + 301),
        Ok(())
    );
    assert_eq!(
        reg.try_acquire_wake_for_sender(&entry, Some(key), t0 + 301),
        WakeAcquireOutcome::Acquired
    );
}

#[tokio::test]
async fn foreign_burst_breaker_readonly_counts_pending_in_flight_and_ignores_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let mut reg = HarnessRegistry::load(dir.path().join(HARNESSES_FILE)).await;

    let agent_a1 = "11".repeat(32);
    let agent_a2 = "22".repeat(32);
    let user_a = "aa".repeat(32);
    let mut entry = test_entry("claude", &"cc".repeat(32), GROUP, true);
    entry.max_wakes_per_hour = 100;
    entry.max_wakes_per_day = 500;
    entry.foreign_sender_overrides = vec![x0x_api::harness::ForeignSenderWakeOverride {
        sender_agent_id: agent_a1.clone(),
        max_wakes_per_hour: 50,
        max_wakes_per_day: 200,
    }];
    reg.upsert(entry.clone()).await.unwrap();

    let t0 = unix_now_secs().saturating_sub(500);
    for i in 0..2u64 {
        assert_eq!(
            reg.try_acquire_wake_for_sender(
                &entry,
                Some(ForeignSenderBudgetKey {
                    sender_agent_id: &agent_a1,
                    sender_sub_agent_id: None,
                    sender_user_id: Some(&user_a),
                }),
                t0 + i * 10,
            ),
            WakeAcquireOutcome::Acquired
        );
        reg.release_wake(&entry.label);
    }

    for row_id in [101u64, 102u64] {
        reg.record_in_flight_in_memory(InFlightWakeRecord {
            row_id,
            harness_label: entry.label.clone(),
            sender_id: agent_a1.clone(),
            same_owner: false,
            sender_daemon_id: Some(agent_a1.clone()),
            sender_user_id: Some(user_a.clone()),
            reply_channel: ReplyChannel::Dm {
                daemon: agent_a1.clone(),
                sub_agent: None,
            },
            attempts: 0,
            started_unix: t0 + 20,
        });
    }

    assert_eq!(
        reg.check_foreign_sender_budget_available(
            &entry,
            ForeignSenderBudgetKey {
                sender_agent_id: &agent_a1,
                sender_sub_agent_id: None,
                sender_user_id: Some(&user_a),
            },
            0,
            0,
            t0 + 25,
        ),
        Err(RateLimitExceeded {
            scope: RateLimitScope::SenderAgent,
            kind: RateLimitKind::Burst,
            limit: 4,
            retry_after_secs: 275,
        })
    );

    assert_eq!(
        reg.check_foreign_sender_budget_available(
            &entry,
            ForeignSenderBudgetKey {
                sender_agent_id: &agent_a2,
                sender_sub_agent_id: None,
                sender_user_id: Some(&user_a),
            },
            0,
            0,
            t0 + 25,
        ),
        Err(RateLimitExceeded {
            scope: RateLimitScope::SenderUser,
            kind: RateLimitKind::Burst,
            limit: 4,
            retry_after_secs: 275,
        })
    );
}

#[test]
fn foreign_burst_breaker_emits_audit_no_notice_and_leaves_fifth_message_unwoken() {
    use tracing_subscriber::prelude::*;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let (dir, history, inbox, local_hex, foreign_hex, target_sub, entry) = rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let history = Arc::new(x0x::history::Store::open(&dir.path().join("history.db")).unwrap());
        let inbox = Arc::new(
            crate::server::rider_inbox::RiderInboxStore::open(&dir.path().join("rider_inbox.db"))
                .unwrap(),
        );
        let local_hex = "11".repeat(32);
        let foreign_hex = "22".repeat(32);
        let target_sub = "44".repeat(32);
        let mut entry = test_entry("claude", &target_sub, GROUP, true);
        entry.wake_delay_secs = 0;
        (
            dir,
            history,
            inbox,
            local_hex,
            foreign_hex,
            target_sub,
            entry,
        )
    });

    tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
        emit_foreign_wake_audit_event(
            "prime",
            "prime",
            ForeignWakeProfile::TextOnly,
            &[],
            "prime",
            0,
        );
    });

    let capture = AuditEventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());

    tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let harnesses_path = dir.path().join(HARNESSES_FILE);
            let mut reg = HarnessRegistry::load(harnesses_path).await;
            reg.upsert(entry).await.unwrap();
            let registry = Arc::new(Mutex::new(reg));

            let exec = RecordedExecutor::default();
            exec.trusted_foreign_senders
                .lock()
                .unwrap()
                .insert(foreign_hex.clone());
            let exec = Arc::new(exec);

            let (wake_tx, _) = tokio::sync::broadcast::channel(32);
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
                history_store: Arc::clone(&history),
                rider_inbox: Arc::clone(&inbox),
                local_agent_hex: local_hex,
                registry: Arc::clone(&registry),
                wake_tx: wake_tx.clone(),
                shutdown_rx,
                executor: exec.clone(),
                queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
                busy_retry_deadline: Duration::from_secs(5),
                busy_retry_poll: Duration::from_millis(25),
                event_tx: tokio::sync::broadcast::channel(16).0,
                manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
            }));
            tokio::time::sleep(Duration::from_millis(50)).await;

            let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
            let mut last_row_id = 0i64;
            for i in 0..5i64 {
                last_row_id = insert_encrypted_mention_row(
                    &history,
                    GROUP,
                    &format!("burst-m{i}"),
                    &foreign_hex,
                    None,
                    &target_sub,
                    &format!("burst-{i}"),
                    now_ms + i,
                    now_ms + i,
                    Direction::Inbound,
                );
            }
            tracing::callsite::rebuild_interest_cache();
            let _ = wake_tx.send(());

            wait_for_len(&exec.wakes, &exec.wake_notify, 4).await;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                if registry.lock().await.persisted_cursor() >= Some(last_row_id) {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = shutdown_tx.send(true);
            tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .unwrap()
                .unwrap();

            assert_eq!(exec.wakes.lock().unwrap().len(), 4);
            assert!(
                exec.notices.lock().unwrap().is_empty(),
                "burst breaker must not send a notice to the sender"
            );
            assert_eq!(
                inbox.get_cursor(&target_sub).unwrap(),
                0,
                "fifth message must remain un-acked in inbox"
            );
            assert!(
                !inbox
                    .is_row_acked(&target_sub, u64::try_from(last_row_id).unwrap())
                    .unwrap(),
                "fifth message row must remain un-acked in inbox"
            );

            let events = capture.events.lock().unwrap();
            assert!(
                events.iter().any(|e| {
                    e.get("outcome").map(String::as_str) == Some("burst_limited_sender")
                        && e.get("sender_agent_id").map(String::as_str)
                            == Some(foreign_hex.as_str())
                }),
                "expected burst_limited_sender audit event, got {events:?}"
            );
        });
    });
}

#[tokio::test]
async fn schema_migration_v1_v2_v3_preserves_custom_values_and_gates_wake_delay_at_v2() {
    // Schema 2: deliberate wake_delay_secs=30 MUST be preserved while old default caps upgrade to 40/200 and 20/100;
    // custom and half-modified caps MUST be preserved.
    let dir_v2 = tempfile::tempdir().unwrap();
    let path_v2 = dir_v2.path().join(HARNESSES_FILE);
    let schema2_json = serde_json::json!({
        "schema_version": 2,
        "harnesses": {
            "claude-defaults": {
                "label": "claude-defaults",
                "sub_agent_id": "11".repeat(32),
                "group_id": "g1",
                "bin": "claude",
                "auto_wake": true,
                "allow_foreign_wake": true,
                "foreign_wake_profile": "text_only",
                "wake_delay_secs": 30,
                "max_wakes_per_hour": 6,
                "max_wakes_per_day": 40,
                "max_foreign_wakes_per_sender_hour": 2,
                "max_foreign_wakes_per_sender_day": 10
            },
            "claude-custom": {
                "label": "claude-custom",
                "sub_agent_id": "22".repeat(32),
                "group_id": "g1",
                "bin": "claude",
                "auto_wake": true,
                "allow_foreign_wake": true,
                "foreign_wake_profile": "text_only",
                "wake_delay_secs": 12,
                "max_wakes_per_hour": 15,
                "max_wakes_per_day": 80,
                "max_foreign_wakes_per_sender_hour": 5,
                "max_foreign_wakes_per_sender_day": 25
            },
            "claude-partial": {
                "label": "claude-partial",
                "sub_agent_id": "33".repeat(32),
                "group_id": "g1",
                "bin": "claude",
                "auto_wake": true,
                "allow_foreign_wake": true,
                "foreign_wake_profile": "text_only",
                "wake_delay_secs": 5,
                "max_wakes_per_hour": 6,
                "max_wakes_per_day": 50,
                "max_foreign_wakes_per_sender_hour": 2,
                "max_foreign_wakes_per_sender_day": 20
            }
        }
    });
    std::fs::write(&path_v2, serde_json::to_vec_pretty(&schema2_json).unwrap()).unwrap();

    let reg_v2 = HarnessRegistry::load(path_v2.clone()).await;
    let defaults = reg_v2.get("claude-defaults").unwrap();
    assert_eq!(defaults.wake_delay_secs, 30);
    assert_eq!(defaults.max_wakes_per_hour, 40);
    assert_eq!(defaults.max_wakes_per_day, 200);
    assert_eq!(defaults.max_foreign_wakes_per_sender_hour, 20);
    assert_eq!(defaults.max_foreign_wakes_per_sender_day, 100);

    let custom = reg_v2.get("claude-custom").unwrap();
    assert_eq!(custom.wake_delay_secs, 12);
    assert_eq!(custom.max_wakes_per_hour, 15);
    assert_eq!(custom.max_wakes_per_day, 80);
    assert_eq!(custom.max_foreign_wakes_per_sender_hour, 5);
    assert_eq!(custom.max_foreign_wakes_per_sender_day, 25);

    let partial = reg_v2.get("claude-partial").unwrap();
    assert_eq!(partial.max_wakes_per_hour, 6);
    assert_eq!(partial.max_wakes_per_day, 50);
    assert_eq!(partial.max_foreign_wakes_per_sender_hour, 2);
    assert_eq!(partial.max_foreign_wakes_per_sender_day, 20);

    let disk_v2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path_v2).unwrap()).unwrap();
    assert_eq!(disk_v2["schema_version"], 3);
    assert_eq!(
        disk_v2["harnesses"]["claude-defaults"]["wake_delay_secs"],
        30
    );
    assert_eq!(
        disk_v2["harnesses"]["claude-defaults"]["max_wakes_per_hour"],
        40
    );
    assert_eq!(
        disk_v2["harnesses"]["claude-defaults"]["max_wakes_per_day"],
        200
    );
    assert_eq!(
        disk_v2["harnesses"]["claude-defaults"]["max_foreign_wakes_per_sender_hour"],
        20
    );
    assert_eq!(
        disk_v2["harnesses"]["claude-defaults"]["max_foreign_wakes_per_sender_day"],
        100
    );

    // Schema 1: gets BOTH wake_delay_secs (30 -> 5) AND cap migrations (6/40 -> 40/200, 2/10 -> 20/100).
    let dir_v1 = tempfile::tempdir().unwrap();
    let path_v1 = dir_v1.path().join(HARNESSES_FILE);
    let schema1_json = serde_json::json!({
        "schema_version": 1,
        "harnesses": {
            "claude": {
                "label": "claude",
                "sub_agent_id": "44".repeat(32),
                "group_id": "g1",
                "bin": "claude",
                "auto_wake": true,
                "allow_foreign_wake": false,
                "wake_delay_secs": 30,
                "max_wakes_per_hour": 6,
                "max_wakes_per_day": 40,
                "max_foreign_wakes_per_sender_hour": 2,
                "max_foreign_wakes_per_sender_day": 10
            }
        }
    });
    std::fs::write(&path_v1, serde_json::to_vec_pretty(&schema1_json).unwrap()).unwrap();

    let reg_v1 = HarnessRegistry::load(path_v1.clone()).await;
    let c1 = reg_v1.get("claude").unwrap();
    assert_eq!(c1.wake_delay_secs, 5);
    assert_eq!(c1.max_wakes_per_hour, 40);
    assert_eq!(c1.max_wakes_per_day, 200);
    assert_eq!(c1.max_foreign_wakes_per_sender_hour, 20);
    assert_eq!(c1.max_foreign_wakes_per_sender_day, 100);
    let disk_v1: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path_v1).unwrap()).unwrap();
    assert_eq!(disk_v1["schema_version"], 3);

    // Schema 3: file holding old default numbers is left completely untouched.
    let dir_v3 = tempfile::tempdir().unwrap();
    let path_v3 = dir_v3.path().join(HARNESSES_FILE);
    let schema3_json = serde_json::json!({
        "schema_version": 3,
        "harnesses": {
            "claude": {
                "label": "claude",
                "sub_agent_id": "55".repeat(32),
                "group_id": "g1",
                "bin": "claude",
                "auto_wake": true,
                "allow_foreign_wake": true,
                "foreign_wake_profile": "text_only",
                "wake_delay_secs": 30,
                "max_wakes_per_hour": 6,
                "max_wakes_per_day": 40,
                "max_foreign_wakes_per_sender_hour": 2,
                "max_foreign_wakes_per_sender_day": 10
            }
        }
    });
    let schema3_bytes = serde_json::to_vec_pretty(&schema3_json).unwrap();
    std::fs::write(&path_v3, &schema3_bytes).unwrap();

    let reg_v3 = HarnessRegistry::load(path_v3.clone()).await;
    let c3 = reg_v3.get("claude").unwrap();
    assert_eq!(c3.wake_delay_secs, 30);
    assert_eq!(c3.max_wakes_per_hour, 6);
    assert_eq!(c3.max_wakes_per_day, 40);
    assert_eq!(c3.max_foreign_wakes_per_sender_hour, 2);
    assert_eq!(c3.max_foreign_wakes_per_sender_day, 10);
    assert_eq!(std::fs::read(&path_v3).unwrap(), schema3_bytes);

    // Future schema version (> 3): loads without error and is not overwritten.
    let dir_v4 = tempfile::tempdir().unwrap();
    let path_v4 = dir_v4.path().join(HARNESSES_FILE);
    let schema4_json = serde_json::json!({
        "schema_version": 4,
        "harnesses": {
            "claude": {
                "label": "claude",
                "sub_agent_id": "66".repeat(32),
                "group_id": "g1",
                "bin": "claude",
                "auto_wake": true,
                "allow_foreign_wake": true,
                "foreign_wake_profile": "text_only",
                "wake_delay_secs": 30,
                "max_wakes_per_hour": 6,
                "max_wakes_per_day": 40,
                "max_foreign_wakes_per_sender_hour": 2,
                "max_foreign_wakes_per_sender_day": 10
            }
        }
    });
    let schema4_bytes = serde_json::to_vec_pretty(&schema4_json).unwrap();
    std::fs::write(&path_v4, &schema4_bytes).unwrap();

    let reg_v4 = HarnessRegistry::load(path_v4.clone()).await;
    assert_eq!(reg_v4.get("claude").unwrap().max_wakes_per_hour, 6);
    assert_eq!(std::fs::read(&path_v4).unwrap(), schema4_bytes);
}

#[tokio::test]
async fn agent_override_20_200_limits_other_agent_of_same_user_at_default_20h_100d() {
    let dir = tempfile::tempdir().unwrap();
    let mut reg = HarnessRegistry::load(dir.path().join(HARNESSES_FILE)).await;

    let agent_a = "11".repeat(32);
    let agent_b = "22".repeat(32);
    let user_u = "aa".repeat(32);

    let mut entry = test_entry("claude", &"dd".repeat(32), GROUP, true);
    entry.max_wakes_per_hour = 40;
    entry.max_wakes_per_day = 250;
    entry.foreign_sender_overrides = vec![x0x_api::harness::ForeignSenderWakeOverride {
        sender_agent_id: agent_a.clone(),
        max_wakes_per_hour: 20,
        max_wakes_per_day: 200,
    }];
    reg.upsert(entry.clone()).await.unwrap();

    // 100 synthetic wakes spaced 600 s apart fit in < 24 h without tripping either 4/300 s burst or 20/h.
    let t0 = unix_now_secs().saturating_sub(70_000);
    for i in 0..100u64 {
        assert_eq!(
            reg.try_acquire_wake_for_sender(
                &entry,
                Some(ForeignSenderBudgetKey {
                    sender_agent_id: &agent_a,
                    sender_sub_agent_id: None,
                    sender_user_id: Some(&user_u),
                }),
                t0 + i * 600,
            ),
            WakeAcquireOutcome::Acquired
        );
        reg.release_wake(&entry.label);
    }

    let t100 = t0 + 100 * 600;
    // Agent B of the same user hits the default 100/day cap on the shared user counter.
    assert!(matches!(
        reg.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_b,
                sender_sub_agent_id: None,
                sender_user_id: Some(&user_u),
            }),
            t100,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderUser,
            kind: RateLimitKind::Daily,
            limit: 100,
            ..
        })
    ));

    // Agent A still succeeds on wake #101 under its 20/200 agent override.
    assert_eq!(
        reg.try_acquire_wake_for_sender(
            &entry,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_a,
                sender_sub_agent_id: None,
                sender_user_id: Some(&user_u),
            }),
            t100,
        ),
        WakeAcquireOutcome::Acquired
    );
    reg.release_wake(&entry.label);

    // Likewise at 20/hour when agent A has an hourly override > 20.
    let dir_hr = tempfile::tempdir().unwrap();
    let mut reg_hr = HarnessRegistry::load(dir_hr.path().join(HARNESSES_FILE)).await;
    let mut entry_hr = test_entry("claude", &"ee".repeat(32), GROUP, true);
    entry_hr.max_wakes_per_hour = 40;
    entry_hr.max_wakes_per_day = 250;
    entry_hr.foreign_sender_overrides = vec![x0x_api::harness::ForeignSenderWakeOverride {
        sender_agent_id: agent_a.clone(),
        max_wakes_per_hour: 25,
        max_wakes_per_day: 200,
    }];
    reg_hr.upsert(entry_hr.clone()).await.unwrap();

    let t_hr = unix_now_secs().saturating_sub(3_000);
    for i in 0..20u64 {
        assert_eq!(
            reg_hr.try_acquire_wake_for_sender(
                &entry_hr,
                Some(ForeignSenderBudgetKey {
                    sender_agent_id: &agent_a,
                    sender_sub_agent_id: None,
                    sender_user_id: Some(&user_u),
                }),
                t_hr + i * 100,
            ),
            WakeAcquireOutcome::Acquired
        );
        reg_hr.release_wake(&entry_hr.label);
    }

    assert_eq!(
        reg_hr.try_acquire_wake_for_sender(
            &entry_hr,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_b,
                sender_sub_agent_id: None,
                sender_user_id: Some(&user_u),
            }),
            t_hr + 20 * 100,
        ),
        WakeAcquireOutcome::RateLimited(RateLimitExceeded {
            scope: RateLimitScope::SenderUser,
            kind: RateLimitKind::Hourly,
            limit: 20,
            retry_after_secs: 3_600 - 20 * 100,
        })
    );

    assert_eq!(
        reg_hr.try_acquire_wake_for_sender(
            &entry_hr,
            Some(ForeignSenderBudgetKey {
                sender_agent_id: &agent_a,
                sender_sub_agent_id: None,
                sender_user_id: Some(&user_u),
            }),
            t_hr + 20 * 100,
        ),
        WakeAcquireOutcome::Acquired
    );
}
