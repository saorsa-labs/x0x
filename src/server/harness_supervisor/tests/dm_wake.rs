#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
use x0x::contacts::TrustLevel;
use x0x::identity::{
    AgentCertificate, AgentId, AgentKeypair, MachineId, MachineKeypair, UserKeypair,
};
use x0x::share_grant::{Grantee, ShareCap, ShareGrant, ShareGrantStore};

const DM_TEST_GROUP: &str = "g-dm-wake";

struct DmPeer {
    user: UserKeypair,
    user_hex: String,
    daemon_kp: AgentKeypair,
    daemon_id: AgentId,
    daemon_hex: String,
    machine_id: MachineId,
    machine_hex: String,
}

struct DmWakeRig {
    dir: tempfile::TempDir,
    state: Arc<AppState>,
    devices: Arc<x0x::owner_sync::OwnerSyncStore>,
    owner: UserKeypair,
    grants: Arc<ShareGrantStore>,
    claude_sub: AgentKeypair,
    claude_sub_hex: String,
    grok_sub_hex: String,
    history: Arc<x0x::history::Store>,
    inbox: Arc<crate::server::rider_inbox::RiderInboxStore>,
}

impl DmWakeRig {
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
                .with_history(x0x::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(data_dir.join("history.db")),
                    ..x0x::history::HistoryConfig::default()
                })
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
        let devices = Arc::new(
            x0x::owner_sync::OwnerSyncStore::load(&data_dir.join("devices"))
                .await
                .unwrap(),
        );
        state.agent.install_owner_device_store(Arc::clone(&devices));

        let claude_sub = AgentKeypair::generate().unwrap();
        let claude_sub_hex = hex::encode(claude_sub.agent_id().as_bytes());
        let grok_sub = AgentKeypair::generate().unwrap();
        let grok_sub_hex = hex::encode(grok_sub.agent_id().as_bytes());

        let history = Arc::clone(state.agent.history().unwrap().store());
        let inbox = Arc::clone(&state.rider_inbox);

        Self {
            dir,
            state,
            devices,
            owner,
            grants,
            claude_sub,
            claude_sub_hex,
            grok_sub_hex,
            history,
            inbox,
        }
    }

    fn local_hex(&self) -> String {
        hex::encode(self.state.agent.agent_id().as_bytes())
    }

    fn claude_entry(&self) -> LocalHarnessEntry {
        let mut entry = test_entry("claude", &self.claude_sub_hex, DM_TEST_GROUP, true);
        entry.wake_delay_secs = 0;
        entry
    }

    fn grok_entry(&self) -> LocalHarnessEntry {
        let mut entry = test_entry("grok", &self.grok_sub_hex, DM_TEST_GROUP, false);
        entry.bin = "grok".to_string();
        entry.wake_delay_secs = 0;
        entry
    }

    fn foreign_peer(&self) -> DmPeer {
        let user = UserKeypair::generate().unwrap();
        let user_hex = hex::encode(user.user_id().as_bytes());
        let daemon_kp = AgentKeypair::generate().unwrap();
        let daemon_id = daemon_kp.agent_id();
        let daemon_hex = hex::encode(daemon_id.as_bytes());
        let machine_kp = MachineKeypair::generate().unwrap();
        let machine_id = machine_kp.machine_id();
        let machine_hex = hex::encode(machine_id.as_bytes());
        DmPeer {
            user,
            user_hex,
            daemon_kp,
            daemon_id,
            daemon_hex,
            machine_id,
            machine_hex,
        }
    }

    fn same_owner_peer(&self) -> DmPeer {
        let (pub_bytes, sec_bytes) = self.owner.to_bytes();
        let user = UserKeypair::from_bytes(&pub_bytes, &sec_bytes).unwrap();
        let user_hex = hex::encode(user.user_id().as_bytes());
        let daemon_kp = AgentKeypair::generate().unwrap();
        let daemon_id = daemon_kp.agent_id();
        let daemon_hex = hex::encode(daemon_id.as_bytes());
        let machine_kp = MachineKeypair::generate().unwrap();
        let machine_id = machine_kp.machine_id();
        let machine_hex = hex::encode(machine_id.as_bytes());
        DmPeer {
            user,
            user_hex,
            daemon_kp,
            daemon_id,
            daemon_hex,
            machine_id,
            machine_hex,
        }
    }

    async fn enroll_machine(&self, machine_id: MachineId) {
        self.devices
            .enroll(
                x0x::owner_sync::OwnerEnrollment::sign(
                    machine_id,
                    &self.owner,
                    unix_now_secs().saturating_mul(1_000),
                    None,
                )
                .unwrap(),
            )
            .await
            .unwrap();
    }

    async fn announce_and_bind(&self, peer: &DmPeer) -> AgentCertificate {
        let now = unix_now_secs();
        let cert = AgentCertificate::issue(&peer.user, &peer.daemon_kp).unwrap();
        let mut seen = crate::discovered_agent_fixture(0, now, &[], Some(peer.user.user_id()));
        seen.agent_id = peer.daemon_id;
        seen.machine_id = peer.machine_id;
        seen.agent_public_key = peer.daemon_kp.public_key().as_bytes().to_vec();
        seen.agent_certificate = Some(cert.clone());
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
        cert
    }

    async fn set_contact(&self, agent_id: AgentId, trust: TrustLevel) {
        self.state
            .agent
            .contacts()
            .write()
            .await
            .set_trust(&agent_id, trust);
    }

    async fn accept_grant(
        &self,
        grant_id: [u8; 32],
        grantee: Grantee,
        agents: Vec<AgentId>,
        caps: Vec<ShareCap>,
    ) -> ShareGrant {
        let now = unix_now_secs();
        let grant = ShareGrant::sign(
            &self.owner,
            grant_id,
            grantee,
            agents,
            caps,
            now.saturating_sub(10),
            now + 3_600,
        )
        .unwrap();
        self.grants.accept(grant.clone(), now).await.unwrap();
        grant
    }
}

fn signed_rider_dm_payload(
    certifier: &UserKeypair,
    sender_daemon_hex: &str,
    sender_sub: &AgentKeypair,
    target_sub_hex: &str,
    body: &str,
) -> Vec<u8> {
    let now = unix_now_secs();
    let cert = AgentCertificate::issue(certifier, sender_sub).unwrap();
    let scope = format!("dm:{}", target_sub_hex.to_ascii_lowercase());
    let (payload_b64, signature) = x0x::groups::sign_rider_delegation_v2(
        sender_sub,
        sender_daemon_hex,
        &[],
        &["inbox:read".to_string(), "dm:send".to_string()],
        1,
        0,
        0,
        now + 3_600,
    )
    .unwrap();
    let env = crate::server::routes::rider::RiderDmEnvelope {
        version: 1,
        content_type: crate::server::routes::rider::RIDER_DM_CONTENT_TYPE.to_string(),
        target_sub_agent_id: target_sub_hex.to_string(),
        body: body.to_string(),
        rider_provenance: x0x::groups::RiderProvenance {
            sub_agent_id: hex::encode(sender_sub.agent_id().as_bytes()),
            rider_token_id: 7,
            rider_token_hash: "cc".repeat(32),
            scope,
            delegation: x0x::groups::RiderDelegation {
                cert_b64: BASE64.encode(cert.to_storage_bytes().unwrap()),
                payload_b64,
                signature,
            },
        },
        sent_at_ms: None,
    };
    serde_json::to_vec(&env).unwrap()
}

fn signed_owner_rider_dm_payload(
    owner: &UserKeypair,
    sender_daemon_kp: &AgentKeypair,
    target_sub_hex: &str,
    body: &str,
) -> Vec<u8> {
    let cert = AgentCertificate::issue(owner, sender_daemon_kp).unwrap();
    let env = x0x::dm::OwnerRiderDmEnvelope {
        v: x0x::dm::OWNER_RIDER_DM_VERSION,
        target_sub_agent_id: target_sub_hex.to_string(),
        body_b64: Some(BASE64.encode(body.as_bytes())),
        body: None,
        owner_provenance: x0x::dm::OwnerRiderDmProvenance {
            cert_b64: BASE64.encode(cert.to_storage_bytes().unwrap()),
            owner_user_id: hex::encode(owner.user_id().as_bytes()),
            daemon_agent_id: hex::encode(sender_daemon_kp.agent_id().as_bytes()),
        },
        sent_at_ms: None,
    };
    x0x::dm::encode_owner_rider_dm_envelope(&env).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn insert_dm_history_row_with_logical_request(
    store: &x0x::history::Store,
    peer_daemon_hex: &str,
    author_hex: &str,
    author_machine_hex: &str,
    content_type: &str,
    payload: Vec<u8>,
    signed_artifact: Vec<u8>,
    request_id: [u8; 16],
    sent_at_ms: i64,
    seen_at_ms: i64,
    direction: Direction,
) -> (i64, String) {
    let mut rec = test_history_record(
        Scope::Dm(peer_daemon_hex.to_string()),
        direction,
        Provenance::VerifiedEnvelope,
        Some(author_hex.to_string()),
        None,
        None,
        payload,
    );
    rec.author_machine = Some(author_machine_hex.to_string());
    rec.signed_artifact = Some(signed_artifact);
    rec.msg_id = HistoryRecord::compute_msg_id(rec.signed_artifact.as_deref(), &rec.payload);
    rec.content_type = content_type.to_string();
    rec.sent_at_ms = sent_at_ms;
    rec.seen_at_ms = seen_at_ms;
    rec.ingress_sender_agent = Some(author_hex.to_string());
    rec.logical_request_id = Some(request_id);
    store.insert(&rec).unwrap();
    let row_id = store
        .query(&HistoryQuery {
            scope: Some(Scope::Dm(peer_daemon_hex.to_string())),
            limit: 10,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .find(|r| r.record.msg_id == rec.msg_id)
        .unwrap()
        .id;
    (row_id, hex::encode(rec.msg_id))
}

#[allow(clippy::too_many_arguments)]
fn insert_dm_history_row(
    store: &x0x::history::Store,
    _msg_tag: &str,
    peer_daemon_hex: &str,
    author_hex: &str,
    author_machine_hex: &str,
    content_type: &str,
    payload: Vec<u8>,
    sent_at_ms: i64,
    seen_at_ms: i64,
    direction: Direction,
) -> i64 {
    let mut rec = test_history_record(
        Scope::Dm(peer_daemon_hex.to_string()),
        direction,
        Provenance::VerifiedEnvelope,
        Some(author_hex.to_string()),
        None,
        None,
        payload,
    );
    rec.author_machine = Some(author_machine_hex.to_string());
    rec.msg_id = HistoryRecord::compute_msg_id(None, &rec.payload);
    rec.content_type = content_type.to_string();
    rec.sent_at_ms = sent_at_ms;
    rec.seen_at_ms = seen_at_ms;
    store.insert(&rec).unwrap();
    store
        .query(&HistoryQuery {
            scope: Some(Scope::Dm(peer_daemon_hex.to_string())),
            limit: 1,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .find(|r| r.record.msg_id == rec.msg_id)
        .unwrap()
        .id
}

struct DmProdRecordedExecutor {
    prod: ProdWakeExecutor,
    recorded: RecordedExecutor,
    jobs: Arc<std::sync::Mutex<Vec<WakeJob>>>,
}

impl DmProdRecordedExecutor {
    fn new(state: Arc<AppState>) -> Self {
        Self {
            prod: ProdWakeExecutor { state },
            recorded: RecordedExecutor::default(),
            jobs: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }
}

#[async_trait::async_trait]
impl WakeActionExecutor for DmProdRecordedExecutor {
    async fn execute_wake(
        &self,
        registry: &Arc<Mutex<HarnessRegistry>>,
        job: &WakeJob,
        auth_witness: Option<crate::harness_adapter::AuthorizedForeignSender>,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        self.jobs.lock().unwrap().push(job.clone());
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

    async fn verify_dm_wake_row(
        &self,
        row: &StoredRecord,
        target_sub_agent_id: &str,
    ) -> DmWakeCandidateOutcome {
        self.prod.verify_dm_wake_row(row, target_sub_agent_id).await
    }

    fn subscribe_verified_certificates(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<x0x::VerifiedCertificate>> {
        self.prod.subscribe_verified_certificates()
    }
}

fn prime_audit_callsite() {
    tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
        emit_foreign_wake_audit_event_with_meta(
            ForeignWakeAuditMeta {
                harness_label: "prime",
                bin: "claude",
                adapter: "claude",
                sender_agent_id: "prime",
                profile: ForeignWakeProfile::TextOnly,
                tools_off_flags: &[],
                channel: "dm",
                auth_source: &ForeignWakeAuthSource::Trusted,
            },
            "prime",
            0,
        );
    });
}

async fn wait_for_cursor(registry: &Arc<Mutex<HarnessRegistry>>, min_id: i64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if registry.lock().await.persisted_cursor() >= Some(min_id) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "supervisor did not advance cursor to {min_id}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

#[test]
fn cross_owner_dm_wake_via_trusted_contact_sets_dm_reply_and_audits() {
    use tracing_subscriber::prelude::*;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    prime_audit_callsite();

    let capture = AuditEventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());

    let (rig, peer, sender_sub_hex, exec, registry, wake_tx, shutdown_tx, handle) =
        rt.block_on(async {
            let rig = DmWakeRig::new().await;
            let peer = rig.foreign_peer();
            rig.announce_and_bind(&peer).await;
            rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

            let harnesses_path = rig.dir.path().join("trusted-dm.json");
            let mut reg = HarnessRegistry::load(harnesses_path).await;
            reg.upsert(rig.claude_entry()).await.unwrap();
            let registry = Arc::new(Mutex::new(reg));
            let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
            let wake_tx = rig.state.rider_wake_tx.clone();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

            let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
                history_store: Arc::clone(&rig.history),
                rider_inbox: Arc::clone(&rig.inbox),
                local_agent_hex: rig.local_hex(),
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
            tokio::time::sleep(Duration::from_millis(40)).await;

            let sender_sub = AgentKeypair::generate().unwrap();
            let sender_sub_hex = hex::encode(sender_sub.agent_id().as_bytes());
            let payload = signed_rider_dm_payload(
                &peer.user,
                &peer.daemon_hex,
                &sender_sub,
                &rig.claude_sub_hex,
                "hello claude over DM",
            );
            let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
            let row_id = insert_dm_history_row(
                &rig.history,
                "trusted-dm-1",
                &peer.daemon_hex,
                &peer.daemon_hex,
                &peer.machine_hex,
                crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
                payload,
                now_ms,
                now_ms,
                Direction::Inbound,
            );
            let _ = wake_tx.send(());
            wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
            wait_for_cursor(&registry, row_id).await;
            (
                rig,
                peer,
                sender_sub_hex,
                exec,
                registry,
                wake_tx,
                shutdown_tx,
                handle,
            )
        });

    let _ = wake_tx;
    let _ = rig;
    let _ = registry;
    rt.block_on(async {
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap();
    });

    let jobs = exec.jobs.lock().unwrap().clone();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].body, "hello claude over DM");
    assert!(!jobs[0].sender.same_owner);
    assert_eq!(
        jobs[0].reply_channel,
        ReplyChannel::Dm {
            daemon: peer.daemon_hex.clone(),
            sub_agent: Some(sender_sub_hex),
        }
    );
    assert_eq!(jobs[0].foreign_auth_source, ForeignWakeAuthSource::Trusted);

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        emit_foreign_wake_audit_event_with_meta(
            ForeignWakeAuditMeta {
                harness_label: "claude",
                bin: "claude",
                adapter: "claude",
                sender_agent_id: &peer.daemon_hex,
                profile: ForeignWakeProfile::TextOnly,
                tools_off_flags: &["--tools", "\"\""],
                channel: jobs[0].reply_channel.audit_channel(),
                auth_source: &jobs[0].foreign_auth_source,
            },
            "ok",
            0,
        );
    });
    let events = capture.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].get("channel").map(String::as_str), Some("dm"));
    assert_eq!(events[0].get("bin").map(String::as_str), Some("claude"));
    assert_eq!(events[0].get("adapter").map(String::as_str), Some("claude"));
    assert_eq!(
        events[0].get("profile").map(String::as_str),
        Some("text_only")
    );
    assert_eq!(
        events[0].get("auth_source").map(String::as_str),
        Some("trusted")
    );
    assert_eq!(
        events[0].get("isolation").map(String::as_str),
        Some("text_only")
    );
}

#[test]
fn cross_owner_dm_wake_via_share_grant_naming_harness_audits_grant_id() {
    use tracing_subscriber::prelude::*;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    prime_audit_callsite();

    let (rig, peer, grant_id_hex, exec, shutdown_tx, handle, capture) = rt.block_on(async {
        let rig = DmWakeRig::new().await;
        let peer = rig.foreign_peer();
        rig.announce_and_bind(&peer).await;

        let grant_id = [0x5a; 32];
        let grant_id_hex = hex::encode(grant_id);
        rig.accept_grant(
            grant_id,
            Grantee::Agent(peer.daemon_id),
            vec![rig.claude_sub.agent_id()],
            vec![ShareCap::Dm],
        )
        .await;

        let harnesses_path = rig.dir.path().join("grant-dm.json");
        let mut reg = HarnessRegistry::load(harnesses_path).await;
        reg.upsert(rig.claude_entry()).await.unwrap();
        let registry = Arc::new(Mutex::new(reg));
        let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
            history_store: Arc::clone(&rig.history),
            rider_inbox: Arc::clone(&rig.inbox),
            local_agent_hex: rig.local_hex(),
            registry: Arc::clone(&registry),
            wake_tx: rig.state.rider_wake_tx.clone(),
            shutdown_rx,
            executor: exec.clone(),
            queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
            busy_retry_deadline: Duration::from_secs(5),
            busy_retry_poll: Duration::from_millis(25),
            event_tx: tokio::sync::broadcast::channel(16).0,
            manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
        }));
        tokio::time::sleep(Duration::from_millis(40)).await;

        let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
        let other_sender = AgentKeypair::generate().unwrap();
        let payload_other = signed_rider_dm_payload(
            &peer.user,
            &peer.daemon_hex,
            &other_sender,
            &rig.grok_sub_hex,
            "wrong harness",
        );
        insert_dm_history_row(
            &rig.history,
            "grant-dm-wrong",
            &peer.daemon_hex,
            &peer.daemon_hex,
            &peer.machine_hex,
            crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
            payload_other,
            now_ms,
            now_ms,
            Direction::Inbound,
        );

        let sender_sub = AgentKeypair::generate().unwrap();
        let payload_ok = signed_rider_dm_payload(
            &peer.user,
            &peer.daemon_hex,
            &sender_sub,
            &rig.claude_sub_hex,
            "granted DM hello",
        );
        let row_ok = insert_dm_history_row(
            &rig.history,
            "grant-dm-ok",
            &peer.daemon_hex,
            &peer.daemon_hex,
            &peer.machine_hex,
            crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
            payload_ok,
            now_ms,
            now_ms,
            Direction::Inbound,
        );
        let _ = rig.state.rider_wake_tx.send(());
        wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
        wait_for_cursor(&registry, row_ok).await;

        let capture = AuditEventCapture::default();
        (rig, peer, grant_id_hex, exec, shutdown_tx, handle, capture)
    });

    let _ = rig;
    let _ = peer;
    rt.block_on(async {
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap();
    });

    let jobs = exec.jobs.lock().unwrap().clone();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].body, "granted DM hello");
    assert_eq!(
        jobs[0].foreign_auth_source,
        ForeignWakeAuthSource::Grant {
            grant_ids: vec![grant_id_hex.clone()],
        }
    );

    let subscriber = tracing_subscriber::registry().with(capture.clone());
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        emit_foreign_wake_audit_event_with_meta(
            ForeignWakeAuditMeta {
                harness_label: "claude",
                bin: "claude",
                adapter: "claude",
                sender_agent_id: "peer",
                profile: ForeignWakeProfile::TextOnly,
                tools_off_flags: &[],
                channel: jobs[0].reply_channel.audit_channel(),
                auth_source: &jobs[0].foreign_auth_source,
            },
            "ok",
            0,
        );
    });
    let events = capture.events.lock().unwrap();
    assert_eq!(
        events[0].get("grant_id").map(String::as_str),
        Some(grant_id_hex.as_str())
    );
    assert!(events[0]
        .get("auth_source")
        .is_some_and(|v| v.starts_with("grant:") && v.contains(&grant_id_hex)));
}

#[tokio::test]
async fn stranger_dm_queued_never_wakes_then_grant_release_wakes_if_fresh_and_skips_stale() {
    let rig = DmWakeRig::new().await;
    let stranger = rig.foreign_peer();
    rig.announce_and_bind(&stranger).await;

    let harnesses_path = rig.dir.path().join("stranger-grant.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let sender_sub = AgentKeypair::generate().unwrap();
    let fresh_payload = signed_rider_dm_payload(
        &stranger.user,
        &stranger.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "fresh queued request",
    );
    let stale_payload = signed_rider_dm_payload(
        &stranger.user,
        &stranger.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "stale queued request",
    );

    let now_ms = x0x::dm::now_unix_ms();
    let stale_ms = now_ms.saturating_sub(DM_WAKE_MAX_AGE_MS + 60_000);
    let pk_bytes = stranger.daemon_kp.public_key().as_bytes().to_vec();
    let machine_hex = hex::encode(stranger.machine_id.as_bytes());
    rig.state
        .dm_requests
        .enqueue(
            x0x::dm_requests::NewDmRequest {
                request_id: *b"req-stale-000001",
                sender_agent_id: stranger.daemon_hex.clone(),
                sender_machine_id: machine_hex.clone(),
                sender_user_id: stranger.user_hex.clone(),
                origin_authenticated: true,
                sender_pubkey: pk_bytes.clone(),
                payload: stale_payload,
                content_type: crate::server::routes::rider::RIDER_DM_CONTENT_TYPE.to_string(),
                received_at_ms: stale_ms,
                protocol_version: 1,
            },
            now_ms,
        )
        .unwrap();
    rig.state
        .dm_requests
        .enqueue(
            x0x::dm_requests::NewDmRequest {
                request_id: *b"req-fresh-000002",
                sender_agent_id: stranger.daemon_hex.clone(),
                sender_machine_id: machine_hex,
                sender_user_id: stranger.user_hex.clone(),
                origin_authenticated: true,
                sender_pubkey: pk_bytes,
                payload: fresh_payload,
                content_type: crate::server::routes::rider::RIDER_DM_CONTENT_TYPE.to_string(),
                received_at_ms: now_ms,
                protocol_version: 1,
            },
            now_ms,
        )
        .unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(exec.recorded.wakes.lock().unwrap().is_empty());

    let grant = rig
        .accept_grant(
            [0x6b; 32],
            Grantee::Agent(stranger.daemon_id),
            vec![rig.state.agent.agent_id(), rig.claude_sub.agent_id()],
            vec![ShareCap::Dm],
        )
        .await;
    let released = crate::server::routes::release_queued_dms_for_grant(
        &rig.state,
        &crate::server::rider_auth::ActorContext::Owner { durable: true },
        &grant,
    )
    .await;
    assert_eq!(released, 2);

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "fresh queued request");
}

#[test]
fn revoke_during_delay_drops_dm_wake_and_audits_channel_dm() {
    use tracing_subscriber::prelude::*;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    prime_audit_callsite();
    let capture = AuditEventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());

    let rig = rt.block_on(async { DmWakeRig::new().await });
    let peer = rt.block_on(async {
        let peer = rig.foreign_peer();
        rig.announce_and_bind(&peer).await;
        rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;
        peer
    });

    tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let harnesses_path = rig.dir.path().join("revoke-delay.json");
            let mut entry = rig.claude_entry();
            entry.wake_delay_secs = 1;
            let mut reg = HarnessRegistry::load(harnesses_path).await;
            reg.upsert(entry).await.unwrap();
            let registry = Arc::new(Mutex::new(reg));
            let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

            let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
                history_store: Arc::clone(&rig.history),
                rider_inbox: Arc::clone(&rig.inbox),
                local_agent_hex: rig.local_hex(),
                registry: Arc::clone(&registry),
                wake_tx: rig.state.rider_wake_tx.clone(),
                shutdown_rx,
                executor: exec.clone(),
                queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
                busy_retry_deadline: Duration::from_secs(5),
                busy_retry_poll: Duration::from_millis(25),
                event_tx: tokio::sync::broadcast::channel(16).0,
                manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
            }));
            tokio::time::sleep(Duration::from_millis(40)).await;

            let sender_sub = AgentKeypair::generate().unwrap();
            let payload = signed_rider_dm_payload(
                &peer.user,
                &peer.daemon_hex,
                &sender_sub,
                &rig.claude_sub_hex,
                "revoke me during delay",
            );
            let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
            let row_id = insert_dm_history_row(
                &rig.history,
                "revoke-delay-dm",
                &peer.daemon_hex,
                &peer.daemon_hex,
                &peer.machine_hex,
                crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
                payload,
                now_ms,
                now_ms,
                Direction::Inbound,
            );
            tracing::callsite::rebuild_interest_cache();
            let _ = rig.state.rider_wake_tx.send(());
            wait_for_cursor(&registry, row_id).await;

            tokio::time::sleep(Duration::from_millis(120)).await;
            rig.state
                .agent
                .contacts()
                .write()
                .await
                .revoke(&peer.daemon_id, "compromised during delay");

            tokio::time::sleep(Duration::from_millis(1_150)).await;
            let _ = shutdown_tx.send(true);
            tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .unwrap()
                .unwrap();

            assert!(exec.recorded.wakes.lock().unwrap().is_empty());
        });
    });

    let events = capture.events.lock().unwrap();
    let denied = events
        .iter()
        .find(|e| e.get("outcome").map(String::as_str) == Some("refused_sender_revoked"))
        .expect("expected refused_sender_revoked audit event");
    assert_eq!(denied.get("channel").map(String::as_str), Some("dm"));
}

#[cfg(unix)]
#[test]
fn revoke_during_child_execution_drops_foreign_reply_and_audits() {
    use std::os::unix::fs::PermissionsExt;
    use tracing_subscriber::prelude::*;

    let dir = tempfile::tempdir().unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    let fake_claude = bin_dir.path().join("claude");
    std::fs::write(&fake_claude, "#!/bin/sh\necho 'reply that must not send'\n").unwrap();
    std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut entry = test_entry("claude", &"44".repeat(32), DM_TEST_GROUP, true);
    entry.bin_path = Some(fake_claude.display().to_string());
    let foreign_sender = WakeSender {
        label: "remote".to_string(),
        reply_target: "33".repeat(32),
        same_owner: false,
        daemon_agent_id: "22".repeat(32),
        sub_agent_id: Some("33".repeat(32)),
    };

    prime_audit_callsite();
    let capture = AuditEventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let reply_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reply_called_inner = Arc::clone(&reply_called);

    let sent = tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let reg = Arc::new(Mutex::new(
                HarnessRegistry::load(dir.path().join(HARNESSES_FILE)).await,
            ));
            reg.lock().await.upsert(entry.clone()).await.unwrap();
            let (_tx, mut rx) = tokio::sync::watch::channel(false);
            tracing::callsite::rebuild_interest_cache();
            execute_headless_wake_checked_for_channel(
                &reg,
                &entry,
                &foreign_sender,
                &ForeignWakeAuthSource::Trusted,
                Some(test_auth_witness()),
                &ReplyChannel::Dm {
                    daemon: foreign_sender.daemon_agent_id.clone(),
                    sub_agent: foreign_sender.sub_agent_id.clone(),
                },
                77,
                1,
                "hello",
                Some(bin_dir.path().as_os_str()),
                &[],
                &[],
                1_000,
                &mut rx,
                |_| async { None },
                || async { false },
                |_| async {
                    ForeignWakeDecision::Deny {
                        reason: "refused_sender_revoked",
                    }
                },
                |_| async {},
                |_, _, _| async move {
                    reply_called_inner.store(true, std::sync::atomic::Ordering::SeqCst);
                    true
                },
            )
            .await
        })
    });

    assert!(!sent);
    assert!(!reply_called.load(std::sync::atomic::Ordering::SeqCst));
    let events = capture.events.lock().unwrap();
    assert!(events.iter().any(|e| {
        e.get("channel").map(String::as_str) == Some("dm")
            && e.get("outcome").map(String::as_str) == Some("refused_sender_revoked")
    }));
}

#[tokio::test]
async fn shared_budget_between_group_and_dm_wakes() {
    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("shared-budget.json");
    let mut entry = rig.claude_entry();
    entry.max_foreign_wakes_per_sender_hour = 2;
    entry.max_foreign_wakes_per_sender_day = 10;
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(entry).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let sender_sub_hex = hex::encode(sender_sub.agent_id().as_bytes());

    insert_encrypted_mention_row(
        &rig.history,
        DM_TEST_GROUP,
        "budget-grp-1",
        &peer.daemon_hex,
        Some(&sender_sub_hex),
        &rig.claude_sub_hex,
        "group wake 1",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let dm1 = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "dm wake 2",
    );
    insert_dm_history_row(
        &rig.history,
        "budget-dm-2",
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        dm1,
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let dm2 = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "dm wake 3 over budget",
    );
    let last_id = insert_dm_history_row(
        &rig.history,
        "budget-dm-3",
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        dm2,
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 2).await;
    wait_for_cursor(&registry, last_id).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let mut jobs = exec.jobs.lock().unwrap().clone();
    jobs.sort_by_key(|j| j.row_id);
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0].body, "group wake 1");
    assert_eq!(jobs[0].reply_channel, ReplyChannel::Group);
    assert_eq!(jobs[1].body, "dm wake 2");
    assert!(matches!(jobs[1].reply_channel, ReplyChannel::Dm { .. }));
}

#[tokio::test]
async fn auto_reply_dm_ping_pong_suppressed() {
    assert!(is_auto_reply_body("claude [auto]: pong"));
    assert!(is_auto_reply_body("[auto]: pong"));
    assert!(is_auto_reply_body("[auto] pong"));
    assert!(is_auto_reply_body("[auto]"));
    assert!(is_auto_reply_body("  [auto]: indented"));
    assert!(!is_auto_reply_body("hello [auto] middle"));

    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("pingpong.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    for (idx, body) in [
        "peer [auto]: hello",
        "[auto]: reply",
        "[auto] reply",
        "[auto]",
    ]
    .into_iter()
    .enumerate()
    {
        let payload = signed_rider_dm_payload(
            &peer.user,
            &peer.daemon_hex,
            &sender_sub,
            &rig.claude_sub_hex,
            body,
        );
        let row_id = insert_dm_history_row(
            &rig.history,
            &format!("pingpong-{idx}"),
            &peer.daemon_hex,
            &peer.daemon_hex,
            &peer.machine_hex,
            crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
            payload,
            now_ms,
            now_ms,
            Direction::Inbound,
        );
        let _ = rig.state.rider_wake_tx.send(());
        wait_for_cursor(&registry, row_id).await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    assert!(exec.recorded.wakes.lock().unwrap().is_empty());
}

#[test]
fn stale_dm_older_than_max_age_stays_inbox_only_and_audits_stale_dm() {
    use tracing_subscriber::prelude::*;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    prime_audit_callsite();
    let capture = AuditEventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());

    let rig = rt.block_on(async { DmWakeRig::new().await });
    let peer = rt.block_on(async {
        let peer = rig.foreign_peer();
        rig.announce_and_bind(&peer).await;
        rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;
        peer
    });

    tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let harnesses_path = rig.dir.path().join("stale-dm.json");
            let mut reg = HarnessRegistry::load(harnesses_path).await;
            reg.upsert(rig.claude_entry()).await.unwrap();
            let registry = Arc::new(Mutex::new(reg));
            let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

            let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
                history_store: Arc::clone(&rig.history),
                rider_inbox: Arc::clone(&rig.inbox),
                local_agent_hex: rig.local_hex(),
                registry: Arc::clone(&registry),
                wake_tx: rig.state.rider_wake_tx.clone(),
                shutdown_rx,
                executor: exec.clone(),
                queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
                busy_retry_deadline: Duration::from_secs(5),
                busy_retry_poll: Duration::from_millis(25),
                event_tx: tokio::sync::broadcast::channel(16).0,
                manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
            }));
            tokio::time::sleep(Duration::from_millis(40)).await;

            let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
            let stale_sent_ms = now_ms - i64::try_from(DM_WAKE_MAX_AGE_MS).unwrap() - 60_000;
            let sender_sub = AgentKeypair::generate().unwrap();
            let payload = signed_rider_dm_payload(
                &peer.user,
                &peer.daemon_hex,
                &sender_sub,
                &rig.claude_sub_hex,
                "stale store-and-forward DM",
            );
            let row_id = insert_dm_history_row(
                &rig.history,
                "stale-dm-1",
                &peer.daemon_hex,
                &peer.daemon_hex,
                &peer.machine_hex,
                crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
                payload,
                stale_sent_ms,
                now_ms,
                Direction::Inbound,
            );
            tracing::callsite::rebuild_interest_cache();
            let _ = rig.state.rider_wake_tx.send(());
            wait_for_cursor(&registry, row_id).await;
            tokio::time::sleep(Duration::from_millis(80)).await;

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .unwrap()
                .unwrap();

            assert!(exec.recorded.wakes.lock().unwrap().is_empty());
        });
    });

    let events = capture.events.lock().unwrap();
    let stale_ev = events
        .iter()
        .find(|e| e.get("outcome").map(String::as_str) == Some("stale_dm"))
        .expect("expected stale_dm audit event");
    assert_eq!(stale_ev.get("channel").map(String::as_str), Some("dm"));
}

#[cfg(unix)]
#[test]
fn foreign_unsupported_adapters_refused_and_dm_failure_notices_never_post_to_group() {
    use std::os::unix::fs::PermissionsExt;
    use tracing_subscriber::prelude::*;

    for bin in [
        "gemini", "grok", "agy", "codex", "droid", "cursor", "custom",
    ] {
        let mut e = test_entry(bin, &"44".repeat(32), DM_TEST_GROUP, true);
        e.bin = bin.to_string();
        assert_eq!(
            crate::harness_adapter::cross_owner_gate(
                &crate::harness_adapter::AdapterEntry::from(&e),
                &test_auth_witness(),
            ),
            Err(crate::harness_adapter::CrossOwnerRefusal::UnsupportedCli),
            "{bin} must refuse via cross_owner_gate"
        );
    }
    let claude_ok = test_entry("claude", &"44".repeat(32), DM_TEST_GROUP, true);
    for bin in ["claude", "pi", "omp"] {
        let mut e = test_entry(bin, &"44".repeat(32), DM_TEST_GROUP, true);
        e.bin = bin.to_string();
        assert!(
            crate::harness_adapter::cross_owner_gate(
                &crate::harness_adapter::AdapterEntry::from(&e),
                &test_auth_witness(),
            )
            .is_ok(),
            "{bin} must pass cross_owner_gate"
        );
    }
    let claude_off = test_entry("claude", &"44".repeat(32), DM_TEST_GROUP, false);
    assert_eq!(
        crate::harness_adapter::cross_owner_gate(
            &crate::harness_adapter::AdapterEntry::from(&claude_off),
            &test_auth_witness(),
        ),
        Err(crate::harness_adapter::CrossOwnerRefusal::ProfileOff)
    );

    let dir = tempfile::tempdir().unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    let sentinel = dir.path().join("must-not-spawn");
    let fake_agy = bin_dir.path().join("agy");
    std::fs::write(
        &fake_agy,
        format!("#!/bin/sh\ntouch '{}'\necho bad\n", sentinel.display()),
    )
    .unwrap();
    std::fs::set_permissions(&fake_agy, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut agy_entry = test_entry("agy", &"44".repeat(32), DM_TEST_GROUP, true);
    agy_entry.bin = "agy".to_string();
    agy_entry.bin_path = Some(fake_agy.display().to_string());
    let foreign_sender = WakeSender {
        label: "remote".to_string(),
        reply_target: "33".repeat(32),
        same_owner: false,
        daemon_agent_id: "22".repeat(32),
        sub_agent_id: Some("33".repeat(32)),
    };

    prime_audit_callsite();
    let capture = AuditEventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let notices = Arc::new(Mutex::new(Vec::<WakeFailureNotice>::new()));
    let notices_inner = Arc::clone(&notices);
    let sent = tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let reg = Arc::new(Mutex::new(
                HarnessRegistry::load(dir.path().join(HARNESSES_FILE)).await,
            ));
            let (_tx, mut rx) = tokio::sync::watch::channel(false);
            tracing::callsite::rebuild_interest_cache();
            execute_headless_wake_checked_for_channel(
                &reg,
                &agy_entry,
                &foreign_sender,
                &ForeignWakeAuthSource::Trusted,
                Some(test_auth_witness()),
                &ReplyChannel::Dm {
                    daemon: foreign_sender.daemon_agent_id.clone(),
                    sub_agent: foreign_sender.sub_agent_id.clone(),
                },
                88,
                1,
                "hello agy",
                Some(bin_dir.path().as_os_str()),
                &[],
                &[],
                1_000,
                &mut rx,
                |_| async { None },
                || async { false },
                |_| async {
                    ForeignWakeDecision::Allow {
                        sender_user_id: None,
                        auth_source: ForeignWakeAuthSource::Trusted,
                        witness: test_auth_witness(),
                    }
                },
                |n| async move {
                    notices_inner.lock().await.push(n);
                },
                |_, _, _| async { panic!("unsupported foreign bin must not send reply") },
            )
            .await
        })
    });

    assert!(!sent);
    assert!(!sentinel.exists());

    // Missing witness on a foreign wake also fails closed without spawning.
    let no_witness_sent = rt.block_on(async {
        let reg = Arc::new(Mutex::new(
            HarnessRegistry::load(dir.path().join("no-witness.json")).await,
        ));
        let (_tx, mut rx) = tokio::sync::watch::channel(false);
        execute_headless_wake_checked_for_channel(
            &reg,
            &claude_ok,
            &foreign_sender,
            &ForeignWakeAuthSource::Unknown,
            None,
            &ReplyChannel::Group,
            89,
            1,
            "must fail closed",
            Some(bin_dir.path().as_os_str()),
            &[],
            &[],
            1_000,
            &mut rx,
            |_| async { None },
            || async { false },
            |_| async {
                ForeignWakeDecision::Deny {
                    reason: "refused_untrusted_sender",
                }
            },
            |_| async {},
            |_, _, _| async { panic!("missing witness must never send reply") },
        )
        .await
    });
    assert!(!no_witness_sent);
    assert!(!sentinel.exists());

    let argv_log = dir.path().join("x0x-argv.log");
    let fake_x0x = bin_dir.path().join("x0x");
    std::fs::write(
        &fake_x0x,
        format!(
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '{}'; done\nprintf '===END===\\n' >> '{}'\n",
            argv_log.display(),
            argv_log.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_x0x, std::fs::Permissions::from_mode(0o755)).unwrap();

    rt.block_on(async {
        dispatch_wake_failure_notice(
            &fake_x0x,
            Some("alice"),
            WakeFailureNotice {
                harness_label: "agy".to_string(),
                sender_label: "remote".to_string(),
                group_text: "MUST NEVER POST TO GROUP".to_string(),
                owner_dm: Some((
                    "11".repeat(32),
                    "44".repeat(32),
                    "owner failure detail".to_string(),
                )),
                owner_direct_dm: None,
                reply_channel: ReplyChannel::Dm {
                    daemon: "22".repeat(32),
                    sub_agent: Some("33".repeat(32)),
                },
            },
        )
        .await;
    });

    let logged = std::fs::read_to_string(&argv_log).unwrap();
    assert!(!logged.contains("send"));
    assert!(!logged.contains("MUST NEVER POST TO GROUP"));
    assert!(logged.contains("owner failure detail"));
    assert!(capture.events.lock().unwrap().iter().any(|e| {
        e.get("outcome").map(String::as_str) == Some("refused_unsupported_cli")
            && e.get("channel").map(String::as_str) == Some("dm")
            && e.get("bin").map(String::as_str) == Some("agy")
            && e.get("adapter").map(String::as_str) == Some("agy")
            && e.get("profile").map(String::as_str) == Some("text_only")
    }));
}

#[tokio::test]
async fn same_owner_dm_wake_works_for_any_bin_and_both_envelope_types() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.announce_and_bind(&peer).await;
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("same-owner-dm.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    reg.upsert(rig.grok_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let own_sub = AgentKeypair::generate().unwrap();
    let own_sub_hex = hex::encode(own_sub.agent_id().as_bytes());
    let rider_payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &own_sub,
        &rig.grok_sub_hex,
        "same-owner rider DM to grok",
    );
    insert_dm_history_row(
        &rig.history,
        "same-owner-rider-grok",
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        rider_payload,
        now_ms,
        now_ms,
        Direction::Inbound,
    );

    let owner_payload = signed_owner_rider_dm_payload(
        &peer.user,
        &peer.daemon_kp,
        &rig.claude_sub_hex,
        "same-owner owner-rider DM to claude",
    );
    let last_id = insert_dm_history_row(
        &rig.history,
        "same-owner-owner-claude",
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        x0x::dm::OWNER_RIDER_DM_CONTENT_TYPE,
        owner_payload,
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 2).await;
    wait_for_cursor(&registry, last_id).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let mut jobs = exec.jobs.lock().unwrap().clone();
    jobs.sort_by_key(|j| j.row_id);
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0].entry.label, "grok");
    assert!(jobs[0].sender.same_owner);
    assert_eq!(
        jobs[0].reply_channel,
        ReplyChannel::Dm {
            daemon: peer.daemon_hex.clone(),
            sub_agent: Some(own_sub_hex),
        }
    );
    assert_eq!(jobs[1].entry.label, "claude");
    assert!(jobs[1].sender.same_owner);
    assert_eq!(
        jobs[1].reply_channel,
        ReplyChannel::Dm {
            daemon: peer.daemon_hex,
            sub_agent: None,
        }
    );
}

#[tokio::test]
async fn plain_dm_without_target_sub_agent_never_wakes() {
    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("plain-dm.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let row_id = insert_dm_history_row(
        &rig.history,
        "plain-dm-1",
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        "text/plain",
        b"plain daemon DM with no target sub-agent".to_vec(),
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry, row_id).await;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    assert!(exec.recorded.wakes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn crash_recovery_with_dm_reply_channel_and_legacy_wake_state_compat() {
    let legacy_json = r#"{
        "cursor": 99,
        "in_flight": [{
            "row_id": 42,
            "harness_label": "claude",
            "sender_id": "2222",
            "same_owner": false,
            "attempts": 1,
            "started_unix": 1700000000
        }]
    }"#;
    let parsed: WakeStateFile = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(parsed.in_flight.len(), 1);
    assert_eq!(parsed.in_flight[0].reply_channel, ReplyChannel::Group);

    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let sender_sub = AgentKeypair::generate().unwrap();
    let sender_sub_hex = hex::encode(sender_sub.agent_id().as_bytes());
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "recover me over DM",
    );
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let row_id = insert_dm_history_row(
        &rig.history,
        "recover-dm-1",
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        now_ms,
        now_ms,
        Direction::Inbound,
    );

    let harnesses_path = rig.dir.path().join("recover-dm.json");
    let mut reg = HarnessRegistry::load(harnesses_path.clone()).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    reg.advance_cursor(row_id, unix_now_secs()).await.unwrap();
    let expected_channel = ReplyChannel::Dm {
        daemon: peer.daemon_hex.clone(),
        sub_agent: Some(sender_sub_hex.clone()),
    };
    reg.record_in_flight(
        InFlightWakeRecord {
            row_id: u64::try_from(row_id).unwrap(),
            harness_label: "claude".to_string(),
            sender_id: sender_sub_hex,
            same_owner: false,
            sender_daemon_id: Some(peer.daemon_hex),
            sender_user_id: Some(peer.user_hex),
            reply_channel: expected_channel.clone(),
            attempts: 1,
            started_unix: unix_now_secs(),
        },
        unix_now_secs(),
    )
    .await
    .unwrap();

    let reloaded = Arc::new(Mutex::new(HarnessRegistry::load(harnesses_path).await));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&reloaded),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let jobs = exec.jobs.lock().unwrap().clone();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].body, "recover me over DM");
    assert_eq!(jobs[0].attempt, 2);
    assert_eq!(jobs[0].reply_channel, expected_channel);
}

#[tokio::test]
async fn cert_race_defers_dm_row_and_wakes_on_cert_verified_signal() {
    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("cert-race.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "arrived before cert",
    );
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let row_id = insert_dm_history_row(
        &rig.history,
        "cert-race-dm",
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());

    wait_for_cursor(&registry, row_id).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(exec.recorded.wakes.lock().unwrap().is_empty());

    let cert = rig.announce_and_bind(&peer).await;
    let cert_bytes = cert.to_storage_bytes().unwrap();
    let digest = *blake3::hash(&cert_bytes).as_bytes();
    let _ = rig
        .state
        .agent
        .verified_cert_tx
        .send(x0x::VerifiedCertificate {
            agent_id: peer.daemon_id,
            certificate: cert,
            digest,
        });

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "arrived before cert");
}

#[test]
fn redact_foreign_auto_reply_strips_tokens_env_pem_and_key_patterns() {
    let known = vec![
        "daemon-api-secret-token-12345".to_string(),
        "rider-secret-token-98765".to_string(),
        "anthropic-env-secret-abcdef".to_string(),
    ];
    let raw = "\
Normal prose line one.\n\
API token: daemon-api-secret-token-12345\n\
Rider: rider-secret-token-98765\n\
Env: anthropic-env-secret-abcdef\n\
OpenAI: sk-proj1234567890abcdef and Anthropic: sk-ant-api03-secret999\n\
xAI: xai-secret987654321 and Google: AIzaSyDummyKey1234567890\n\
GitHub: ghp_1234567890abcdef123456 and Bearer supersecretbearerval\n\
api_key=rawvalue1234 and token: spaceval99\n\
-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n\
-----END OPENSSH PRIVATE KEY-----\n\
-----BEGIN PRIVATE KEY-----\n\
truncated-pem-without-end\n\
Normal closing line.";

    let redacted = redact_foreign_auto_reply(raw, &known);
    for forbidden in [
        "daemon-api-secret-token-12345",
        "rider-secret-token-98765",
        "anthropic-env-secret-abcdef",
        "sk-proj1234567890abcdef",
        "sk-ant-api03-secret999",
        "xai-secret987654321",
        "AIzaSyDummyKey1234567890",
        "ghp_1234567890abcdef123456",
        "supersecretbearerval",
        "rawvalue1234",
        "spaceval99",
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=",
        "truncated-pem-without-end",
    ] {
        assert!(
            !redacted.contains(forbidden),
            "leaked secret {forbidden:?} in: {redacted}"
        );
    }
    assert!(redacted.contains("Normal prose line one."));
    assert!(redacted.contains("[redacted]"));

    let normal = "First line of normal reply.\nSecond line with token count 42.";
    assert_eq!(redact_foreign_auto_reply(normal, &known), normal);
}

#[test]
fn foreign_prompt_body_is_capped_and_dm_prompt_mentions_dm_reply() {
    let huge = "<".repeat(20_000);
    let prompt = build_wake_prompt_for_channel("claude", "peer", &huge, false, true);
    assert!(prompt.contains("direct message"));
    assert!(prompt.contains("automatically by DM"));
    assert!(prompt.contains("do not run commands or tools to reply"));
    assert!(prompt.contains("<untrusted_message>"));
    assert!(prompt.contains("</untrusted_message>"));

    let (_, after_open) = prompt.split_once("<untrusted_message>\n").unwrap();
    let (inner, trailing) = after_open.split_once("\n</untrusted_message>").unwrap();
    assert!(trailing.is_empty());
    assert!(
        inner.len() <= MAX_FOREIGN_PROMPT_BODY_BYTES,
        "escaped inner length {} exceeds {}",
        inner.len(),
        MAX_FOREIGN_PROMPT_BODY_BYTES
    );
    assert!(inner.ends_with(FOREIGN_PROMPT_TRUNCATION_MARKER));
    assert!(!inner.contains('<'));
    assert!(!inner.contains('>'));
}

#[test]
fn is_rider_dm_payload_matches_rider_dm_envelope_only() {
    let owner = UserKeypair::generate().unwrap();
    let sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &owner,
        &"11".repeat(32),
        &sub,
        &"22".repeat(32),
        "signal test",
    );
    assert!(crate::server::routes::rider::is_rider_dm_payload(&payload));
    assert!(!crate::server::routes::rider::is_rider_dm_payload(
        b"plain text dm"
    ));
    assert!(!crate::server::routes::rider::is_rider_dm_payload(
        br#"{"version":1,"content_type":"other"}"#
    ));
}

#[test]
fn dm_reply_cli_argv_propagates_instance_name_and_auto_flag() {
    let daemon_hex = "11".repeat(32);
    let sub_hex = "22".repeat(32);

    assert_eq!(
        harness_cli_argv(
            Some("alice"),
            HarnessCliAction::DmAutoReply {
                label: "claude",
                daemon_agent_id: &daemon_hex,
                target_sub_agent_id: &sub_hex,
                message: "dm reply",
            },
        ),
        vec![
            "--name",
            "alice",
            "harness",
            "dm",
            "--as",
            "claude",
            "--auto",
            "--",
            daemon_hex.as_str(),
            sub_hex.as_str(),
            "dm reply",
        ]
    );
    assert_eq!(
        harness_cli_argv(
            None,
            HarnessCliAction::DmAutoReply {
                label: "claude",
                daemon_agent_id: &daemon_hex,
                target_sub_agent_id: &sub_hex,
                message: "dm reply",
            },
        ),
        vec![
            "harness",
            "dm",
            "--as",
            "claude",
            "--auto",
            "--",
            daemon_hex.as_str(),
            sub_hex.as_str(),
            "dm reply",
        ]
    );

    assert_eq!(
        harness_cli_argv(
            Some("alice"),
            HarnessCliAction::DirectAutoReply {
                daemon_agent_id: &daemon_hex,
                message: "claude [auto]: direct reply",
            },
        ),
        vec![
            "--name",
            "alice",
            "direct",
            "send",
            "--",
            daemon_hex.as_str(),
            "claude [auto]: direct reply",
        ]
    );
    assert_eq!(
        harness_cli_argv(
            None,
            HarnessCliAction::DirectAutoReply {
                daemon_agent_id: &daemon_hex,
                message: "claude [auto]: direct reply",
            },
        ),
        vec![
            "direct",
            "send",
            "--",
            daemon_hex.as_str(),
            "claude [auto]: direct reply",
        ]
    );
}

#[cfg(unix)]
#[test]
fn foreign_group_reply_passes_same_redaction_as_dm() {
    use std::os::unix::fs::PermissionsExt;
    use tracing_subscriber::prelude::*;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    prime_audit_callsite();

    let dir = tempfile::tempdir().unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    let fake_claude = bin_dir.path().join("claude");
    std::fs::write(
        &fake_claude,
        "#!/bin/sh\nprintf '%s\\n' \\\n\
\"Normal foreign reply line.\" \\\n\
\"API token: daemon-api-secret-token-12345\" \\\n\
\"Rider: rider-secret-token-98765\" \\\n\
\"Anthropic: sk-ant-api03-secret999 and OpenAI: sk-proj1234567890abcdef\" \\\n\
\"Header: Bearer supersecretbearerval\" \\\n\
\"-----BEGIN OPENSSH PRIVATE KEY-----\" \\\n\
\"b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\" \\\n\
\"-----END OPENSSH PRIVATE KEY-----\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o755)).unwrap();

    let capture = AuditEventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());

    let (group_reply, dm_reply) = tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let rig = DmWakeRig::new().await;
            let peer = rig.foreign_peer();
            rig.announce_and_bind(&peer).await;
            rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

            let mut entry = rig.claude_entry();
            entry.bin_path = Some(fake_claude.display().to_string());
            let reg = Arc::new(Mutex::new(
                HarnessRegistry::load(dir.path().join(HARNESSES_FILE)).await,
            ));
            reg.lock().await.upsert(entry.clone()).await.unwrap();

            let sender_sub = AgentKeypair::generate().unwrap();
            let sender_sub_hex = hex::encode(sender_sub.agent_id().as_bytes());
            let foreign_sender = WakeSender {
                label: peer.daemon_hex[..12].to_string(),
                reply_target: sender_sub_hex.clone(),
                same_owner: false,
                daemon_agent_id: peer.daemon_hex.clone(),
                sub_agent_id: Some(sender_sub_hex.clone()),
            };

            let known_secrets = vec![
                "daemon-api-secret-token-12345".to_string(),
                "rider-secret-token-98765".to_string(),
            ];

            let run_once = |channel: ReplyChannel, row_id: u64| {
                let reg = Arc::clone(&reg);
                let rig = &rig;
                let entry = &entry;
                let foreign_sender = &foreign_sender;
                let known_secrets = &known_secrets;
                let bin_dir = bin_dir.path();
                async move {
                    let initial_witness = match authorize_foreign_wake_in_state(
                        &rig.state,
                        entry,
                        foreign_sender,
                        Duration::from_millis(200),
                    )
                    .await
                    {
                        ForeignWakeDecision::Allow { witness, .. } => witness,
                        other => panic!("expected trusted foreign peer Allow, got {other:?}"),
                    };
                    let captured = Arc::new(Mutex::new(Option::<String>::None));
                    let captured_inner = Arc::clone(&captured);
                    let (_tx, mut rx) = tokio::sync::watch::channel(false);
                    tracing::callsite::rebuild_interest_cache();
                    let sent = execute_headless_wake_checked_for_channel(
                        &reg,
                        entry,
                        foreign_sender,
                        &ForeignWakeAuthSource::Trusted,
                        Some(initial_witness),
                        &channel,
                        row_id,
                        1,
                        "hello",
                        Some(bin_dir.as_os_str()),
                        &[],
                        known_secrets,
                        1_000,
                        &mut rx,
                        |_| async { None },
                        || async { false },
                        |fresh_entry| async move {
                            authorize_foreign_wake_in_state(
                                &rig.state,
                                &fresh_entry,
                                foreign_sender,
                                Duration::from_millis(200),
                            )
                            .await
                        },
                        |notice| async move {
                            panic!("unexpected failure notice: {notice:?}");
                        },
                        |_, _, text| async move {
                            *captured_inner.lock().await = Some(text);
                            true
                        },
                    )
                    .await;
                    assert!(sent, "expected {channel:?} reply to send");
                    let reply = captured.lock().await.clone().unwrap();
                    reply
                }
            };

            let group_out = run_once(ReplyChannel::Group, 201).await;
            let dm_out = run_once(
                ReplyChannel::Dm {
                    daemon: peer.daemon_hex.clone(),
                    sub_agent: Some(sender_sub_hex),
                },
                202,
            )
            .await;
            (group_out, dm_out)
        })
    });

    assert_eq!(group_reply, dm_reply);
    assert!(group_reply.contains("Normal foreign reply line."));
    assert!(group_reply.contains("[redacted]"));
    for forbidden in [
        "daemon-api-secret-token-12345",
        "rider-secret-token-98765",
        "sk-ant-api03-secret999",
        "sk-proj1234567890abcdef",
        "supersecretbearerval",
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=",
    ] {
        assert!(
            !group_reply.contains(forbidden),
            "group reply leaked {forbidden:?}: {group_reply}"
        );
        assert!(
            !dm_reply.contains(forbidden),
            "dm reply leaked {forbidden:?}: {dm_reply}"
        );
    }

    let events = capture.events.lock().unwrap();
    for chan in ["group", "dm"] {
        assert!(
            events.iter().any(|e| {
                e.get("channel").map(String::as_str) == Some(chan)
                    && e.get("adapter").map(String::as_str) == Some("claude")
                    && e.get("profile").map(String::as_str) == Some("text_only")
                    && e.get("isolation").map(String::as_str) == Some("text_only")
                    && e.get("auth_source").map(String::as_str) == Some("trusted")
                    && e.get("outcome").map(String::as_str) == Some("ok")
            }),
            "missing ok audit event for channel={chan}; events={events:?}"
        );
    }
}

#[tokio::test]
async fn group_mention_committed_after_wake_signal_still_wakes() {
    let rig = DmWakeRig::new().await;
    let harnesses_path = rig.dir.path().join("fault1-group.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = rig.state.rider_wake_tx.send(());
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(exec.recorded.wakes.lock().unwrap().is_empty());

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let row_id = insert_encrypted_mention_row(
        &rig.history,
        DM_TEST_GROUP,
        "late-group-1",
        &rig.local_hex(),
        Some(&"55".repeat(32)),
        &rig.claude_sub_hex,
        "group row committed after signal",
        now_ms,
        now_ms,
        Direction::Outbound,
    );

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    wait_for_cursor(&registry, row_id).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "group row committed after signal");
    let jobs = exec.jobs.lock().unwrap().clone();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].reply_channel, ReplyChannel::Group);
}

#[tokio::test]
async fn dm_committed_after_wake_signal_still_wakes() {
    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("fault1-dm.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = rig.state.rider_wake_tx.send(());
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(exec.recorded.wakes.lock().unwrap().is_empty());

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "inbound dm committed after signal",
    );
    let row_id = insert_dm_history_row(
        &rig.history,
        "late-dm-1",
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        now_ms,
        now_ms,
        Direction::Inbound,
    );

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    wait_for_cursor(&registry, row_id).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "inbound dm committed after signal");
    let jobs = exec.jobs.lock().unwrap().clone();
    assert_eq!(jobs.len(), 1);
    assert!(matches!(jobs[0].reply_channel, ReplyChannel::Dm { .. }));
}

#[tokio::test]
async fn loopback_outbound_dm_committed_after_wake_signal_still_wakes() {
    let rig = DmWakeRig::new().await;
    let harnesses_path = rig.dir.path().join("fault1-loopback-dm.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = rig.state.rider_wake_tx.send(());
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(exec.recorded.wakes.lock().unwrap().is_empty());

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &rig.owner,
        &rig.local_hex(),
        &sender_sub,
        &rig.claude_sub_hex,
        "loopback dm committed after signal",
    );
    let req_id = [0x77; 16];
    let rec = HistoryRecord {
        msg_id: HistoryRecord::compute_local_send_msg_id(&req_id, &payload),
        scope: Scope::Dm(rig.local_hex()),
        author_agent: Some(rig.local_hex()),
        author_machine: Some(hex::encode(rig.state.agent.machine_id().as_bytes())),
        author_pubkey: None,
        sent_at_ms: now_ms,
        seen_at_ms: now_ms,
        direction: Direction::Outbound,
        content_type: crate::server::routes::rider::RIDER_DM_CONTENT_TYPE.to_string(),
        payload,
        signed_artifact: None,
        signature: None,
        sig_context: None,
        provenance: Provenance::LocalSend,
        replace_key: None,
        thread_root: None,
        thread_parent: None,
        ingress_sender_agent: None,
        logical_request_id: None,
    };
    assert_eq!(
        rig.history
            .insert_outbound_dm(&rec, req_id, x0x::history::OutboundDmWrite::Attempt)
            .unwrap(),
        x0x::history::OutboundDmInsert::Created
    );

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "loopback dm committed after signal");
    let jobs = exec.jobs.lock().unwrap().clone();
    assert_eq!(jobs.len(), 1);
    assert!(jobs[0].sender.same_owner);
    assert!(matches!(jobs[0].reply_channel, ReplyChannel::Dm { .. }));
}

#[tokio::test]
async fn cross_scope_cursor_snapshot_does_not_skip_group_row_when_later_dm_commits_mid_pass() {
    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();

    let r1 = insert_encrypted_mention_row(
        &rig.history,
        DM_TEST_GROUP,
        "seed-1",
        &rig.local_hex(),
        None,
        &rig.claude_sub_hex,
        "seed group message",
        now_ms,
        now_ms,
        Direction::Inbound,
    );

    let mut r2_opt = None;
    let mut r3_opt = None;
    let (tip1, rows1) = fetch_wake_rows_since_with_hook(
        &rig.history,
        &[DM_TEST_GROUP.to_string()],
        0,
        None,
        || {
            let r2 = insert_encrypted_mention_row(
                &rig.history,
                DM_TEST_GROUP,
                "mid-pass-group",
                &rig.local_hex(),
                None,
                &rig.claude_sub_hex,
                "@claude mid-pass mention",
                now_ms + 1,
                now_ms + 1,
                Direction::Inbound,
            );
            let sender_sub = AgentKeypair::generate().unwrap();
            let payload = signed_rider_dm_payload(
                &peer.user,
                &peer.daemon_hex,
                &sender_sub,
                &rig.claude_sub_hex,
                "plain later dm",
            );
            let r3 = insert_dm_history_row(
                &rig.history,
                "mid-pass-dm",
                &peer.daemon_hex,
                &peer.daemon_hex,
                &peer.machine_hex,
                crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
                payload,
                now_ms + 2,
                now_ms + 2,
                Direction::Inbound,
            );
            r2_opt = Some(r2);
            r3_opt = Some(r3);
        },
    );
    let r2 = r2_opt.unwrap();
    let r3 = r3_opt.unwrap();
    assert!(r1 < r2 && r2 < r3);
    assert_eq!(tip1, r1);
    assert_eq!(rows1.iter().map(|r| r.id).collect::<Vec<_>>(), vec![r1]);

    let (tip2, rows2) =
        fetch_wake_rows_since(&rig.history, &[DM_TEST_GROUP.to_string()], tip1, None);
    assert_eq!(tip2, r3);
    assert_eq!(rows2.iter().map(|r| r.id).collect::<Vec<_>>(), vec![r2, r3]);
}

#[test]
fn dm_wake_max_age_checks_both_sent_and_seen_and_documents_timestamp_limits() {
    let now_ms: i64 = 2_000_000_000_000;
    let max_age_ms = i64::try_from(DM_WAKE_MAX_AGE_MS).unwrap();
    let make_row = |sent_at_ms: i64, seen_at_ms: i64| {
        let mut rec = test_history_record(
            Scope::Dm("11".repeat(32)),
            Direction::Inbound,
            Provenance::VerifiedEnvelope,
            Some("11".repeat(32)),
            None,
            None,
            b"{}".to_vec(),
        );
        rec.sent_at_ms = sent_at_ms;
        rec.seen_at_ms = seen_at_ms;
        rec
    };

    // Fresh sent_at_ms and fresh seen_at_ms -> wakes.
    assert!(is_dm_within_wake_max_age(
        &make_row(now_ms - 1_000, now_ms),
        now_ms
    ));

    // Stale sent_at_ms with fresh seen_at_ms (grant-released / delayed delivery) -> stays inbox-only.
    assert!(!is_dm_within_wake_max_age(
        &make_row(now_ms - max_age_ms - 1, now_ms),
        now_ms
    ));

    // Future-skewed remote sent_at_ms with stale local seen_at_ms -> stays inbox-only.
    assert!(!is_dm_within_wake_max_age(
        &make_row(now_ms + 3_600_000, now_ms - max_age_ms - 1),
        now_ms
    ));

    // sent_at_ms <= 0 falls back to seen_at_ms.
    assert!(is_dm_within_wake_max_age(
        &make_row(0, now_ms - 1_000),
        now_ms
    ));
    assert!(!is_dm_within_wake_max_age(
        &make_row(0, now_ms - max_age_ms - 1),
        now_ms
    ));

    // Known non-wire limit (#2657): inner rider envelopes lack a sender-authored
    // timestamp, so if store-and-forward retries re-stamp the outer envelope's
    // created_at_unix_ms within DM_WAKE_MAX_AGE_MS and local seen_at_ms is
    // also fresh, the DM wakes even if authored earlier.
    assert!(is_dm_within_wake_max_age(
        &make_row(now_ms - 5_000, now_ms),
        now_ms
    ));
}

#[cfg(unix)]
#[test]
fn pre_reply_reauth_uses_fresh_entry_and_drops_reply_on_sub_agent_re_enrol() {
    use std::os::unix::fs::PermissionsExt;
    use tracing_subscriber::prelude::*;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    let fake_claude = bin_dir.path().join("claude");
    std::fs::write(&fake_claude, "#!/bin/sh\necho 'ok reply'\n").unwrap();
    std::fs::set_permissions(&fake_claude, std::fs::Permissions::from_mode(0o755)).unwrap();

    prime_audit_callsite();
    let capture = AuditEventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());

    tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let rig = DmWakeRig::new().await;
            let mut entry = rig.claude_entry();
            entry.bin_path = Some(fake_claude.display().to_string());
            let foreign_sender = WakeSender {
                label: "peer".to_string(),
                reply_target: "33".repeat(32),
                same_owner: false,
                daemon_agent_id: "22".repeat(32),
                sub_agent_id: Some("33".repeat(32)),
            };

            // Subtest A: group_id updated while child runs -> reauthorize receives fresh entry.
            let reg_a = Arc::new(Mutex::new(
                HarnessRegistry::load(dir.path().join("reauth-fresh.json")).await,
            ));
            reg_a.lock().await.upsert(entry.clone()).await.unwrap();
            let reg_a_read = Arc::clone(&reg_a);
            let label_a = entry.label.clone();
            let seen_group = Arc::new(Mutex::new(Option::<String>::None));
            let seen_group_inner = Arc::clone(&seen_group);
            let (_tx_a, mut rx_a) = tokio::sync::watch::channel(false);
            let sent_a = execute_headless_wake_checked_for_channel(
                &reg_a,
                &entry,
                &foreign_sender,
                &ForeignWakeAuthSource::Trusted,
                Some(test_auth_witness()),
                &ReplyChannel::Group,
                91,
                1,
                "hello",
                Some(bin_dir.path().as_os_str()),
                &[],
                &[],
                1_000,
                &mut rx_a,
                |_| async { None },
                || {
                    let reg = Arc::clone(&reg_a_read);
                    let label = label_a.clone();
                    async move {
                        let mut locked = reg.lock().await;
                        if let Some(mut cur) = locked.get(&label).cloned() {
                            cur.group_id = "updated-group".to_string();
                            let _ = locked.upsert(cur).await;
                        }
                        false
                    }
                },
                |fresh| {
                    let seen_group_inner = Arc::clone(&seen_group_inner);
                    async move {
                        *seen_group_inner.lock().await = Some(fresh.group_id);
                        ForeignWakeDecision::Allow {
                            sender_user_id: None,
                            auth_source: ForeignWakeAuthSource::Trusted,
                            witness: test_auth_witness(),
                        }
                    }
                },
                |_| async {},
                |_, _, _| async { true },
            )
            .await;
            assert!(sent_a);
            assert_eq!(seen_group.lock().await.as_deref(), Some("updated-group"));

            // Subtest B: sub_agent_id re-enrolled while child runs -> fails closed without sending reply.
            let reg_b = Arc::new(Mutex::new(
                HarnessRegistry::load(dir.path().join("reauth-reenrol.json")).await,
            ));
            reg_b.lock().await.upsert(entry.clone()).await.unwrap();
            let reg_b_read = Arc::clone(&reg_b);
            let label_b = entry.label.clone();
            let reply_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let reply_called_inner = Arc::clone(&reply_called);
            let (_tx_b, mut rx_b) = tokio::sync::watch::channel(false);
            tracing::callsite::rebuild_interest_cache();
            let sent_b = execute_headless_wake_checked_for_channel(
                &reg_b,
                &entry,
                &foreign_sender,
                &ForeignWakeAuthSource::Trusted,
                Some(test_auth_witness()),
                &ReplyChannel::Dm {
                    daemon: foreign_sender.daemon_agent_id.clone(),
                    sub_agent: foreign_sender.sub_agent_id.clone(),
                },
                92,
                1,
                "hello",
                Some(bin_dir.path().as_os_str()),
                &[],
                &[],
                1_000,
                &mut rx_b,
                |_| async { None },
                || {
                    let reg = Arc::clone(&reg_b_read);
                    let label = label_b.clone();
                    async move {
                        let mut locked = reg.lock().await;
                        if let Some(mut cur) = locked.get(&label).cloned() {
                            cur.sub_agent_id = "ee".repeat(32);
                            let _ = locked.upsert(cur).await;
                        }
                        false
                    }
                },
                |_| async { panic!("reauthorize must not be called after sub_agent_id re-enrol") },
                |_| async {},
                |_, _, _| async move {
                    reply_called_inner.store(true, std::sync::atomic::Ordering::SeqCst);
                    true
                },
            )
            .await;
            assert!(!sent_b);
            assert!(!reply_called.load(std::sync::atomic::Ordering::SeqCst));
        });
    });

    let events = capture.events.lock().unwrap();
    let refused = events
        .iter()
        .find(|e| e.get("outcome").map(String::as_str) == Some("refused_harness_re_enrolled"))
        .expect("expected refused_harness_re_enrolled audit event");
    assert_eq!(refused.get("channel").map(String::as_str), Some("dm"));
}

#[test]
fn redact_foreign_auto_reply_handles_compact_json_and_preserves_indentation() {
    let raw_json = r#"{"api_key":"secret123","token":"tok456","status":"ok"}"#;
    let redacted_json = redact_foreign_auto_reply(raw_json, &[]);
    assert!(!redacted_json.contains("secret123"));
    assert!(!redacted_json.contains("tok456"));
    assert!(redacted_json.contains("\"status\":\"ok\""));
    assert!(redacted_json.contains("[redacted]"));

    let compact = "token:secret789\npassword:\"hunter2\"\nX-API-Key: headerval99";
    let redacted_compact = redact_foreign_auto_reply(compact, &[]);
    for forbidden in ["secret789", "hunter2", "headerval99"] {
        assert!(
            !redacted_compact.contains(forbidden),
            "leaked {forbidden:?} in: {redacted_compact}"
        );
    }

    let preserved = "    - bullet\n\tindented  code:  x = 1\n  Key: press enter";
    assert_eq!(redact_foreign_auto_reply(preserved, &[]), preserved);
}

#[tokio::test]
async fn cert_deferred_dm_not_suppressed_by_newer_group_wake_ack() {
    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("cert-defer-group-ack.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let dm_payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "deferred foreign dm",
    );
    let r1 = insert_dm_history_row(
        &rig.history,
        "defer-r1",
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        dm_payload,
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry, r1).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(exec.recorded.wakes.lock().unwrap().is_empty());

    // Newer group mention R2 > R1 wakes and advances the read cursor past R1.
    let r2 = insert_encrypted_mention_row(
        &rig.history,
        DM_TEST_GROUP,
        "group-r2",
        &rig.local_hex(),
        None,
        &rig.claude_sub_hex,
        "@claude newer group mention",
        now_ms + 1,
        now_ms + 1,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    let r2_u64 = u64::try_from(r2).unwrap();
    rig.inbox
        .ack_up_to(&rig.claude_sub_hex, r2_u64, x0x::dm::now_unix_ms())
        .unwrap();
    assert!(rig.inbox.get_cursor(&rig.claude_sub_hex).unwrap() >= u64::try_from(r1).unwrap());

    // Announce peer cert now: R1 must still wake even though cursor >= R2 > R1.
    let cert = rig.announce_and_bind(&peer).await;
    let cert_bytes = cert.to_storage_bytes().unwrap();
    let digest = *blake3::hash(&cert_bytes).as_bytes();
    let _ = rig
        .state
        .agent
        .verified_cert_tx
        .send(x0x::VerifiedCertificate {
            agent_id: peer.daemon_id,
            certificate: cert,
            digest,
        });

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 2).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 2);
    assert_eq!(wakes[0].body, "@claude newer group mention");
    assert_eq!(wakes[1].body, "deferred foreign dm");
}

#[tokio::test]
async fn dm_resend_same_request_id_new_timestamp_and_msg_id_wakes_once_and_acks_duplicate() {
    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("dm-dedupe-live.json");
    let mut reg = HarnessRegistry::load(harnesses_path.clone()).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let mut exec_inner = DmProdRecordedExecutor::new(Arc::clone(&rig.state));
    exec_inner.recorded.persist_in_flight = true;
    let exec = Arc::new(exec_inner);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "retry same request id",
    );
    let req_id = *b"req-live-resend1";
    let (row1, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload.clone(),
        b"signed-artifact-attempt-1".to_vec(),
        req_id,
        now_ms - 5_000,
        now_ms - 5_000,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    wait_for_cursor(&registry, row1).await;

    // Resend with the same logical_request_id but a re-signed artifact (new msg_id + sent_at_ms).
    let (row2, row2_msg_id) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"signed-artifact-attempt-2".to_vec(),
        req_id,
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    assert_ne!(row1, row2);
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry, row2).await;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "retry same request id");

    let persisted = read_wake_state_file(&wake_state_path_for(&harnesses_path)).unwrap();
    assert!(persisted.cursor >= Some(row2));

    let row2_u64 = u64::try_from(row2).unwrap();
    let acked = rig
        .inbox
        .acked_msg_ids_in_range(&rig.claude_sub_hex, row2_u64, row2_u64)
        .unwrap();
    assert!(
        acked.contains(&row2_msg_id),
        "skipped duplicate row {row2} ({row2_msg_id}) must be acked in rider_inbox"
    );
}

#[tokio::test]
async fn dm_resend_same_request_id_across_supervisor_restart_wakes_once_and_acks_duplicate() {
    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("dm-dedupe-restart.json");
    let mut reg = HarnessRegistry::load(harnesses_path.clone()).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry1 = Arc::new(Mutex::new(reg));
    let mut exec1_inner = DmProdRecordedExecutor::new(Arc::clone(&rig.state));
    exec1_inner.recorded.persist_in_flight = true;
    let exec1 = Arc::new(exec1_inner);
    let (shutdown_tx1, shutdown_rx1) = tokio::sync::watch::channel(false);

    let handle1 = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry1),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx: shutdown_rx1,
        executor: exec1.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "restart resend body",
    );
    let req_id = *b"req-restart-0001";
    let (row1, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload.clone(),
        b"restart-artifact-1".to_vec(),
        req_id,
        now_ms - 5_000,
        now_ms - 5_000,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_len(&exec1.recorded.wakes, &exec1.recorded.wake_notify, 1).await;
    wait_for_cursor(&registry1, row1).await;

    let _ = shutdown_tx1.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle1)
        .await
        .unwrap()
        .unwrap();

    // Clear discovery cache before supervisor #2 starts to verify startup seeding
    // does not depend on warm peer discovery state.
    rig.state
        .agent
        .identity_discovery_cache()
        .write()
        .await
        .clear();

    let registry2 = Arc::new(Mutex::new(
        HarnessRegistry::load(harnesses_path.clone()).await,
    ));
    let exec2 = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx2, shutdown_rx2) = tokio::sync::watch::channel(false);

    let handle2 = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry2),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx: shutdown_rx2,
        executor: exec2.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Re-announce peer after seeding has completed, then land the retry row.
    rig.announce_and_bind(&peer).await;
    let (row2, row2_msg_id) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"restart-artifact-2".to_vec(),
        req_id,
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry2, row2).await;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let _ = shutdown_tx2.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle2)
        .await
        .unwrap()
        .unwrap();

    assert!(exec2.recorded.wakes.lock().unwrap().is_empty());

    let persisted = read_wake_state_file(&wake_state_path_for(&harnesses_path)).unwrap();
    assert!(persisted.cursor >= Some(row2));

    let row2_u64 = u64::try_from(row2).unwrap();
    let acked = rig
        .inbox
        .acked_msg_ids_in_range(&rig.claude_sub_hex, row2_u64, row2_u64)
        .unwrap();
    assert!(
        acked.contains(&row2_msg_id),
        "skipped duplicate row {row2} ({row2_msg_id}) after restart must be acked in rider_inbox"
    );
}

#[tokio::test]
async fn grant_release_followed_by_live_retry_same_request_id_wakes_once_and_acks_duplicate() {
    let rig = DmWakeRig::new().await;
    let stranger = rig.foreign_peer();
    rig.announce_and_bind(&stranger).await;

    let harnesses_path = rig.dir.path().join("dm-dedupe-grant-release.json");
    let mut reg = HarnessRegistry::load(harnesses_path.clone()).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let mut exec_inner = DmProdRecordedExecutor::new(Arc::clone(&rig.state));
    exec_inner.recorded.persist_in_flight = true;
    let exec = Arc::new(exec_inner);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &stranger.user,
        &stranger.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "grant released then retried",
    );
    let req_id = *b"req-grant-live-1";
    let now_ms_u64 = x0x::dm::now_unix_ms();
    let pk_bytes = stranger.daemon_kp.public_key().as_bytes().to_vec();
    rig.state
        .dm_requests
        .enqueue(
            x0x::dm_requests::NewDmRequest {
                request_id: req_id,
                sender_agent_id: stranger.daemon_hex.clone(),
                sender_machine_id: stranger.machine_hex.clone(),
                sender_user_id: stranger.user_hex.clone(),
                origin_authenticated: true,
                sender_pubkey: pk_bytes,
                payload: payload.clone(),
                content_type: crate::server::routes::rider::RIDER_DM_CONTENT_TYPE.to_string(),
                received_at_ms: now_ms_u64,
                protocol_version: 2,
            },
            now_ms_u64,
        )
        .unwrap();

    let grant = rig
        .accept_grant(
            [0x7c; 32],
            Grantee::Agent(stranger.daemon_id),
            vec![rig.state.agent.agent_id(), rig.claude_sub.agent_id()],
            vec![ShareCap::Dm],
        )
        .await;
    let released = crate::server::routes::release_queued_dms_for_grant(
        &rig.state,
        &crate::server::rider_auth::ActorContext::Owner { durable: true },
        &grant,
    )
    .await;
    assert_eq!(released, 1);

    let committed_row1 = rig
        .history
        .query(&HistoryQuery {
            scope: Some(Scope::Dm(stranger.daemon_hex.clone())),
            limit: 10,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .next()
        .expect("grant release must commit a DM history row");
    assert_eq!(committed_row1.record.logical_request_id, Some(req_id));
    assert_eq!(
        committed_row1.record.ingress_sender_agent.as_deref(),
        Some(stranger.daemon_hex.as_str())
    );

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    wait_for_cursor(&registry, committed_row1.id).await;

    // Live retry arrives with signed_artifact + different msg_id and the same logical_request_id.
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let (row2, row2_msg_id) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &stranger.daemon_hex,
        &stranger.daemon_hex,
        &stranger.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"live-retry-signed-artifact".to_vec(),
        req_id,
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    assert_ne!(committed_row1.id, row2);
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry, row2).await;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "grant released then retried");

    let persisted = read_wake_state_file(&wake_state_path_for(&harnesses_path)).unwrap();
    assert!(persisted.cursor >= Some(row2));

    let row2_u64 = u64::try_from(row2).unwrap();
    let acked = rig
        .inbox
        .acked_msg_ids_in_range(&rig.claude_sub_hex, row2_u64, row2_u64)
        .unwrap();
    assert!(
        acked.contains(&row2_msg_id),
        "live retry row {row2} ({row2_msg_id}) after grant release must be acked in rider_inbox"
    );
}

#[tokio::test]
async fn dm_different_logical_request_ids_with_equal_bodies_wake_separately() {
    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("dm-distinct-req-ids.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "same body",
    );
    let (_row1, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload.clone(),
        b"distinct-artifact-1".to_vec(),
        *b"req-distinct-001",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let (row2, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"distinct-artifact-2".to_vec(),
        *b"req-distinct-002",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 2).await;
    wait_for_cursor(&registry, row2).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 2);
    assert_eq!(wakes[0].body, "same body");
    assert_eq!(wakes[1].body, "same body");
}

#[tokio::test]
async fn legacy_wake_state_json_loads_and_seeds_dm_dedupe_across_restart() {
    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "legacy wake-state seeded dm",
    );
    let req_id = *b"req-legacy-ws-01";
    let (row1, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload.clone(),
        b"legacy-ws-artifact-1".to_vec(),
        req_id,
        now_ms - 5_000,
        now_ms - 5_000,
        Direction::Inbound,
    );

    let harnesses_path = rig.dir.path().join("legacy-ws-seed.json");
    let wake_state_path = wake_state_path_for(&harnesses_path);
    let legacy_json = format!(r#"{{"cursor": {row1}, "wake_timestamps": {{}}}}"#);
    std::fs::write(&wake_state_path, legacy_json).unwrap();

    let mut reg = HarnessRegistry::load(harnesses_path.clone()).await;
    assert_eq!(reg.persisted_cursor(), Some(row1));
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(60)).await;

    let (row2, row2_msg_id) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"legacy-ws-artifact-2".to_vec(),
        req_id,
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry, row2).await;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    assert!(exec.recorded.wakes.lock().unwrap().is_empty());

    let persisted = read_wake_state_file(&wake_state_path).unwrap();
    assert!(persisted.cursor >= Some(row2));

    let row2_u64 = u64::try_from(row2).unwrap();
    let acked = rig
        .inbox
        .acked_msg_ids_in_range(&rig.claude_sub_hex, row2_u64, row2_u64)
        .unwrap();
    assert!(
        acked.contains(&row2_msg_id),
        "duplicate row {row2} ({row2_msg_id}) under legacy wake-state.json must be acked"
    );
}

#[tokio::test]
async fn skipped_duplicate_dm_acks_row_without_cancelling_earlier_in_flight_wake() {
    let rig = DmWakeRig::new().await;
    let peer = rig.foreign_peer();
    rig.announce_and_bind(&peer).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("dm-dedupe-delay-ack.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    let mut entry = rig.claude_entry();
    entry.wake_delay_secs = 1;
    reg.upsert(entry).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let mut exec_inner = DmProdRecordedExecutor::new(Arc::clone(&rig.state));
    exec_inner.recorded.persist_in_flight = true;
    let exec = Arc::new(exec_inner);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "delayed first delivery",
    );
    let req_id = *b"req-delay-ack-01";
    let (row1, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload.clone(),
        b"delay-ack-artifact-1".to_vec(),
        req_id,
        now_ms - 500,
        now_ms - 500,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry, row1).await;

    // Duplicate arrives while row1 is still waiting in its 1s wake_delay_secs window.
    let (row2, row2_msg_id) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"delay-ack-artifact-2".to_vec(),
        req_id,
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry, row2).await;

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "delayed first delivery");

    let row2_u64 = u64::try_from(row2).unwrap();
    let acked = rig
        .inbox
        .acked_msg_ids_in_range(&rig.claude_sub_hex, row2_u64, row2_u64)
        .unwrap();
    assert!(
        acked.contains(&row2_msg_id),
        "skipped duplicate row {row2} ({row2_msg_id}) must be acked without cancelling row1"
    );
}

#[tokio::test]
async fn quoted_auto_marker_inside_body_wakes_while_real_auto_headers_suppress() {
    for header in [
        "claude [auto]: done",
        "[auto]: done",
        "[auto] notice",
        "[auto]",
        "  [auto]: indented",
        "claude → @gemini [auto]: pong",
        "claude -> @gemini [auto]: pong",
    ] {
        assert!(
            is_auto_reply_body(header),
            "expected real auto-reply header to suppress: {header:?}"
        );
    }
    for quoted in [
        "please explain this log line: claude [auto]: done",
        "see the log: claude [auto]: x",
        "alice → @bob: check claude [auto]: done",
        "Look at: claude → @gemini [auto]: pong",
    ] {
        assert!(
            !is_auto_reply_body(quoted),
            "expected quoted auto marker inside text not to suppress: {quoted:?}"
        );
    }

    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.announce_and_bind(&peer).await;
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("quoted-auto-marker.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let quoted_body = "please explain this log line: claude [auto]: done";
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        quoted_body,
    );
    let req_id = *b"req-quoted-auto1";
    let (row1, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"quoted-auto-artifact-1".to_vec(),
        req_id,
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    wait_for_cursor(&registry, row1).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, quoted_body);
}

#[tokio::test]
async fn failed_owner_dm_wake_reports_failure_via_direct_dm_not_group() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.announce_and_bind(&peer).await;
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("owner-dm-fail-notice.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));

    let owner_sender = WakeSender {
        label: peer.daemon_hex.chars().take(12).collect(),
        reply_target: peer.daemon_hex.clone(),
        same_owner: true,
        daemon_agent_id: peer.daemon_hex.clone(),
        sub_agent_id: None,
    };
    let channel = ReplyChannel::Dm {
        daemon: peer.daemon_hex.clone(),
        sub_agent: None,
    };
    report_wake_failure_for_channel(
        &registry,
        exec.as_ref(),
        "claude",
        &owner_sender,
        &channel,
        WakeFailureKind::NonZeroExit,
        Some(1),
        "boom",
        None,
    )
    .await;

    let notices = exec.recorded.notices.lock().unwrap().clone();
    assert_eq!(notices.len(), 1);
    assert!(notices[0].owner_dm.is_none());
    assert!(
        notices[0].owner_direct_dm.is_some(),
        "same-owner DM without sub-agent must build an owner_direct_dm notice"
    );

    // Control: a foreign DM wake failure without sub-agent must not emit owner_dm or owner_direct_dm.
    let foreign_peer = rig.foreign_peer();
    let foreign_sender = WakeSender {
        label: foreign_peer.daemon_hex.chars().take(12).collect(),
        reply_target: foreign_peer.daemon_hex.clone(),
        same_owner: false,
        daemon_agent_id: foreign_peer.daemon_hex.clone(),
        sub_agent_id: None,
    };
    report_wake_failure_for_channel(
        &registry,
        exec.as_ref(),
        "claude",
        &foreign_sender,
        &ReplyChannel::Dm {
            daemon: foreign_peer.daemon_hex,
            sub_agent: None,
        },
        WakeFailureKind::Timeout,
        None,
        "foreign timeout",
        None,
    )
    .await;
    let all_notices = exec.recorded.notices.lock().unwrap().clone();
    assert_eq!(all_notices.len(), 2);
    assert!(all_notices[1].owner_dm.is_none());
    assert!(all_notices[1].owner_direct_dm.is_none());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let argv_log = rig.dir.path().join("owner_dm_notice_argv.log");
        let fake_x0x = rig.dir.path().join("fake_x0x_owner_dm_notice.sh");
        std::fs::write(
            &fake_x0x,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '{}'; done\nprintf '===END===\\n' >> '{}'\n",
                argv_log.display(),
                argv_log.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_x0x, std::fs::Permissions::from_mode(0o755)).unwrap();

        dispatch_wake_failure_notice(&fake_x0x, Some("alice"), notices[0].clone()).await;

        let logged = std::fs::read_to_string(&argv_log).unwrap_or_default();
        assert!(
            logged.contains("direct\nsend\n"),
            "expected direct send failure notice to owner daemon, got: {logged:?}"
        );
        assert!(
            logged.contains(&peer.daemon_hex),
            "expected peer daemon id in direct send notice, got: {logged:?}"
        );
        assert!(
            logged.contains("[auto] harness claude wake failed") && logged.contains("boom"),
            "expected failure detail in direct send notice, got: {logged:?}"
        );
        assert!(
            !logged.contains("harness\nsend\n"),
            "DM failure notice must never post to group: {logged:?}"
        );
    }
}

#[tokio::test]
async fn stale_dm_remains_unread_when_newer_dm_wakes_and_acks() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.announce_and_bind(&peer).await;
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("stale-dm-stays-unread.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let aged_payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "too old to wake",
    );
    let (aged_row, aged_msg_id) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        aged_payload,
        b"aged-dm-artifact-1".to_vec(),
        *b"req-aged-unread1",
        now_ms - i64::try_from(DM_WAKE_MAX_AGE_MS).unwrap() - 60_000,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry, aged_row).await;
    assert!(exec.recorded.wakes.lock().unwrap().is_empty());

    let fresh_payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "fresh wake",
    );
    let (fresh_row, fresh_msg_id) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        fresh_payload,
        b"fresh-dm-artifact-2".to_vec(),
        *b"req-fresh-wake02",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    let job = exec.jobs.lock().unwrap()[0].clone();
    assert_eq!(job.body, "fresh wake");

    assert!(
        send_reply_and_ack_for_channel(
            &rig.inbox,
            &rig.claude_sub_hex,
            job.row_id,
            Some(&job.row_msg_id),
            &job.reply_channel,
            || async { true },
        )
        .await
    );

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    let aged_u64 = u64::try_from(aged_row).unwrap();
    let fresh_u64 = u64::try_from(fresh_row).unwrap();
    let cursor = rig.inbox.get_cursor(&rig.claude_sub_hex).unwrap();
    assert!(
        cursor < aged_u64,
        "stale DM (row {aged_row}) must stay unread, but inbox cursor jumped to {cursor}"
    );
    let aged_acked = rig
        .inbox
        .acked_msg_ids_in_range(&rig.claude_sub_hex, aged_u64, aged_u64)
        .unwrap();
    assert!(
        !aged_acked.contains(&aged_msg_id),
        "stale DM (row {aged_row}) must not be per-message acked"
    );
    let fresh_acked = rig
        .inbox
        .acked_msg_ids_in_range(&rig.claude_sub_hex, fresh_u64, fresh_u64)
        .unwrap();
    assert!(
        fresh_acked.contains(&fresh_msg_id),
        "fresh DM (row {fresh_row}) must be acked after wake reply"
    );
}

#[tokio::test]
async fn cert_deferred_dm_survives_supervisor_restart_and_wakes_once_within_max_age() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("cert-deferred-restart.json");
    let mut reg1 = HarnessRegistry::load(harnesses_path.clone()).await;
    reg1.upsert(rig.claude_entry()).await.unwrap();
    let registry1 = Arc::new(Mutex::new(reg1));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));

    let (shutdown_tx1, shutdown_rx1) = tokio::sync::watch::channel(false);
    let handle1 = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry1),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx: shutdown_rx1,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "arrived before cert",
    );
    let (row1, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"cert-deferred-artifact-1".to_vec(),
        *b"req-cert-defer01",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry1, row1).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(exec.recorded.wakes.lock().unwrap().is_empty());

    // Restart supervisor before the sender certificate arrives.
    let _ = shutdown_tx1.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle1)
        .await
        .unwrap()
        .unwrap();

    let registry2 = Arc::new(Mutex::new(HarnessRegistry::load(harnesses_path).await));
    let (shutdown_tx2, shutdown_rx2) = tokio::sync::watch::channel(false);
    let handle2 = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry2),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx: shutdown_rx2,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(60)).await;

    let cert = rig.announce_and_bind(&peer).await;
    let cert_bytes = cert.to_storage_bytes().unwrap();
    let digest = *blake3::hash(&cert_bytes).as_bytes();
    let _ = rig
        .state
        .agent
        .verified_cert_tx
        .send(x0x::VerifiedCertificate {
            agent_id: peer.daemon_id,
            certificate: cert,
            digest,
        });

    let woke = tokio::time::timeout(
        Duration::from_secs(2),
        wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1),
    )
    .await;

    let _ = shutdown_tx2.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle2)
        .await
        .unwrap()
        .unwrap();

    assert!(
        woke.is_ok(),
        "cert-deferred DM must survive supervisor restart and wake once verified"
    );
    let wakes = exec.recorded.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "arrived before cert");
}

#[tokio::test]
async fn cert_deferred_dm_expired_across_restart_does_not_wake() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("cert-deferred-expired-restart.json");
    let mut reg1 = HarnessRegistry::load(harnesses_path.clone()).await;
    reg1.upsert(rig.claude_entry()).await.unwrap();
    let registry1 = Arc::new(Mutex::new(reg1));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));

    let (shutdown_tx1, shutdown_rx1) = tokio::sync::watch::channel(false);
    let handle1 = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry1),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx: shutdown_rx1,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Nearly expired at first receipt (14m59.75s old) so it is deferred, then past 15m after restart.
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let max_age_ms = i64::try_from(DM_WAKE_MAX_AGE_MS).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "expired across restart",
    );
    let (row1, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"cert-deferred-expired-1".to_vec(),
        *b"req-cert-exp-001",
        now_ms - max_age_ms + 250,
        now_ms - max_age_ms + 250,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry1, row1).await;
    assert!(exec.recorded.wakes.lock().unwrap().is_empty());
    assert!(
        registry1
            .lock()
            .await
            .pending_unverified_dm_rows_snapshot()
            .iter()
            .any(|r| r.row_id == row1),
        "deferred DM within 15m must be persisted before restart"
    );

    let _ = shutdown_tx1.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle1)
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let registry2 = Arc::new(Mutex::new(HarnessRegistry::load(harnesses_path).await));
    let (shutdown_tx2, shutdown_rx2) = tokio::sync::watch::channel(false);
    let handle2 = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry2),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx: shutdown_rx2,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(60)).await;

    let cert = rig.announce_and_bind(&peer).await;
    let digest = *blake3::hash(&cert.to_storage_bytes().unwrap()).as_bytes();
    let _ = rig
        .state
        .agent
        .verified_cert_tx
        .send(x0x::VerifiedCertificate {
            agent_id: peer.daemon_id,
            certificate: cert,
            digest,
        });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let _ = shutdown_tx2.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle2)
        .await
        .unwrap()
        .unwrap();

    assert!(
        exec.recorded.wakes.lock().unwrap().is_empty(),
        "deferred DM past the 15-minute age limit must not wake after restart"
    );
}

async fn issue_claude_rider_actor(rig: &DmWakeRig) -> crate::server::rider_auth::ActorContext {
    let (_tok, record) = rig
        .state
        .rider_tokens
        .lock()
        .await
        .issue(
            rig.claude_sub_hex.clone(),
            vec![DM_TEST_GROUP.to_string()],
            Some("claude-test".to_string()),
            3_600,
            "00".repeat(32),
            None,
            None,
            unix_now_secs(),
            vec![
                "inbox:read".to_string(),
                "dm:read".to_string(),
                "dm:send".to_string(),
            ],
        )
        .await
        .unwrap();
    crate::server::rider_auth::ActorContext::Rider {
        sub_agent_id: record.sub_agent_id,
        token_id: record.token_id,
        token_hash: record.token_hash,
        groups: record.groups,
        scopes: record.scopes,
        stores: Vec::new(),
    }
}

async fn issue_claude_rider_actor_at(
    rig: &DmWakeRig,
    now_unix: u64,
    ttl_secs: u64,
) -> crate::server::rider_auth::ActorContext {
    let (_tok, record) = rig
        .state
        .rider_tokens
        .lock()
        .await
        .issue(
            rig.claude_sub_hex.clone(),
            vec![DM_TEST_GROUP.to_string()],
            Some("claude-test".to_string()),
            ttl_secs,
            "00".repeat(32),
            None,
            None,
            now_unix,
            vec![
                "inbox:read".to_string(),
                "dm:read".to_string(),
                "dm:send".to_string(),
            ],
        )
        .await
        .unwrap();
    crate::server::rider_auth::ActorContext::Rider {
        sub_agent_id: record.sub_agent_id,
        token_id: record.token_id,
        token_hash: record.token_hash,
        groups: record.groups,
        scopes: record.scopes,
        stores: Vec::new(),
    }
}

async fn fetch_unread_inbox_items(
    rig: &DmWakeRig,
    actor: &crate::server::rider_auth::ActorContext,
) -> Vec<serde_json::Value> {
    let params: crate::server::routes::rider::RiderInboxParams =
        serde_json::from_value(serde_json::json!({})).unwrap();
    let resp = crate::server::routes::rider::rider_inbox(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(actor.clone()),
        axum::extract::Query(params),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    body["items"].as_array().unwrap().clone()
}

fn decode_item_body(item: &serde_json::Value) -> String {
    let raw = BASE64.decode(item["body_b64"].as_str().unwrap()).unwrap();
    String::from_utf8(raw).unwrap()
}

#[tokio::test]
async fn stale_dm_remains_unread_after_group_mention_wake_until_rider_acks() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.announce_and_bind(&peer).await;
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;
    let claude = issue_claude_rider_actor(&rig).await;

    let harnesses_path = rig.dir.path().join("stale-dm-group-mention.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let too_old_ms = now_ms - i64::try_from(DM_WAKE_MAX_AGE_MS).unwrap() - 60_000;
    let sender_sub = AgentKeypair::generate().unwrap();
    let (aged_row, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        signed_rider_dm_payload(
            &peer.user,
            &peer.daemon_hex,
            &sender_sub,
            &rig.claude_sub_hex,
            "stale dm before group mention",
        ),
        b"aged-dm-before-mention-artifact".to_vec(),
        *b"req-aged-mention",
        too_old_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry, aged_row).await;
    assert!(exec.recorded.wakes.lock().unwrap().is_empty());
    let before_items = fetch_unread_inbox_items(&rig, &claude).await;
    assert_eq!(
        before_items
            .iter()
            .map(decode_item_body)
            .collect::<Vec<_>>(),
        vec!["stale dm before group mention".to_string()]
    );

    let mention_row = insert_encrypted_mention_row(
        &rig.history,
        DM_TEST_GROUP,
        "fresh-group-mention",
        &rig.local_hex(),
        None,
        &rig.claude_sub_hex,
        "@claude please check",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    let job = exec.jobs.lock().unwrap()[0].clone();
    assert!(!job.reply_channel.is_dm());
    assert!(
        send_reply_and_ack_for_channel(
            &rig.inbox,
            &rig.claude_sub_hex,
            job.row_id,
            Some(&job.row_msg_id),
            &job.reply_channel,
            || async { true },
        )
        .await
    );

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    assert!(
        rig.inbox.get_cursor(&rig.claude_sub_hex).unwrap() >= u64::try_from(mention_row).unwrap(),
        "normal group mention wake must still advance the inbox cursor"
    );

    let after_group_items = fetch_unread_inbox_items(&rig, &claude).await;
    assert_eq!(
        after_group_items
            .iter()
            .map(decode_item_body)
            .collect::<Vec<_>>(),
        vec!["stale dm before group mention".to_string()],
        "stale DM must remain unread after group-mention ack"
    );
    assert_eq!(
        after_group_items[0]["acked"].as_bool(),
        Some(false),
        "held stale DM must serialize with acked=false"
    );

    let ack_req: crate::server::routes::rider::RiderAckRequest =
        serde_json::from_value(serde_json::json!({ "up_to_id": aged_row })).unwrap();
    let ack_resp = crate::server::routes::rider::rider_inbox_ack(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(claude.clone()),
        Json(ack_req),
    )
    .await;
    assert_eq!(ack_resp.status(), StatusCode::OK);
    assert!(
        fetch_unread_inbox_items(&rig, &claude).await.is_empty(),
        "rider's own ack must release the held stale DM"
    );
}

#[tokio::test]
async fn stale_duplicate_of_woken_dm_is_acked_not_held() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.announce_and_bind(&peer).await;
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("stale-dup-woken-dm.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "are you there?",
    );
    let (first_row, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload.clone(),
        b"fresh-dup-artifact-1".to_vec(),
        *b"req-dup-stale-01",
        now_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    let job = exec.jobs.lock().unwrap()[0].clone();
    assert_eq!(job.row_id, u64::try_from(first_row).unwrap());
    assert!(
        send_reply_and_ack_for_channel(
            &rig.inbox,
            &rig.claude_sub_hex,
            job.row_id,
            Some(&job.row_msg_id),
            &job.reply_channel,
            || async { true },
        )
        .await
    );

    let too_old_ms = now_ms - i64::try_from(DM_WAKE_MAX_AGE_MS).unwrap() - 60_000;
    let (late_row, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"aged-dup-artifact-2".to_vec(),
        *b"req-dup-stale-01",
        too_old_ms,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry, late_row).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(exec.recorded.wakes.lock().unwrap().len(), 1);
    assert!(
        rig.inbox
            .unread_holds(&rig.claude_sub_hex)
            .unwrap()
            .is_empty(),
        "stale duplicate of an already-woken DM must not be held unread"
    );
    let late_u64 = u64::try_from(late_row).unwrap();
    assert!(
        rig.inbox
            .is_row_acked(&rig.claude_sub_hex, late_u64)
            .unwrap(),
        "stale duplicate row must be marked read"
    );
}

#[tokio::test]
async fn already_acked_stale_dm_on_live_scan_is_not_held_unread() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.announce_and_bind(&peer).await;
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;
    let claude = issue_claude_rider_actor(&rig).await;

    let harnesses_path = rig.dir.path().join("l1-acked-stale-dm.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let stale_ms = now_ms - i64::try_from(DM_WAKE_MAX_AGE_MS).unwrap() - 60_000;
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "already acked stale dm",
    );
    let (stale_dm_row, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"l1-acked-stale-artifact".to_vec(),
        *b"req-l1-ackd-stl1",
        stale_ms,
        now_ms,
        Direction::Inbound,
    );

    // Rider explicitly acks up_to_id = stale_dm_row before the supervisor scans it.
    let ack_req: crate::server::routes::rider::RiderAckRequest =
        serde_json::from_value(serde_json::json!({ "up_to_id": stale_dm_row })).unwrap();
    let ack_resp = crate::server::routes::rider::rider_inbox_ack(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(claude.clone()),
        Json(ack_req),
    )
    .await;
    assert_eq!(ack_resp.status(), StatusCode::OK);

    // Let the supervisor scan past it.
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry, stale_dm_row).await;

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    assert!(
        rig.inbox
            .unread_holds(&rig.claude_sub_hex)
            .unwrap()
            .is_empty(),
        "already-acked stale DM must not be re-held as unread"
    );
    assert!(
        fetch_unread_inbox_items(&rig, &claude).await.is_empty(),
        "already-acked stale DM must not appear in inbox"
    );
}

#[tokio::test]
async fn cert_deferred_dm_expired_across_restart_stays_unread_after_group_ack() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;
    let claude = issue_claude_rider_actor(&rig).await;

    let harnesses_path = rig.dir.path().join("cert-deferred-expired-hold.json");
    let mut reg1 = HarnessRegistry::load(harnesses_path.clone()).await;
    reg1.upsert(rig.claude_entry()).await.unwrap();
    let registry1 = Arc::new(Mutex::new(reg1));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));

    let (shutdown_tx1, shutdown_rx1) = tokio::sync::watch::channel(false);
    let handle1 = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry1),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx: shutdown_rx1,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let max_age_ms = i64::try_from(DM_WAKE_MAX_AGE_MS).unwrap();
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "expired across restart",
    );
    let (row1, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"cert-deferred-expired-hold-1".to_vec(),
        *b"req-cert-hold-01",
        now_ms - max_age_ms + 250,
        now_ms,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_cursor(&registry1, row1).await;
    assert!(
        registry1
            .lock()
            .await
            .pending_unverified_dm_rows_snapshot()
            .iter()
            .any(|r| r.row_id == row1),
        "deferred DM within 15m must be persisted before restart"
    );

    let _ = shutdown_tx1.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle1)
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;

    let registry2 = Arc::new(Mutex::new(HarnessRegistry::load(harnesses_path).await));
    let (shutdown_tx2, shutdown_rx2) = tokio::sync::watch::channel(false);
    let handle2 = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry2),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx: shutdown_rx2,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(60)).await;

    let cert = rig.announce_and_bind(&peer).await;
    let digest = *blake3::hash(&cert.to_storage_bytes().unwrap()).as_bytes();
    let _ = rig
        .state
        .agent
        .verified_cert_tx
        .send(x0x::VerifiedCertificate {
            agent_id: peer.daemon_id,
            certificate: cert,
            digest,
        });

    let now_after = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let mention_row = insert_encrypted_mention_row(
        &rig.history,
        DM_TEST_GROUP,
        "mention-after-restart-expire",
        &rig.local_hex(),
        None,
        &rig.claude_sub_hex,
        "@claude wake now",
        now_after,
        now_after,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    let job = exec.jobs.lock().unwrap()[0].clone();
    assert!(!job.reply_channel.is_dm());
    assert!(
        send_reply_and_ack_for_channel(
            &rig.inbox,
            &rig.claude_sub_hex,
            job.row_id,
            Some(&job.row_msg_id),
            &job.reply_channel,
            || async { true },
        )
        .await
    );

    let _ = shutdown_tx2.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle2)
        .await
        .unwrap()
        .unwrap();

    assert!(
        rig.inbox.get_cursor(&rig.claude_sub_hex).unwrap() >= u64::try_from(mention_row).unwrap()
    );
    let unread = fetch_unread_inbox_items(&rig, &claude).await;
    assert_eq!(
        unread.iter().map(decode_item_body).collect::<Vec<_>>(),
        vec!["expired across restart".to_string()],
        "deferred DM that expired across restart must stay unread after group ack"
    );
    assert_eq!(unread[0]["acked"].as_bool(), Some(false));
}

#[tokio::test]
async fn owner_direct_dm_wake_failure_notice_states_dm_was_delivered() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.announce_and_bind(&peer).await;
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

    let harnesses_path = rig.dir.path().join("owner-direct-dm-fail-delivered.json");
    let mut reg = HarnessRegistry::load(harnesses_path).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));

    let owner_sender = WakeSender {
        label: peer.daemon_hex.chars().take(12).collect(),
        reply_target: peer.daemon_hex.clone(),
        same_owner: true,
        daemon_agent_id: peer.daemon_hex.clone(),
        sub_agent_id: None,
    };
    let direct_channel = ReplyChannel::Dm {
        daemon: peer.daemon_hex.clone(),
        sub_agent: None,
    };
    report_wake_failure_for_channel(
        &registry,
        exec.as_ref(),
        "claude",
        &owner_sender,
        &direct_channel,
        WakeFailureKind::NonZeroExit,
        Some(3),
        "model overloaded",
        None,
    )
    .await;

    let notices = exec.recorded.notices.lock().unwrap().clone();
    assert_eq!(notices.len(), 1);
    let (_target, notice_text) = notices[0]
        .owner_direct_dm
        .as_ref()
        .expect("owner direct DM notice must be built");
    assert!(
        notice_text.starts_with(
            "[auto] harness claude wake failed (non_zero_exit, exit_code=3): model overloaded"
        ),
        "unexpected prefix: {notice_text}"
    );
    assert!(
        notice_text.contains("delivered"),
        "notice must state DM was delivered: {notice_text}"
    );
    assert!(
        notice_text.contains("wake failed"),
        "notice must state wake failed: {notice_text}"
    );
    assert!(
        !notice_text.contains("unread"),
        "notice must not claim unread state: {notice_text}"
    );
    assert!(
        is_auto_reply_body(notice_text),
        "notice must remain an auto reply: {notice_text}"
    );

    report_wake_restart_retry_for_channel(
        &registry,
        exec.as_ref(),
        "claude",
        &owner_sender,
        &direct_channel,
    )
    .await;
    let notices = exec.recorded.notices.lock().unwrap().clone();
    assert_eq!(notices.len(), 2);
    let (_, retry_text) = notices[1].owner_direct_dm.as_ref().unwrap();
    assert!(
        !retry_text.contains("delivered"),
        "restart retry notice must keep its existing text: {retry_text}"
    );

    let rider_sub_hex = hex::encode(AgentKeypair::generate().unwrap().agent_id().as_bytes());
    let rider_sender = WakeSender {
        label: rider_sub_hex.chars().take(12).collect(),
        reply_target: rider_sub_hex.clone(),
        same_owner: true,
        daemon_agent_id: peer.daemon_hex.clone(),
        sub_agent_id: Some(rider_sub_hex.clone()),
    };
    report_wake_failure_for_channel(
        &registry,
        exec.as_ref(),
        "claude",
        &rider_sender,
        &ReplyChannel::Dm {
            daemon: peer.daemon_hex.clone(),
            sub_agent: Some(rider_sub_hex),
        },
        WakeFailureKind::Timeout,
        None,
        "still failing",
        None,
    )
    .await;
    let notices = exec.recorded.notices.lock().unwrap().clone();
    assert_eq!(notices.len(), 3);
    assert!(notices[2].owner_direct_dm.is_none());
    let (_, _, rider_notice) = notices[2].owner_dm.as_ref().unwrap();
    assert!(
        !rider_notice.contains("Your DM was delivered"),
        "rider DM failure notice must remain unchanged: {rider_notice}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let bin_dir = rig.dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let failing_claude = bin_dir.join("claude");
        std::fs::write(
            &failing_claude,
            "#!/bin/sh\necho 'model overloaded' >&2\nexit 3\n",
        )
        .unwrap();
        std::fs::set_permissions(&failing_claude, std::fs::Permissions::from_mode(0o755)).unwrap();

        let argv_log = rig.dir.path().join("owner-direct-dm-x0x.log");
        let fake_x0x = bin_dir.join("x0x");
        std::fs::write(
            &fake_x0x,
            format!(
                "#!/bin/sh\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\" >> '{}'; done\nprintf '===END===\\n' >> '{}'\n",
                argv_log.display(),
                argv_log.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_x0x, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut entry = rig.claude_entry();
        entry.bin_path = Some(failing_claude.display().to_string());
        let mut reg2 =
            HarnessRegistry::load(rig.dir.path().join("owner-direct-dm-fail-exec.json")).await;
        reg2.upsert(entry.clone()).await.unwrap();
        let registry2 = Arc::new(Mutex::new(reg2));

        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        execute_headless_wake_with_x0x_bin_for_channel(
            &rig.state,
            &registry2,
            &entry,
            &owner_sender,
            None,
            &ForeignWakeAuthSource::Unknown,
            None,
            101,
            "msg-owner-fail-101",
            101,
            1,
            "status please",
            &direct_channel,
            shutdown_rx,
            &fake_x0x,
        )
        .await;

        let logged = std::fs::read_to_string(&argv_log).unwrap_or_default();
        assert!(logged.contains("direct\nsend\n"), "got: {logged:?}");
        assert!(logged.contains(&peer.daemon_hex), "got: {logged:?}");
        assert!(
            logged.contains("[auto] harness claude wake failed"),
            "got: {logged:?}"
        );
        assert!(logged.contains("exit_code=3"), "got: {logged:?}");
        assert!(logged.contains("delivered"), "got: {logged:?}");
        assert!(logged.contains("wake failed"), "got: {logged:?}");
        assert!(!logged.contains("harness\nsend\n"), "got: {logged:?}");
    }
}

#[tokio::test]
async fn in_flight_dm_expired_across_restart_stays_unread_after_group_ack() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.announce_and_bind(&peer).await;
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;
    let claude =
        issue_claude_rider_actor_at(&rig, unix_now_secs().saturating_sub(1_800), 7_200).await;

    let harnesses_path = rig.dir.path().join("in-flight-expired-hold.json");
    let now_unix = unix_now_secs();
    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let stale_ms = now_ms - i64::try_from(DM_WAKE_MAX_AGE_MS).unwrap() - 120_000;

    let sender_sub = AgentKeypair::generate().unwrap();
    let sender_sub_hex = hex::encode(sender_sub.agent_id().as_bytes());
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "expired in-flight dm",
    );
    let (dm_row, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"in-flight-expd-hold".to_vec(),
        *b"req-inflt-expd01",
        stale_ms,
        stale_ms,
        Direction::Inbound,
    );

    let mut reg = HarnessRegistry::load(harnesses_path.clone()).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    reg.advance_cursor(dm_row, now_unix).await.unwrap();
    reg.record_in_flight(
        InFlightWakeRecord {
            row_id: u64::try_from(dm_row).unwrap(),
            harness_label: "claude".to_string(),
            sender_id: sender_sub_hex.clone(),
            same_owner: true,
            sender_daemon_id: Some(peer.daemon_hex.clone()),
            sender_user_id: None,
            reply_channel: ReplyChannel::Dm {
                daemon: peer.daemon_hex.clone(),
                sub_agent: Some(sender_sub_hex),
            },
            attempts: 1,
            started_unix: now_unix.saturating_sub(IN_FLIGHT_RECORD_MAX_AGE_SECS + 120),
        },
        now_unix,
    )
    .await
    .unwrap();
    drop(reg);

    let registry = Arc::new(Mutex::new(HarnessRegistry::load(harnesses_path).await));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert!(
        exec.recorded.wakes.lock().unwrap().is_empty(),
        "expired in-flight DM must not trigger a wake on restart"
    );

    let now_after = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let mention_row = insert_encrypted_mention_row(
        &rig.history,
        DM_TEST_GROUP,
        "group-after-expired-inflight",
        &rig.local_hex(),
        None,
        &rig.claude_sub_hex,
        "@claude wake",
        now_after,
        now_after,
        Direction::Inbound,
    );
    let _ = rig.state.rider_wake_tx.send(());
    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    let job = exec.jobs.lock().unwrap()[0].clone();
    assert!(
        !job.reply_channel.is_dm(),
        "group mention must wake via group channel"
    );
    assert!(
        send_reply_and_ack_for_channel(
            &rig.inbox,
            &rig.claude_sub_hex,
            job.row_id,
            Some(&job.row_msg_id),
            &job.reply_channel,
            || async { true },
        )
        .await
    );

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    assert!(
        rig.inbox.get_cursor(&rig.claude_sub_hex).unwrap() >= u64::try_from(mention_row).unwrap(),
        "group mention must advance inbox cursor"
    );
    let unread = fetch_unread_inbox_items(&rig, &claude).await;
    assert_eq!(
        unread.iter().map(decode_item_body).collect::<Vec<_>>(),
        vec!["expired in-flight dm".to_string()],
        "expired in-flight DM must stay unread after group ack"
    );
    assert_eq!(unread[0]["acked"].as_bool(), Some(false));

    let ack_req: crate::server::routes::rider::RiderAckRequest =
        serde_json::from_value(serde_json::json!({ "up_to_id": dm_row })).unwrap();
    let ack_resp = crate::server::routes::rider::rider_inbox_ack(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(claude.clone()),
        Json(ack_req),
    )
    .await;
    assert_eq!(ack_resp.status(), StatusCode::OK);
    assert!(
        fetch_unread_inbox_items(&rig, &claude).await.is_empty(),
        "expired in-flight DM must be cleared after rider ack"
    );
}

#[tokio::test]
async fn restart_catchup_stale_dm_below_tip_stays_unread_after_group_ack() {
    let rig = DmWakeRig::new().await;
    let peer = rig.same_owner_peer();
    rig.announce_and_bind(&peer).await;
    rig.enroll_machine(peer.machine_id).await;
    rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;
    let claude =
        issue_claude_rider_actor_at(&rig, unix_now_secs().saturating_sub(1_800), 7_200).await;

    let harnesses_path = rig.dir.path().join("catchup-stale-dm-hold.json");
    let now_unix = unix_now_secs();

    let mut reg = HarnessRegistry::load(harnesses_path.clone()).await;
    reg.upsert(rig.claude_entry()).await.unwrap();
    reg.advance_cursor(0, now_unix).await.unwrap();
    drop(reg);

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    let stale_ms = now_ms - i64::try_from(DM_WAKE_MAX_AGE_MS).unwrap() - 120_000;
    let sender_sub = AgentKeypair::generate().unwrap();
    let payload = signed_rider_dm_payload(
        &peer.user,
        &peer.daemon_hex,
        &sender_sub,
        &rig.claude_sub_hex,
        "catchup stale dm",
    );
    let (stale_dm_row, _) = insert_dm_history_row_with_logical_request(
        &rig.history,
        &peer.daemon_hex,
        &peer.daemon_hex,
        &peer.machine_hex,
        crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
        payload,
        b"catchup-stale-dm-hold".to_vec(),
        *b"req-catchup-stl1",
        stale_ms,
        stale_ms,
        Direction::Inbound,
    );
    let mention_row = insert_encrypted_mention_row(
        &rig.history,
        DM_TEST_GROUP,
        "catchup-group-mention",
        &rig.local_hex(),
        None,
        &rig.claude_sub_hex,
        "@claude wake after stale",
        now_ms,
        now_ms,
        Direction::Inbound,
    );

    let registry = Arc::new(Mutex::new(HarnessRegistry::load(harnesses_path).await));
    let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
        history_store: Arc::clone(&rig.history),
        rider_inbox: Arc::clone(&rig.inbox),
        local_agent_hex: rig.local_hex(),
        registry: Arc::clone(&registry),
        wake_tx: rig.state.rider_wake_tx.clone(),
        shutdown_rx,
        executor: exec.clone(),
        queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
        busy_retry_deadline: Duration::from_secs(5),
        busy_retry_poll: Duration::from_millis(25),
        event_tx: tokio::sync::broadcast::channel(16).0,
        manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
    }));

    wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
    let job = exec.jobs.lock().unwrap()[0].clone();
    assert_eq!(
        job.row_id,
        u64::try_from(mention_row).unwrap(),
        "stale DM must not wake; only the group mention should fire"
    );
    assert!(
        !job.reply_channel.is_dm(),
        "group mention must wake via group channel"
    );
    assert!(
        send_reply_and_ack_for_channel(
            &rig.inbox,
            &rig.claude_sub_hex,
            job.row_id,
            Some(&job.row_msg_id),
            &job.reply_channel,
            || async { true },
        )
        .await
    );

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();

    assert!(
        rig.inbox.get_cursor(&rig.claude_sub_hex).unwrap() >= u64::try_from(mention_row).unwrap(),
        "group mention must advance inbox cursor"
    );
    let unread = fetch_unread_inbox_items(&rig, &claude).await;
    assert_eq!(
        unread.iter().map(decode_item_body).collect::<Vec<_>>(),
        vec!["catchup stale dm".to_string()],
        "stale catchup DM must stay unread after group ack"
    );
    assert_eq!(unread[0]["acked"].as_bool(), Some(false));

    let ack_req: crate::server::routes::rider::RiderAckRequest =
        serde_json::from_value(serde_json::json!({ "up_to_id": stale_dm_row })).unwrap();
    let ack_resp = crate::server::routes::rider::rider_inbox_ack(
        State(Arc::clone(&rig.state)),
        axum::extract::Extension(claude.clone()),
        Json(ack_req),
    )
    .await;
    assert_eq!(ack_resp.status(), StatusCode::OK);
    assert!(
        fetch_unread_inbox_items(&rig, &claude).await.is_empty(),
        "stale catchup DM must be cleared after rider ack"
    );
}

/// Runs the real wake code against a fake `pi` whose `--version` output is the file `version`.
#[cfg(unix)]
struct PiScriptExecutor {
    prod: ProdWakeExecutor,
    replied: Arc<std::sync::Mutex<Vec<String>>>,
    refused: Arc<std::sync::Mutex<Vec<String>>>,
    changed: Arc<tokio::sync::Notify>,
    enqueue_evidence_busy: AtomicBool,
    worker_evidence_busy: AtomicBool,
}

#[cfg(unix)]
#[async_trait::async_trait]
impl WakeActionExecutor for PiScriptExecutor {
    async fn execute_wake(
        &self,
        registry: &Arc<Mutex<HarnessRegistry>>,
        job: &WakeJob,
        auth_witness: Option<crate::harness_adapter::AuthorizedForeignSender>,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        let inbox = &self.prod.state.rider_inbox;
        let sent = execute_headless_wake_checked_for_channel_with_owner(
            registry,
            &job.entry,
            &job.sender,
            job.sender_user_id.as_deref(),
            None,
            &job.foreign_auth_source,
            auth_witness,
            &job.reply_channel,
            job.row_id,
            job.attempt,
            &job.body,
            Some(OsStr::new("/usr/bin:/bin")),
            &[],
            &[],
            unix_now_secs(),
            &mut shutdown_rx,
            |_| async { None },
            || {
                is_wake_row_already_read(
                    inbox,
                    &job.entry.sub_agent_id,
                    job.row_id,
                    job.read_cursor_threshold,
                )
            },
            |entry| async move { self.prod.authorize_foreign_wake(&entry, &job.sender).await },
            |_| async {},
            |_, _, _| {
                send_reply_and_ack_for_channel(
                    inbox,
                    &job.entry.sub_agent_id,
                    job.row_id,
                    Some(&job.row_msg_id),
                    &job.reply_channel,
                    || async { true },
                )
            },
        )
        .await;
        let log = if sent { &self.replied } else { &self.refused };
        log.lock().unwrap().push(job.body.clone());
        self.changed.notify_one();
    }

    async fn send_failure_notice(&self, _notice: WakeFailureNotice) {}

    async fn is_same_owner_author(&self, author_agent_hex: &str) -> bool {
        self.prod.is_same_owner_author(author_agent_hex).await
    }

    async fn authorize_foreign_wake(
        &self,
        entry: &LocalHarnessEntry,
        sender: &WakeSender,
    ) -> ForeignWakeDecision {
        if self.worker_evidence_busy.load(Ordering::SeqCst) {
            return ForeignWakeDecision::Deny {
                reason: REFUSED_EVIDENCE_BUSY,
            };
        }
        self.prod.authorize_foreign_wake(entry, sender).await
    }

    async fn authorize_foreign_wake_for_enqueue(
        &self,
        entry: &LocalHarnessEntry,
        sender: &WakeSender,
    ) -> ForeignWakeDecision {
        if self.enqueue_evidence_busy.load(Ordering::SeqCst) {
            return ForeignWakeDecision::Deny {
                reason: REFUSED_EVIDENCE_BUSY,
            };
        }
        self.prod
            .authorize_foreign_wake_for_enqueue(entry, sender)
            .await
    }

    async fn verify_dm_wake_row(
        &self,
        row: &StoredRecord,
        target_sub_agent_id: &str,
    ) -> DmWakeCandidateOutcome {
        self.prod.verify_dm_wake_row(row, target_sub_agent_id).await
    }
}

#[cfg(unix)]
struct RefusedWakeRig {
    dm: DmWakeRig,
    peer: DmPeer,
    sender_sub: AgentKeypair,
    entry: LocalHarnessEntry,
    exec: Arc<PiScriptExecutor>,
    busy_retry_deadline: Duration,
}

#[cfg(unix)]
struct RunningLoop {
    registry: Arc<Mutex<HarnessRegistry>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

#[cfg(unix)]
impl RunningLoop {
    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), self.handle)
            .await
            .unwrap()
            .unwrap();
    }
}

#[cfg(unix)]
impl RefusedWakeRig {
    async fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;

        let dm = DmWakeRig::new().await;
        let peer = dm.foreign_peer();
        dm.set_contact(peer.daemon_id, TrustLevel::Trusted).await;
        dm.announce_and_bind(&peer).await;
        let bin = dm.dir.path().join("pi");
        let version = dm.dir.path().join("version");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then exec cat '{}'; fi\necho ok\n",
                version.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut entry = dm.claude_entry();
        entry.label = "pi".to_string();
        entry.bin = "pi".to_string();
        entry.bin_path = Some(bin.display().to_string());
        let exec = Arc::new(PiScriptExecutor {
            prod: ProdWakeExecutor {
                state: Arc::clone(&dm.state),
            },
            replied: Arc::default(),
            refused: Arc::default(),
            changed: Arc::default(),
            enqueue_evidence_busy: false.into(),
            worker_evidence_busy: false.into(),
        });
        let rig = Self {
            dm,
            peer,
            sender_sub: AgentKeypair::generate().unwrap(),
            entry,
            exec,
            busy_retry_deadline: Duration::from_secs(5),
        };
        rig.install("0.81.0");
        rig
    }

    fn install(&self, version: &str) {
        let staged = self.dm.dir.path().join("version.staged");
        std::fs::write(&staged, version).unwrap();
        std::fs::rename(staged, self.dm.dir.path().join("version")).unwrap();
    }

    fn break_version_probe(&self) {
        std::fs::remove_file(self.dm.dir.path().join("version")).unwrap();
    }

    fn path(&self) -> PathBuf {
        self.dm.dir.path().join("refused.json")
    }

    async fn start(&self) -> RunningLoop {
        let mut reg = HarnessRegistry::load(self.path()).await;
        if reg.get("pi").is_none() {
            reg.upsert(self.entry.clone()).await.unwrap();
        }
        let registry = Arc::new(Mutex::new(reg));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
            history_store: Arc::clone(&self.dm.history),
            rider_inbox: Arc::clone(&self.dm.inbox),
            local_agent_hex: self.dm.local_hex(),
            registry: Arc::clone(&registry),
            wake_tx: self.dm.state.rider_wake_tx.clone(),
            shutdown_rx,
            executor: self.exec.clone(),
            queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
            busy_retry_deadline: self.busy_retry_deadline,
            busy_retry_poll: Duration::from_millis(25),
            event_tx: tokio::sync::broadcast::channel(16).0,
            manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
        }));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while registry.lock().await.persisted_cursor().is_none() {
            assert!(tokio::time::Instant::now() < deadline, "no initial cursor");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        RunningLoop {
            registry,
            shutdown_tx,
            handle,
        }
    }

    fn send_dm(&self, body: &str, sent_at_ms: i64) -> u64 {
        let row = insert_dm_history_row(
            &self.dm.history,
            body,
            &self.peer.daemon_hex,
            &self.peer.daemon_hex,
            &self.peer.machine_hex,
            crate::server::routes::rider::RIDER_DM_CONTENT_TYPE,
            signed_rider_dm_payload(
                &self.peer.user,
                &self.peer.daemon_hex,
                &self.sender_sub,
                &self.entry.sub_agent_id,
                body,
            ),
            sent_at_ms,
            i64::try_from(x0x::dm::now_unix_ms()).unwrap(),
            Direction::Inbound,
        );
        let _ = self.dm.state.rider_wake_tx.send(());
        u64::try_from(row).unwrap()
    }

    fn send_mention(&self, body: &str) -> u64 {
        let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
        let row = insert_encrypted_mention_row(
            &self.dm.history,
            DM_TEST_GROUP,
            body,
            &self.peer.daemon_hex,
            None,
            &self.entry.sub_agent_id,
            body,
            now_ms,
            now_ms,
            Direction::Inbound,
        );
        let _ = self.dm.state.rider_wake_tx.send(());
        u64::try_from(row).unwrap()
    }

    async fn wait_refused(&self, expected: usize) {
        wait_for_len(&self.exec.refused, &self.exec.changed, expected).await;
    }

    async fn wait_replied(&self, expected: &[&str]) {
        wait_for_len(&self.exec.replied, &self.exec.changed, expected.len()).await;
        assert_eq!(*self.exec.replied.lock().unwrap(), expected);
    }

    /// Moves every sender charge out of the burst window, as if that time had passed.
    async fn pass_burst_window(&self, run: &RunningLoop) {
        let mut registry = run.registry.lock().await;
        let registry = &mut *registry;
        for senders in registry
            .foreign_sender_agent_wake_timestamps
            .values_mut()
            .chain(registry.foreign_sender_user_wake_timestamps.values_mut())
        {
            for charged in senders.values_mut().flatten() {
                *charged -= FOREIGN_SENDER_BURST_WINDOW_SECS + 1;
            }
        }
    }

    /// Has five DMs of one sender refused, one more than the burst limit.
    async fn refuse_five(&self, run: &RunningLoop) {
        for body in ["1", "2", "3", "4"] {
            self.send_dm(body, now_ms());
        }
        self.wait_refused(4).await;
        self.wait_idle(run).await;
        self.pass_burst_window(run).await;
        self.send_dm("5", now_ms());
        self.wait_refused(5).await;
        self.wait_idle(run).await;
    }

    async fn wait_parked(&self, run: &RunningLoop, expected: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let registry = run.registry.lock().await;
            if registry.refused_wakes.len() == expected && registry.released_wakes.is_empty() {
                return;
            }
            drop(registry);
            assert!(tokio::time::Instant::now() < deadline, "rows not parked");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Waits until the worker of `run` has finished every wake it started.
    async fn wait_idle(&self, run: &RunningLoop) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !run.registry.lock().await.active.is_empty() {
            assert!(tokio::time::Instant::now() < deadline, "worker still busy");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

#[cfg(unix)]
fn now_ms() -> i64 {
    i64::try_from(x0x::dm::now_unix_ms()).unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn refused_dms_stay_unread_and_wake_again_after_re_enrolment() {
    let rig = RefusedWakeRig::new().await;
    let claude = issue_claude_rider_actor(&rig.dm).await;
    let run = rig.start().await;
    let bodies = ["first", "second", "third"];
    for body in bodies {
        rig.send_dm(body, now_ms());
    }
    rig.wait_refused(3).await;
    rig.wait_idle(&run).await;
    rig.dm
        .inbox
        .ack_up_to(&rig.entry.sub_agent_id, 1_000, x0x::dm::now_unix_ms())
        .unwrap();
    let unread: Vec<String> = fetch_unread_inbox_items(&rig.dm, &claude)
        .await
        .iter()
        .map(decode_item_body)
        .collect();
    assert_eq!(unread, bodies, "a refused DM is not read by a cursor move");

    rig.install("0.80.3");
    run.registry
        .lock()
        .await
        .upsert(rig.entry.clone())
        .await
        .unwrap();
    // Six attempts from one sender exceed the burst limit of four unless refused wakes are refunded.
    rig.wait_replied(&bodies).await;
    assert!(fetch_unread_inbox_items(&rig.dm, &claude).await.is_empty());
    run.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn wake_refused_by_a_failed_probe_is_retried_when_a_later_check_passes() {
    let rig = RefusedWakeRig::new().await;
    rig.break_version_probe();
    let run = rig.start().await;
    rig.send_dm("during outage", now_ms());
    rig.wait_refused(1).await;

    rig.install("0.80.3");
    rig.send_dm("after outage", now_ms());
    rig.wait_replied(&["after outage", "during outage"]).await;
    rig.wait_idle(&run).await;
    {
        let registry = run.registry.lock().await;
        assert!(registry.refused_wakes.is_empty() && registry.released_wakes.is_empty());
        assert_eq!(registry.wake_timestamps["pi"].len(), 2);
    }
    run.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn still_blocked_harness_refuses_a_released_wake_once_per_owner_change() {
    let rig = RefusedWakeRig::new().await;
    let run = rig.start().await;
    rig.send_dm("hello", now_ms());
    rig.wait_refused(1).await;
    for refusals in 2..=3 {
        rig.wait_idle(&run).await;
        run.registry
            .lock()
            .await
            .upsert(rig.entry.clone())
            .await
            .unwrap();
        rig.wait_refused(refusals).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(rig.exec.refused.lock().unwrap().len(), refusals);
    }
    run.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn refused_dm_that_was_read_or_is_too_old_does_not_wake_again() {
    let rig = RefusedWakeRig::new().await;
    let run = rig.start().await;
    let window_ms = i64::try_from(DM_WAKE_MAX_AGE_MS).unwrap();
    let read_row = rig.send_dm("read meanwhile", now_ms());
    rig.wait_refused(1).await;
    rig.send_dm("ages out", now_ms() - window_ms + 1_500);
    rig.wait_refused(2).await;
    rig.send_dm("still fresh", now_ms());
    rig.wait_refused(3).await;
    rig.wait_idle(&run).await;
    rig.dm
        .inbox
        .ack_up_to_and_release_holds(&rig.entry.sub_agent_id, read_row, x0x::dm::now_unix_ms())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1_600)).await;

    rig.install("0.80.3");
    run.registry
        .lock()
        .await
        .upsert(rig.entry.clone())
        .await
        .unwrap();
    rig.wait_replied(&["still fresh"]).await;
    rig.wait_idle(&run).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(*rig.exec.replied.lock().unwrap(), ["still fresh"]);
    run.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn refused_wakes_survive_a_restart_and_wake_only_the_refusing_harness() {
    let rig = RefusedWakeRig::new().await;
    let run = rig.start().await;
    let mention_row = rig.send_mention("@pi group question");
    rig.wait_refused(1).await;
    rig.send_dm("dm question", now_ms());
    rig.wait_refused(2).await;
    rig.wait_idle(&run).await;
    let mut other = rig.entry.clone();
    other.label = "pi-other".to_string();
    run.registry.lock().await.upsert(other).await.unwrap();
    run.stop().await;

    rig.install("0.80.3");
    let run = rig.start().await;
    rig.wait_replied(&["@pi group question", "dm question"])
        .await;
    rig.wait_idle(&run).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(rig.exec.replied.lock().unwrap().len(), 2);
    assert!(
        !rig.dm
            .inbox
            .unread_holds(&rig.entry.sub_agent_id)
            .unwrap()
            .contains(&mention_row),
        "an answered mention is no longer held unread"
    );
    run.stop().await;
    let state = std::fs::read_to_string(rig.path().with_file_name(WAKE_STATE_FILE)).unwrap();
    assert!(!state.contains("refused_wakes"), "{state}");
}

#[cfg(unix)]
#[tokio::test]
async fn refused_dm_over_the_burst_limit_stays_parked_until_a_later_wake() {
    let rig = RefusedWakeRig::new().await;
    let run = rig.start().await;
    rig.refuse_five(&run).await;

    rig.install("0.80.3");
    run.registry
        .lock()
        .await
        .upsert(rig.entry.clone())
        .await
        .unwrap();
    rig.wait_replied(&["1", "2", "3", "4"]).await;
    rig.wait_idle(&run).await;
    rig.wait_parked(&run, 1).await;

    rig.pass_burst_window(&run).await;
    rig.send_dm("6", now_ms());
    rig.wait_replied(&["1", "2", "3", "4", "6", "5"]).await;
    rig.wait_idle(&run).await;
    rig.wait_parked(&run, 0).await;
    run.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn restart_refunds_refused_dms_and_keeps_the_one_over_the_burst_limit() {
    let rig = RefusedWakeRig::new().await;
    let run = rig.start().await;
    rig.refuse_five(&run).await;
    run.stop().await;

    rig.install("0.80.3");
    let run = rig.start().await;
    rig.wait_replied(&["1", "2", "3", "4"]).await;
    rig.wait_idle(&run).await;
    rig.wait_parked(&run, 1).await;
    assert_eq!(run.registry.lock().await.wake_timestamps["pi"].len(), 4);
    run.stop().await;

    let run = rig.start().await;
    rig.wait_parked(&run, 1).await;
    assert_eq!(
        run.registry.lock().await.wake_timestamps["pi"].len(),
        4,
        "a refunded row is not refunded again"
    );
    rig.pass_burst_window(&run).await;
    rig.send_dm("6", now_ms());
    rig.wait_replied(&["1", "2", "3", "4", "6", "5"]).await;
    run.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn refused_dm_over_the_harness_budget_stays_parked() {
    let rig = RefusedWakeRig::new().await;
    let run = rig.start().await;
    rig.send_dm("hello", now_ms());
    rig.wait_refused(1).await;
    rig.wait_idle(&run).await;

    rig.install("0.80.3");
    {
        let mut registry = run.registry.lock().await;
        let used = vec![unix_now_secs(); rig.entry.max_wakes_per_hour + 1];
        registry.wake_timestamps.insert("pi".to_string(), used);
        registry.upsert(rig.entry.clone()).await.unwrap();
    }
    rig.wait_parked(&run, 1).await;
    {
        let mut registry = run.registry.lock().await;
        registry.wake_timestamps.clear();
        registry.upsert(rig.entry.clone()).await.unwrap();
    }
    rig.wait_replied(&["hello"]).await;
    run.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn refused_dm_stays_parked_while_the_evidence_store_is_busy() {
    for at_enqueue in [true, false] {
        let rig = RefusedWakeRig::new().await;
        let busy = if at_enqueue {
            &rig.exec.enqueue_evidence_busy
        } else {
            &rig.exec.worker_evidence_busy
        };
        let run = rig.start().await;
        rig.send_dm("hello", now_ms());
        rig.wait_refused(1).await;
        rig.wait_idle(&run).await;

        rig.install("0.80.3");
        busy.store(true, Ordering::SeqCst);
        run.registry
            .lock()
            .await
            .upsert(rig.entry.clone())
            .await
            .unwrap();
        rig.wait_parked(&run, 1).await;
        assert!(rig.exec.replied.lock().unwrap().is_empty());

        busy.store(false, Ordering::SeqCst);
        rig.send_dm("later", now_ms());
        rig.wait_replied(&["later", "hello"]).await;
        rig.wait_idle(&run).await;
        rig.wait_parked(&run, 0).await;
        run.stop().await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn refused_dm_stays_parked_when_the_harness_is_busy_past_the_retry_deadline() {
    let mut rig = RefusedWakeRig::new().await;
    rig.busy_retry_deadline = Duration::from_millis(80);
    let run = rig.start().await;
    rig.send_dm("hello", now_ms());
    rig.wait_refused(1).await;
    rig.wait_idle(&run).await;

    rig.install("0.80.3");
    {
        let mut registry = run.registry.lock().await;
        registry.active.insert("pi".to_string(), None);
        registry.upsert(rig.entry.clone()).await.unwrap();
    }
    rig.wait_parked(&run, 1).await;
    assert!(rig.exec.replied.lock().unwrap().is_empty());

    run.registry.lock().await.release_wake("pi");
    rig.send_dm("later", now_ms());
    rig.wait_replied(&["later", "hello"]).await;
    rig.wait_idle(&run).await;
    rig.wait_parked(&run, 0).await;
    run.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn refused_dm_does_not_wake_after_foreign_wake_was_off() {
    let rig = RefusedWakeRig::new().await;
    let run = rig.start().await;
    rig.send_dm("before", now_ms());
    rig.wait_refused(1).await;
    rig.wait_idle(&run).await;

    rig.install("0.80.3");
    {
        let mut registry = run.registry.lock().await;
        let mut off = rig.entry.clone();
        off.allow_foreign_wake = false;
        assert!(registry.upsert(off).await.unwrap());
        registry.upsert(rig.entry.clone()).await.unwrap();
    }
    rig.send_dm("after", now_ms());
    rig.wait_replied(&["after"]).await;
    rig.wait_idle(&run).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(*rig.exec.replied.lock().unwrap(), ["after"]);
    run.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn restart_drops_refused_wakes_of_a_harness_with_foreign_wake_off() {
    let rig = RefusedWakeRig::new().await;
    let run = rig.start().await;
    rig.send_dm("hello", now_ms());
    rig.wait_refused(1).await;
    rig.wait_idle(&run).await;
    let mut off = rig.entry.clone();
    off.auto_wake = false;
    run.registry.lock().await.upsert(off).await.unwrap();
    run.stop().await;
    let path = rig.path().with_file_name(WAKE_STATE_FILE);
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("refused_wakes"));

    let registry = HarnessRegistry::load(rig.path()).await;
    assert!(registry.refused_wakes.is_empty() && registry.released_wakes.is_empty());
    assert!(!std::fs::read_to_string(&path)
        .unwrap()
        .contains("refused_wakes"));
}

#[cfg(unix)]
#[tokio::test]
async fn released_wakes_are_drained_when_no_harness_has_auto_wake() {
    let mut rig = RefusedWakeRig::new().await;
    rig.entry.auto_wake = false;
    let run = rig.start().await;
    {
        let mut registry = run.registry.lock().await;
        registry.released_wakes.push(RefusedWakeRow {
            row_id: 1,
            harness_label: "pi".to_string(),
            group_id: None,
            sender_daemon_id: rig.peer.daemon_hex.clone(),
            sender_user_id: None,
            refused_unix: unix_now_secs(),
            refunded: true,
        });
        registry.wakes_released.notify_one();
    }
    rig.wait_parked(&run, 0).await;
    run.stop().await;
}

#[test]
fn queued_rider_dm_wire_sent_at_ms_suppresses_stale_wake_and_wakes_when_fresh() {
    use tracing_subscriber::prelude::*;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let capture = AuditEventCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());

    tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let rig = DmWakeRig::new().await;
            let peer = rig.foreign_peer();
            rig.announce_and_bind(&peer).await;
            rig.set_contact(peer.daemon_id, TrustLevel::Trusted).await;

            let harnesses_path = rig.dir.path().join("queued-sent-at.json");
            let mut reg = HarnessRegistry::load(harnesses_path).await;
            reg.upsert(rig.claude_entry()).await.unwrap();
            let registry = Arc::new(Mutex::new(reg));
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let exec = Arc::new(DmProdRecordedExecutor::new(Arc::clone(&rig.state)));
            let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
                history_store: Arc::clone(&rig.history),
                rider_inbox: Arc::clone(&rig.inbox),
                local_agent_hex: rig.local_hex(),
                registry: Arc::clone(&registry),
                wake_tx: rig.state.rider_wake_tx.clone(),
                shutdown_rx,
                executor: exec.clone(),
                queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
                busy_retry_deadline: Duration::from_secs(5),
                busy_retry_poll: Duration::from_millis(25),
                event_tx: tokio::sync::broadcast::channel(16).0,
                manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
            }));
            tokio::time::sleep(Duration::from_millis(40)).await;

            let sender_sub = AgentKeypair::generate().unwrap();
            let now_ms = x0x::dm::now_unix_ms();

            let stale_authored_ms = now_ms - DM_WAKE_MAX_AGE_MS - 120_000;
            let mut stale_env: crate::server::routes::rider::RiderDmEnvelope =
                serde_json::from_slice(&signed_rider_dm_payload(
                    &peer.user,
                    &peer.daemon_hex,
                    &sender_sub,
                    &rig.claude_sub_hex,
                    "queued while offline for 17m",
                ))
                .unwrap();
            stale_env.sent_at_ms = Some(stale_authored_ms);
            let stale_payload = serde_json::to_vec(&stale_env).unwrap();
            let stale_rec = x0x::dm_inbox::tests::build_inbound_dm_history_record_for_test(
                &peer.daemon_kp,
                peer.machine_id,
                [0x51; 16],
                now_ms,
                &stale_payload,
            );
            assert_eq!(
                stale_rec.sent_at_ms,
                i64::try_from(stale_authored_ms).unwrap(),
                "inbound history ingest must use inner wire sent_at_ms over fresh retry outer timestamp"
            );
            rig.history.insert(&stale_rec).unwrap();
            let stale_row_id = rig
                .history
                .query(&HistoryQuery {
                    scope: Some(Scope::Dm(peer.daemon_hex.clone())),
                    limit: 10,
                    ..Default::default()
                })
                .unwrap()
                .into_iter()
                .find(|r| r.record.msg_id == stale_rec.msg_id)
                .unwrap()
                .id;

            tracing::callsite::rebuild_interest_cache();
            let _ = rig.state.rider_wake_tx.send(());
            wait_for_cursor(&registry, stale_row_id).await;
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert!(
                exec.recorded.wakes.lock().unwrap().is_empty(),
                "stale queued DM (>15 min) must not wake harness"
            );

            let claude_actor =
                issue_claude_rider_actor_at(&rig, unix_now_secs().saturating_sub(1_800), 7_200)
                    .await;
            let unread_after_stale = fetch_unread_inbox_items(&rig, &claude_actor).await;
            assert_eq!(
                unread_after_stale
                    .iter()
                    .map(decode_item_body)
                    .collect::<Vec<_>>(),
                vec!["queued while offline for 17m".to_string()],
                "stale queued DM must still be delivered unread to /rider/inbox"
            );
            assert_eq!(
                unread_after_stale[0]["sent_at_ms"].as_i64(),
                Some(i64::try_from(stale_authored_ms).unwrap())
            );

            let fresh_authored_ms = now_ms - 120_000;
            let mut fresh_env: crate::server::routes::rider::RiderDmEnvelope =
                serde_json::from_slice(&signed_rider_dm_payload(
                    &peer.user,
                    &peer.daemon_hex,
                    &sender_sub,
                    &rig.claude_sub_hex,
                    "queued while offline for 2m",
                ))
                .unwrap();
            fresh_env.sent_at_ms = Some(fresh_authored_ms);
            let fresh_payload = serde_json::to_vec(&fresh_env).unwrap();
            let fresh_rec = x0x::dm_inbox::tests::build_inbound_dm_history_record_for_test(
                &peer.daemon_kp,
                peer.machine_id,
                [0x52; 16],
                now_ms,
                &fresh_payload,
            );
            assert_eq!(
                fresh_rec.sent_at_ms,
                i64::try_from(fresh_authored_ms).unwrap()
            );
            rig.history.insert(&fresh_rec).unwrap();
            let fresh_row_id = rig
                .history
                .query(&HistoryQuery {
                    scope: Some(Scope::Dm(peer.daemon_hex.clone())),
                    limit: 10,
                    ..Default::default()
                })
                .unwrap()
                .into_iter()
                .find(|r| r.record.msg_id == fresh_rec.msg_id)
                .unwrap()
                .id;

            let _ = rig.state.rider_wake_tx.send(());
            wait_for_len(&exec.recorded.wakes, &exec.recorded.wake_notify, 1).await;
            wait_for_cursor(&registry, fresh_row_id).await;

            let jobs = exec.jobs.lock().unwrap().clone();
            assert_eq!(jobs.len(), 1);
            assert_eq!(jobs[0].body, "queued while offline for 2m");

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .unwrap()
                .unwrap();
        });
    });

    let events = capture.events.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.get("outcome").map(String::as_str) == Some("stale_dm")
                && e.get("channel").map(String::as_str) == Some("dm")),
        "expected stale_dm audit event for >15 min queued DM"
    );
}
