#![cfg(test)]
//! #2474: the wake supervisor takes `same_owner` from owner trust
//! (ADR-0070 §1), not from "this daemon wrote the message".
//!
//! Before this change an agent of the same human on another daemon counted
//! as foreign. Foreign wake is off by default, so its mentions never woke a
//! harness.
//!
//! The supervisor tests use the recorded executor: its owner-trust answer is
//! a fixed set of daemon ids. The last tests run the production answer
//! against a real owner device set and a real evidence store.

use super::*;

const GROUP: &str = "g-2474";

struct Rig {
    _dir: tempfile::TempDir,
    history: Arc<x0x::history::Store>,
    inbox: Arc<crate::server::rider_inbox::RiderInboxStore>,
    harnesses_path: PathBuf,
    /// This daemon.
    local: String,
    /// A daemon of the same owner on another machine.
    own_remote: String,
    /// A daemon of another user.
    foreign: String,
    /// The local harness that the messages mention.
    target_sub: String,
    /// The rider that sends through `own_remote`.
    own_rider: String,
    /// The rider that sends through `foreign`.
    foreign_rider: String,
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let history = Arc::new(x0x::history::Store::open(&dir.path().join("history.db")).unwrap());
        let inbox = Arc::new(
            crate::server::rider_inbox::RiderInboxStore::open(&dir.path().join("rider_inbox.db"))
                .unwrap(),
        );
        let harnesses_path = dir.path().join(HARNESSES_FILE);
        Self {
            _dir: dir,
            history,
            inbox,
            harnesses_path,
            local: "11".repeat(32),
            own_remote: "22".repeat(32),
            foreign: "33".repeat(32),
            target_sub: "44".repeat(32),
            own_rider: "55".repeat(32),
            foreign_rider: "66".repeat(32),
        }
    }

    fn entry(&self, allow_foreign_wake: bool) -> LocalHarnessEntry {
        let mut entry = test_entry("claude", &self.target_sub, GROUP, allow_foreign_wake);
        entry.wake_delay_secs = 0;
        entry
    }

    /// An executor whose owner trust accepts `own_remote` only, and treats
    /// `foreign` as a trusted foreign contact when foreign wake is enabled.
    fn executor(&self) -> Arc<RecordedExecutor> {
        let executor = RecordedExecutor::default();
        executor
            .same_owner_authors
            .lock()
            .unwrap()
            .insert(self.own_remote.clone());
        executor
            .trusted_foreign_senders
            .lock()
            .unwrap()
            .insert(self.foreign.clone());
        Arc::new(executor)
    }

    fn spawn(
        &self,
        registry: &Arc<Mutex<HarnessRegistry>>,
        executor: &Arc<RecordedExecutor>,
    ) -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::broadcast::Sender<()>,
        tokio::sync::watch::Sender<bool>,
    ) {
        let (wake_tx, _) = tokio::sync::broadcast::channel(32);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(run_harness_supervisor_loop(SupervisorContext {
            history_store: Arc::clone(&self.history),
            rider_inbox: Arc::clone(&self.inbox),
            local_agent_hex: self.local.clone(),
            registry: Arc::clone(registry),
            wake_tx: wake_tx.clone(),
            shutdown_rx,
            executor: executor.clone(),
            queue_capacity: HARNESS_WAKE_QUEUE_CAPACITY,
            busy_retry_deadline: Duration::from_secs(5),
            busy_retry_poll: Duration::from_millis(25),
            event_tx: tokio::sync::broadcast::channel(16).0,
            manual_wake_alert_grace: MANUAL_WAKE_ALERT_GRACE,
        }));
        (handle, wake_tx, shutdown_tx)
    }

    /// A mention of the local harness that arrived from `daemon`.
    fn inbound_mention(&self, tag: &str, daemon: &str, rider: Option<&str>, body: &str) -> i64 {
        let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
        insert_encrypted_mention_row(
            &self.history,
            GROUP,
            tag,
            daemon,
            rider,
            &self.target_sub,
            body,
            now_ms,
            now_ms,
            Direction::Inbound,
        )
    }
}

async fn stop(handle: tokio::task::JoinHandle<()>, shutdown_tx: tokio::sync::watch::Sender<bool>) {
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn same_owner_daemon_wakes_a_strict_harness_and_another_users_daemon_does_not() {
    let rig = Rig::new();
    let mut reg = HarnessRegistry::load(rig.harnesses_path.clone()).await;
    reg.upsert(rig.entry(false)).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let executor = rig.executor();
    let (handle, wake_tx, shutdown_tx) = rig.spawn(&registry, &executor);
    tokio::time::sleep(Duration::from_millis(50)).await;

    rig.inbound_mention(
        "foreign-1",
        &rig.foreign,
        Some(&rig.foreign_rider),
        "from another user",
    );
    let own_row = rig.inbound_mention(
        "own-1",
        &rig.own_remote,
        Some(&rig.own_rider),
        "from my other machine",
    );
    let _ = wake_tx.send(());

    wait_for_len(&executor.wakes, &executor.wake_notify, 1).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    stop(handle, shutdown_tx).await;

    let wakes = executor.wakes.lock().unwrap().clone();
    assert_eq!(
        wakes.len(),
        1,
        "only the same-owner mention wakes: {wakes:?}"
    );
    assert_eq!(wakes[0].body, "from my other machine");
    assert_eq!(wakes[0].row_id, u64::try_from(own_row).unwrap());
    assert!(wakes[0].same_owner);
    assert_eq!(wakes[0].daemon_agent_id, rig.own_remote);
    assert_eq!(wakes[0].reply_target, rig.own_rider);

    let mut probes = executor.same_owner_probes.lock().unwrap().clone();
    probes.sort();
    assert_eq!(probes, vec![rig.own_remote.clone(), rig.foreign.clone()]);
}

#[tokio::test]
async fn another_users_daemon_stays_foreign_on_a_harness_that_takes_foreign_wakes() {
    let rig = Rig::new();
    let mut reg = HarnessRegistry::load(rig.harnesses_path.clone()).await;
    reg.upsert(rig.entry(true)).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let executor = rig.executor();
    let (handle, wake_tx, shutdown_tx) = rig.spawn(&registry, &executor);
    tokio::time::sleep(Duration::from_millis(50)).await;

    rig.inbound_mention(
        "foreign-1",
        &rig.foreign,
        Some(&rig.foreign_rider),
        "from another user",
    );
    rig.inbound_mention("own-1", &rig.own_remote, None, "from my other daemon");
    let _ = wake_tx.send(());

    wait_for_len(&executor.wakes, &executor.wake_notify, 2).await;
    stop(handle, shutdown_tx).await;

    let wakes = executor.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 2);
    let foreign = wakes
        .iter()
        .find(|w| w.body == "from another user")
        .unwrap();
    assert!(
        !foreign.same_owner,
        "another user's agent is never same-owner"
    );
    assert_eq!(foreign.daemon_agent_id, rig.foreign);
    let own = wakes
        .iter()
        .find(|w| w.body == "from my other daemon")
        .unwrap();
    assert!(own.same_owner);
    assert_eq!(own.daemon_agent_id, rig.own_remote);
    assert_eq!(own.reply_target, rig.own_remote);
}

#[tokio::test]
async fn owner_trust_is_asked_only_for_another_daemons_mention_of_a_local_harness() {
    let rig = Rig::new();
    let mut reg = HarnessRegistry::load(rig.harnesses_path.clone()).await;
    reg.upsert(rig.entry(false)).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let executor = rig.executor();
    let (handle, wake_tx, shutdown_tx) = rig.spawn(&registry, &executor);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let now_ms = i64::try_from(x0x::dm::now_unix_ms()).unwrap();
    insert_encrypted_mention_row(
        &rig.history,
        GROUP,
        "local-1",
        &rig.local,
        Some(&rig.own_rider),
        &rig.target_sub,
        "from a rider on this daemon",
        now_ms,
        now_ms,
        Direction::Outbound,
    );
    insert_encrypted_mention_row(
        &rig.history,
        GROUP,
        "elsewhere-1",
        &rig.foreign,
        None,
        &"77".repeat(32),
        "mentions a harness on another daemon",
        now_ms + 1,
        now_ms + 1,
        Direction::Inbound,
    );
    let _ = wake_tx.send(());

    wait_for_len(&executor.wakes, &executor.wake_notify, 1).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    stop(handle, shutdown_tx).await;

    let wakes = executor.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "from a rider on this daemon");
    assert!(wakes[0].same_owner);
    assert_eq!(wakes[0].daemon_agent_id, rig.local);
    assert!(executor.same_owner_probes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn failure_detail_goes_to_the_rider_on_the_same_owner_daemon_that_sent_it() {
    let rig = Rig::new();
    let mut entry = rig.entry(false);
    entry.max_wakes_per_hour = 1;
    entry.max_wakes_per_day = 10;
    let mut reg = HarnessRegistry::load(rig.harnesses_path.clone()).await;
    reg.upsert(entry).await.unwrap();
    let registry = Arc::new(Mutex::new(reg));
    let executor = rig.executor();
    let (handle, wake_tx, shutdown_tx) = rig.spawn(&registry, &executor);
    tokio::time::sleep(Duration::from_millis(50)).await;

    rig.inbound_mention("own-1", &rig.own_remote, Some(&rig.own_rider), "first");
    rig.inbound_mention("own-2", &rig.own_remote, Some(&rig.own_rider), "second");
    let _ = wake_tx.send(());

    wait_for_len(&executor.wakes, &executor.wake_notify, 1).await;
    wait_for_len(&executor.notices, &executor.notice_notify, 1).await;
    stop(handle, shutdown_tx).await;

    let notices = executor.notices.lock().unwrap().clone();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].sender_label, rig.own_rider);
    let (dm_daemon, dm_sub, dm_body) = notices[0].owner_dm.as_ref().unwrap();
    assert_eq!(dm_daemon, &rig.own_remote);
    assert_eq!(dm_sub, &rig.own_rider);
    assert!(dm_body.contains("rate_limited"));
}

/// A restart empties the discovery cache. The verdict taken when the wake
/// was queued must survive it, with the daemon that carried the sender.
#[tokio::test]
async fn restart_recovery_keeps_the_same_owner_verdict_and_the_senders_daemon() {
    let rig = Rig::new();
    let row = rig.inbound_mention(
        "own-1",
        &rig.own_remote,
        Some(&rig.own_rider),
        "queued before the restart",
    );
    let mut reg = HarnessRegistry::load(rig.harnesses_path.clone()).await;
    reg.upsert(rig.entry(false)).await.unwrap();
    reg.advance_cursor(row, unix_now_secs()).await.unwrap();
    reg.record_in_flight(
        InFlightWakeRecord {
            row_id: u64::try_from(row).unwrap(),
            harness_label: "claude".to_string(),
            sender_id: rig.own_rider.clone(),
            same_owner: true,
            sender_daemon_id: Some(rig.own_remote.clone()),
            sender_user_id: None,
            reply_channel: ReplyChannel::Group,
            attempts: 1,
            started_unix: unix_now_secs().saturating_sub(10),
        },
        unix_now_secs(),
    )
    .await
    .unwrap();

    let registry = Arc::new(Mutex::new(
        HarnessRegistry::load(rig.harnesses_path.clone()).await,
    ));
    // After the restart owner trust knows nobody yet.
    let executor = Arc::new(RecordedExecutor::default());
    let (handle, _wake_tx, shutdown_tx) = rig.spawn(&registry, &executor);

    wait_for_len(&executor.wakes, &executor.wake_notify, 1).await;
    stop(handle, shutdown_tx).await;

    let wakes = executor.wakes.lock().unwrap().clone();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].body, "queued before the restart");
    assert_eq!(wakes[0].attempt, 2);
    assert!(wakes[0].same_owner);
    assert_eq!(wakes[0].daemon_agent_id, rig.own_remote);
}

#[test]
fn in_flight_sender_uses_the_recorded_daemon_and_old_records_mean_this_daemon() {
    let local = "11".repeat(32);
    let own_remote = "22".repeat(32);
    let rider = "55".repeat(32);
    let record =
        |sender_id: &str, same_owner: bool, sender_daemon_id: Option<&str>| InFlightWakeRecord {
            row_id: 7,
            harness_label: "claude".to_string(),
            sender_id: sender_id.to_string(),
            same_owner,
            sender_daemon_id: sender_daemon_id.map(str::to_string),
            sender_user_id: None,
            reply_channel: ReplyChannel::Group,
            attempts: 1,
            started_unix: 1,
        };

    let remote_rider =
        resolve_in_flight_sender(&[], &record(&rider, true, Some(&own_remote)), &local);
    assert_eq!(remote_rider.daemon_agent_id, own_remote);
    assert_eq!(remote_rider.sub_agent_id.as_deref(), Some(rider.as_str()));
    assert_eq!(
        build_owner_dm(&remote_rider, Some("detail".to_string())),
        Some((own_remote.clone(), rider.clone(), "detail".to_string()))
    );

    let remote_daemon =
        resolve_in_flight_sender(&[], &record(&own_remote, true, Some(&own_remote)), &local);
    assert_eq!(remote_daemon.daemon_agent_id, own_remote);
    assert_eq!(remote_daemon.sub_agent_id, None);

    let old_record = resolve_in_flight_sender(&[], &record(&rider, true, None), &local);
    assert_eq!(old_record.daemon_agent_id, local);
    assert_eq!(old_record.sub_agent_id.as_deref(), Some(rider.as_str()));

    let foreign = resolve_in_flight_sender(&[], &record(&rider, false, Some(&own_remote)), &local);
    assert!(!foreign.same_owner);
    assert_eq!(foreign.daemon_agent_id, rider);
    assert_eq!(foreign.sub_agent_id, None);

    let stored: InFlightWakeRecord = serde_json::from_str(
        r#"{"row_id":7,"harness_label":"claude","sender_id":"aa","same_owner":true,"attempts":1,"started_unix":1}"#,
    )
    .unwrap();
    assert_eq!(stored.sender_daemon_id, None);
}

#[test]
fn same_owner_prompt_does_not_call_the_sender_local() {
    let prompt = build_wake_prompt("claude", "codex", "hello", true);
    assert!(prompt.contains("another agent owned by the same user"));
    assert!(!prompt.contains("another local agent"));
    assert!(!prompt.contains("UNTRUSTED"));
}

/// One remote daemon as the local owner trust sees it.
struct RemoteDaemon {
    agent_hex: String,
    agent_id: x0x::identity::AgentId,
    machine_id: x0x::identity::MachineId,
}

/// A daemon state with an owner and an owner device set, and no network.
struct Prod {
    dir: tempfile::TempDir,
    state: Arc<AppState>,
    devices: Arc<x0x::owner_sync::OwnerSyncStore>,
    owner: x0x::identity::UserKeypair,
    executor: ProdWakeExecutor,
}

impl Prod {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let owner = x0x::identity::UserKeypair::generate().unwrap();
        let (public, secret) = owner.to_bytes();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().unwrap())
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_user_key(x0x::identity::UserKeypair::from_bytes(&public, &secret).unwrap())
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
        let devices = Arc::new(
            x0x::owner_sync::OwnerSyncStore::load(&data_dir.join("devices"))
                .await
                .unwrap(),
        );
        state.agent.install_owner_device_store(Arc::clone(&devices));
        let executor = ProdWakeExecutor {
            state: Arc::clone(&state),
        };
        Self {
            dir,
            state,
            devices,
            owner,
            executor,
        }
    }

    async fn enroll(&self, machine_id: x0x::identity::MachineId) {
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

    /// A remote daemon that announced a certificate from `cert_signer`.
    async fn remote_daemon(
        &self,
        cert_signer: &x0x::identity::UserKeypair,
        bind: bool,
        enroll: bool,
    ) -> RemoteDaemon {
        let agent_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let machine_kp = x0x::identity::MachineKeypair::generate().unwrap();
        let agent_id = agent_kp.agent_id();
        let machine_id = machine_kp.machine_id();
        let cert = x0x::identity::AgentCertificate::issue(cert_signer, &agent_kp).unwrap();
        let now = unix_now_secs();

        let mut seen = crate::discovered_agent_fixture(0, now, &[], Some(cert_signer.user_id()));
        seen.agent_id = agent_id;
        seen.machine_id = machine_id;
        seen.agent_public_key = agent_kp.public_key().as_bytes().to_vec();
        seen.agent_certificate = Some(cert);
        self.state
            .agent
            .identity_discovery_cache()
            .write()
            .await
            .insert(agent_id, seen);
        if bind {
            x0x::dm_inbox::record_authenticated_machine_binding(
                &self.state.agent.authenticated_machine_bindings(),
                agent_id,
                machine_id,
                now,
            )
            .await;
        }
        if enroll {
            self.enroll(machine_id).await;
        }
        RemoteDaemon {
            agent_hex: hex::encode(agent_id.as_bytes()),
            agent_id,
            machine_id,
        }
    }

    /// A remote daemon that this daemon knows only from its evidence store:
    /// no authenticated binding and no discovery entry, as after a restart.
    async fn retained_daemon(
        &self,
        store: &x0x::peer_evidence::PeerEvidenceStore,
        cert_signer: &x0x::identity::UserKeypair,
        enroll: bool,
    ) -> RemoteDaemon {
        let agent_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let machine_kp = x0x::identity::MachineKeypair::generate().unwrap();
        let cert = x0x::identity::AgentCertificate::issue(cert_signer, &agent_kp).unwrap();
        let now_ms = x0x::dm::now_unix_ms();
        store
            .ingest(
                x0x::peer_evidence::record_with_certificate_for_test(
                    &agent_kp,
                    &machine_kp,
                    Some(&cert),
                    now_ms,
                    now_ms,
                ),
                x0x::peer_evidence::IngestSource::Hello,
                now_ms,
            )
            .unwrap();
        if enroll {
            self.enroll(machine_kp.machine_id()).await;
        }
        RemoteDaemon {
            agent_hex: hex::encode(agent_kp.agent_id().as_bytes()),
            agent_id: agent_kp.agent_id(),
            machine_id: machine_kp.machine_id(),
        }
    }
}

#[tokio::test]
async fn production_answer_is_owner_trust_for_the_authors_bound_machine() {
    let prod = Prod::new().await;
    let (state, executor) = (&prod.state, &prod.executor);
    let other_user = x0x::identity::UserKeypair::generate().unwrap();

    let own = prod.remote_daemon(&prod.owner, true, true).await;
    assert!(executor.is_same_owner_author(&own.agent_hex).await);
    assert!(
        executor
            .is_same_owner_author(&own.agent_hex.to_ascii_uppercase())
            .await
    );

    let foreign = prod.remote_daemon(&other_user, true, true).await;
    assert!(
        !executor.is_same_owner_author(&foreign.agent_hex).await,
        "a certificate from another user is never same-owner"
    );

    let unbound = prod.remote_daemon(&prod.owner, false, true).await;
    assert!(
        !executor.is_same_owner_author(&unbound.agent_hex).await,
        "no authority store names a machine for it: the discovery cache does not count"
    );

    let unenrolled = prod.remote_daemon(&prod.owner, true, false).await;
    assert!(
        !executor.is_same_owner_author(&unenrolled.agent_hex).await,
        "the machine is not in the owner device set"
    );

    let blocked = prod.remote_daemon(&prod.owner, true, true).await;
    assert!(executor.is_same_owner_author(&blocked.agent_hex).await);
    state
        .agent
        .contacts()
        .write()
        .await
        .set_trust(&blocked.agent_id, x0x::contacts::TrustLevel::Blocked);
    assert!(
        !executor.is_same_owner_author(&blocked.agent_hex).await,
        "Blocked wins over owner trust"
    );

    let moved = prod.remote_daemon(&prod.owner, true, true).await;
    x0x::dm_inbox::record_authenticated_machine_binding(
        &state.agent.authenticated_machine_bindings(),
        moved.agent_id,
        unenrolled.machine_id,
        unix_now_secs() + 1,
    )
    .await;
    assert!(
        !executor.is_same_owner_author(&moved.agent_hex).await,
        "the binding now names a machine that is not enrolled"
    );
    assert_ne!(moved.machine_id, unenrolled.machine_id);

    assert!(!executor.is_same_owner_author("not hex").await);
}

/// A restart empties the authenticated bindings and the discovery cache. The
/// evidence store keeps the machine and the certificate of a same-owner
/// daemon, so its wake is still a same-owner wake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_answer_reads_the_evidence_store_when_no_binding_exists() {
    let prod = Prod::new().await;
    let other_user = x0x::identity::UserKeypair::generate().unwrap();
    let evidence = prod.state.agent.peer_evidence();
    prod.state
        .agent
        .start_peer_evidence(
            prod.dir.path().join("evidence"),
            x0x::peer_evidence::EvidenceConfig::default(),
            Arc::new(|_| Some(true)),
        )
        .unwrap();
    assert!(evidence.wait(0).await);
    let store = evidence.store().unwrap();

    let own = prod.retained_daemon(&store, &prod.owner, true).await;
    assert!(prod.executor.is_same_owner_author(&own.agent_hex).await);

    let foreign = prod.retained_daemon(&store, &other_user, true).await;
    assert!(
        !prod.executor.is_same_owner_author(&foreign.agent_hex).await,
        "a retained record with another user's certificate"
    );
    let unenrolled = prod.retained_daemon(&store, &prod.owner, false).await;
    assert!(
        !prod
            .executor
            .is_same_owner_author(&unenrolled.agent_hex)
            .await,
        "a retained record for a machine that is not enrolled"
    );

    {
        let _held = store.hold_state_for_testing();
        assert!(
            !author_is_owner_trusted(&prod.state, &own.agent_hex, Duration::from_millis(120)).await,
            "a store that stays busy past the wait gives the foreign verdict"
        );
    }

    let held = store.hold_state_for_testing();
    let waiting = tokio::spawn({
        let state = Arc::clone(&prod.state);
        let author = own.agent_hex.clone();
        async move { author_is_owner_trusted(&state, &author, Duration::from_secs(30)).await }
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!waiting.is_finished(), "the verdict waits for the store");
    drop(held);
    assert!(waiting.await.unwrap());
}

#[tokio::test]
async fn busy_evidence_store_on_pair_eval_returns_false_without_blocking() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let prod = Prod::new().await;
    let evidence = prod.state.agent.peer_evidence();
    prod.state
        .agent
        .start_peer_evidence(
            prod.dir.path().join("evidence"),
            x0x::peer_evidence::EvidenceConfig::default(),
            Arc::new(|_| Some(true)),
        )
        .unwrap();
    assert!(evidence.wait(0).await);
    let store = evidence.store().unwrap();

    let own = prod.retained_daemon(&store, &prod.owner, true).await;
    x0x::dm_inbox::record_authenticated_machine_binding(
        &prod.state.agent.authenticated_machine_bindings(),
        own.agent_id,
        own.machine_id,
        unix_now_secs(),
    )
    .await;
    assert!(prod.executor.is_same_owner_author(&own.agent_hex).await);

    let ticks = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let ticker = tokio::spawn({
        let ticks = Arc::clone(&ticks);
        let done = Arc::clone(&done);
        async move {
            while !done.load(Ordering::Relaxed) {
                ticks.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    });

    let held = store.hold_state_for_testing();
    let verdict = tokio::time::timeout(
        Duration::from_secs(2),
        author_is_owner_trusted(&prod.state, &own.agent_hex, Duration::from_millis(120)),
    )
    .await;
    done.store(true, Ordering::Relaxed);
    ticker.await.unwrap();
    drop(held);

    assert_eq!(verdict, Ok(false));
    assert!(
        ticks.load(Ordering::Relaxed) >= 3,
        "busy evidence store must not block the async runtime"
    );
    assert!(prod.executor.is_same_owner_author(&own.agent_hex).await);
}

#[tokio::test]
async fn revocation_resync_hold_refuses_same_owner_author() {
    let prod = Prod::new().await;
    let evidence = prod.state.agent.peer_evidence();
    prod.state
        .agent
        .start_peer_evidence(
            prod.dir.path().join("evidence"),
            x0x::peer_evidence::EvidenceConfig::default(),
            Arc::new(|_| Some(true)),
        )
        .unwrap();
    assert!(evidence.wait(0).await);
    let store = evidence.store().unwrap();

    let bound_own = prod.remote_daemon(&prod.owner, true, true).await;
    let retained_own = prod.retained_daemon(&store, &prod.owner, true).await;
    assert!(
        prod.executor
            .is_same_owner_author(&bound_own.agent_hex)
            .await
    );
    assert!(
        prod.executor
            .is_same_owner_author(&retained_own.agent_hex)
            .await
    );

    *prod.state.agent.revocation_set().write().await =
        x0x::revocation::RevocationSet::quarantined_carrier(x0x::revocation::REVOCATION_CARRIER_V1);
    assert!(prod
        .state
        .agent
        .revocation_set()
        .read()
        .await
        .revocation_resync_required());

    assert!(
        !prod
            .executor
            .is_same_owner_author(&bound_own.agent_hex)
            .await
    );
    assert!(
        !prod
            .executor
            .is_same_owner_author(&retained_own.agent_hex)
            .await
    );

    let held = store.hold_state_for_testing();
    let verdict = tokio::time::timeout(
        Duration::from_millis(250),
        author_is_owner_trusted(&prod.state, &retained_own.agent_hex, Duration::from_secs(5)),
    )
    .await;
    drop(held);
    assert_eq!(verdict, Ok(false));

    *prod.state.agent.revocation_set().write().await = x0x::revocation::RevocationSet::new();
    assert!(
        prod.executor
            .is_same_owner_author(&bound_own.agent_hex)
            .await
    );
    assert!(
        prod.executor
            .is_same_owner_author(&retained_own.agent_hex)
            .await
    );
}
