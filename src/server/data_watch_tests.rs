#![cfg(test)]
//! Item 3.9b, granted-agent side: a watch survives restarts, failed sends and
//! busy evaluations, and ends only for a definite reason.

use super::*;
use crate::identity::{AgentKeypair, UserKeypair};
use crate::share_grant::data_read::DATA_READ_REPLY_DM_PREFIX;
use crate::share_grant::{DataAccess, ShareGrant, ShareGrantStore};

const GROUP: &str = "1094d1aa1094d1aa1094d1aa1094d1aa";
const STORE: &str = "scratch";

fn topic() -> String {
    crate::kv::encrypted::group_store_identity(GROUP, STORE).1
}

async fn test_state() -> (Arc<AppState>, tempfile::TempDir) {
    let (state, dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
        .await
        .expect("state");
    *registry(&state) = DataWatchRegistry::load(dir.path()).await;
    (state, dir)
}

async fn install_grants(state: &AppState, grantees: &[Grantee]) {
    let owner = UserKeypair::generate().expect("owner");
    let local = state.agent.agent_id();
    let now = now_ms() / 1000;
    let grants = Arc::new(ShareGrantStore::in_memory(local, Some(owner.user_id())));
    for grantee in grantees {
        let grant = ShareGrant::sign(
            &owner,
            rand::random(),
            *grantee,
            vec![local],
            vec![ShareCap::Data {
                group: GROUP.to_string(),
                store: STORE.to_string(),
                access: DataAccess::Ro,
            }],
            now - 30,
            now + 3_600,
        )
        .expect("sign");
        grants.accept(grant, now).await.expect("accept");
    }
    state.agent.install_share_grant_store(grants);
}

fn new_peer() -> (AgentId, MachineId) {
    (
        AgentKeypair::generate().expect("agent").agent_id(),
        MachineId(rand::random()),
    )
}

async fn watch(state: &AppState, peer: (AgentId, MachineId)) -> Option<bool> {
    apply_watch_request(state, GROUP, STORE, peer.0, peer.1, Some(true)).await
}

fn revisions_to(state: &AppState, to: AgentId) -> Vec<u64> {
    crate::server::data_read::test_seam::sent_by(state)
        .into_iter()
        .filter(|(sent_to, payload)| {
            *sent_to == to && payload.starts_with(DATA_READ_REPLY_DM_PREFIX)
        })
        .filter_map(|(_, payload)| DataChangedNotice::decode(&payload))
        .map(|notice| notice.revision)
        .collect()
}

async fn wait_revisions(state: &AppState, to: AgentId, count: usize) -> Vec<u64> {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let revisions = revisions_to(state, to);
            if revisions.len() >= count {
                return revisions;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("notices in time")
}

fn delivery(state: &AppState, agent: &AgentId) -> Option<Delivery> {
    Some(
        registry(state)
            .stores
            .get(&topic())?
            .watchers
            .get(agent)?
            .delivery,
    )
}

async fn wait_delivery(state: &AppState, agent: &AgentId, wanted: Option<Delivery>) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while delivery(state, agent) != wanted {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{wanted:?}, not {:?}", delivery(state, agent)));
}

async fn wait_parked(state: &AppState, agent: &AgentId) {
    wait_delivery(state, agent, Some(Delivery::Parked)).await;
}

/// Flush a change while no send can finish, so the notice of `peer` waits
/// where its grant, binding or registration can still change.
async fn flush_held(state: &Arc<AppState>, peer: AgentId) -> Arc<Semaphore> {
    let gate = crate::server::data_read::test_seam::hold_serves(state);
    assert!(!flush_store_change(state, &topic()).await);
    assert!(registry(state).outbox.in_flight.contains(&(topic(), peer)));
    gate
}

async fn wait_sends_done(state: &AppState) {
    let slots = Arc::clone(&registry(state).outbox.slots);
    let all = u32::try_from(MAX_NOTICE_SENDS).expect("slots");
    tokio::time::timeout(Duration::from_secs(20), async {
        drop(slots.acquire_many(all).await.expect("slots"));
        while !registry(state).outbox.in_flight.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("sends end");
}

fn spawn_forwarder(
    state: &Arc<AppState>,
) -> (
    tokio::sync::broadcast::Sender<crate::kv::KvStoreChanged>,
    tokio::task::JoinHandle<()>,
) {
    let (kv_tx, kv_rx) = tokio::sync::broadcast::channel(16);
    let task = tokio::spawn(
        crate::server::kv_change_events::forward_grant_data_invalidations(
            Arc::clone(state),
            kv_rx,
            Duration::from_millis(10),
            Duration::from_millis(10),
            state.shutdown_started.clone(),
        ),
    );
    (kv_tx, task)
}

/// WHY: after a grantor restart a passive grantee must be told to re-read
/// without asking, by a revision above every one it has seen, even when the
/// clock went back.
#[tokio::test]
async fn data_changed_watch_and_revision_survive_a_grantor_restart() {
    let (state, dir) = test_state().await;
    let peer = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0)]).await;
    assert_eq!(watch(&state, peer).await, Some(true));

    let ahead = now_ms() + 10 * REVISION_RESERVE;
    registry(&state).last_revision = ahead;
    assert!(!flush_store_change(&state, &topic()).await);
    let before = wait_revisions(&state, peer.0, 1).await;
    assert_eq!(before, vec![ahead + 1]);
    wait_parked(&state, &peer.0).await;

    *registry(&state) = DataWatchRegistry::load(dir.path()).await;
    let (_kv_tx, task) = spawn_forwarder(&state);
    let after = wait_revisions(&state, peer.0, 2).await;
    assert!(after[1] > before[0], "{after:?}");
    task.abort();
}

/// WHY: a grantee that was unreachable when a store changed is told when it
/// is seen again, by the forwarder alone.
#[tokio::test]
async fn data_changed_undelivered_notice_is_sent_again_when_the_grantee_is_seen() {
    let (state, _dir) = test_state().await;
    let peer = new_peer();
    let other = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0), Grantee::Agent(other.0)]).await;
    watch(&state, peer).await;
    watch(&state, other).await;
    let (kv_tx, task) = spawn_forwarder(&state);
    kv_tx
        .send(crate::kv::KvStoreChanged {
            topic: topic(),
            origin: crate::kv::KvChangeOrigin::Local,
        })
        .expect("change");
    let first = wait_revisions(&state, peer.0, 1).await;
    wait_parked(&state, &peer.0).await;
    wait_parked(&state, &other.0).await;

    state
        .agent
        .record_authenticated_binding_for_testing(peer.0, peer.1, now_ms() / 1000)
        .await;
    let again = wait_revisions(&state, peer.0, 2).await;
    assert_eq!(again[1], first[0], "the same change, not a new one");
    assert_eq!(revisions_to(&state, other.0).len(), 1);
    task.abort();
}

/// WHY: a busy evaluation keeps the watch and its owed notice, and its retry
/// must not notify a watcher that was already told.
#[tokio::test]
async fn data_changed_busy_watcher_is_retried_alone() {
    let (state, _dir) = test_state().await;
    let busy = new_peer();
    let ready = new_peer();
    install_grants(&state, &[Grantee::Agent(busy.0), Grantee::Agent(ready.0)]).await;
    watch(&state, busy).await;
    watch(&state, ready).await;

    crate::server::data_read::test_seam::set_busy(&state, busy.0, true);
    assert!(
        flush_store_change(&state, &topic()).await,
        "asks for a retry"
    );
    assert_eq!(delivery(&state, &busy.0), Some(Delivery::Queued));
    let told = wait_revisions(&state, ready.0, 1).await;
    assert!(deliver_queued(&state, &topic()).await);

    crate::server::data_read::test_seam::set_busy(&state, busy.0, false);
    assert!(!deliver_queued(&state, &topic()).await);
    assert_eq!(wait_revisions(&state, busy.0, 1).await, told);
    assert_eq!(revisions_to(&state, ready.0), told, "not told twice");
}

/// WHY: a watcher that cannot be evaluated for lack of evidence is kept; one
/// with no grant left is dropped, on disk too.
#[tokio::test]
async fn data_changed_watch_ends_only_for_a_definite_reason() {
    let (state, dir) = test_state().await;
    let peer = new_peer();
    let user = UserKeypair::generate().expect("user").user_id();
    install_grants(&state, &[Grantee::User(user)]).await;
    watch(&state, peer).await;
    flush_store_change(&state, &topic()).await;
    assert_eq!(delivery(&state, &peer.0), Some(Delivery::Held));
    assert!(revisions_to(&state, peer.0).is_empty());

    install_grants(&state, &[]).await;
    flush_store_change(&state, &topic()).await;
    assert_eq!(delivery(&state, &peer.0), None);
    let reloaded = DataWatchRegistry::load(dir.path()).await;
    assert!(!reloaded.is_topic_watched(&topic()));
}

/// WHY: a full store refuses a new watcher openly and never drops one in
/// silence; a watcher whose grant ended makes room.
#[tokio::test]
async fn data_changed_full_store_refuses_and_reuses_ended_watches() {
    let (state, _dir) = test_state().await;
    let peers: Vec<_> = (0..MAX_DATA_WATCHERS_PER_STORE)
        .map(|_| new_peer())
        .collect();
    let late = new_peer();
    let mut grantees: Vec<Grantee> = peers.iter().map(|p| Grantee::Agent(p.0)).collect();
    grantees.push(Grantee::Agent(late.0));
    install_grants(&state, &grantees).await;
    for peer in &peers {
        assert_eq!(watch(&state, *peer).await, Some(true));
    }
    assert_eq!(watch(&state, late).await, Some(false));
    assert!(peers.iter().all(|p| delivery(&state, &p.0).is_some()));

    install_grants(&state, &grantees[1..]).await;
    assert_eq!(watch(&state, late).await, Some(false), "no scan so soon");
    assert!(delivery(&state, &peers[0].0).is_some());

    tokio::time::pause();
    tokio::time::advance(PRUNE_COOLDOWN).await;
    tokio::time::resume();
    assert_eq!(watch(&state, late).await, Some(true));
    assert_eq!(delivery(&state, &peers[0].0), None);
    assert!(
        registry(&state).prune_after.is_none(),
        "a scan that freed a place may be repeated"
    );
}

/// WHY: DM admission writes the bindings, so a scan of a full registry must
/// not take their write lock once per watcher.
#[tokio::test]
async fn data_changed_scan_does_not_take_the_bindings_write_lock() {
    let (state, _dir) = test_state().await;
    let kept = new_peer();
    let rebound = new_peer();
    install_grants(&state, &[Grantee::Agent(kept.0), Grantee::Agent(rebound.0)]).await;
    for (peer, machine) in [(kept, kept.1), (rebound, MachineId(rand::random()))] {
        watch(&state, peer).await;
        state
            .agent
            .record_authenticated_binding_for_testing(peer.0, machine, now_ms() / 1000)
            .await;
    }
    let watches: Vec<WatchRef> = [kept, rebound]
        .iter()
        .filter_map(|peer| registry(&state).watch_ref(&(topic(), peer.0)))
        .collect();
    let bindings = state.agent.authenticated_machine_bindings();
    let reader = bindings.read().await;
    let found = tokio::time::timeout(Duration::from_secs(20), standings(&state, &watches))
        .await
        .expect("a reader of the bindings does not block the scan");
    drop(reader);
    assert!(matches!(
        found.as_slice(),
        [Standing::Covered(_), Standing::Unknown]
    ));
}

/// WHY: a request without `watch` comes from a downgraded grantee, which
/// must get no more notices.
#[tokio::test]
async fn data_changed_watch_ends_when_the_grantee_stops_asking() {
    let (state, _dir) = test_state().await;
    let peer = new_peer();
    watch(&state, peer).await;
    assert_eq!(
        apply_watch_request(&state, GROUP, STORE, peer.0, peer.1, None).await,
        None
    );
    assert!(!registry(&state).is_topic_watched(&topic()));
}

/// WHY: a decision about the old registration must not end, or mark as told,
/// a watch that was registered again while the decision was being made.
#[tokio::test]
async fn data_changed_reregistered_watch_survives_a_stale_decision() {
    let (state, _dir) = test_state().await;
    let old = new_peer();
    let new = (old.0, MachineId(rand::random()));
    install_grants(&state, &[Grantee::Agent(old.0)]).await;
    watch(&state, old).await;
    let contacts = state.agent.contacts();
    let mut held = contacts.write().await;
    held.add_machine(&old.0, crate::contacts::MachineRecord::new(new.1, None));
    held.set_identity_type(&old.0, crate::contacts::IdentityType::Pinned);
    assert!(held.pin_machine(&old.0, &new.1));

    let flush_state = Arc::clone(&state);
    let flush = tokio::spawn(async move { flush_store_change(&flush_state, &topic()).await });
    while delivery(&state, &old.0) != Some(Delivery::Queued) {
        tokio::task::yield_now().await;
    }
    assert_eq!(watch(&state, new).await, Some(true));
    assert!(!flush.is_finished(), "the decision waits for the contacts");
    drop(held);

    assert!(flush.await.expect("flush"), "the new watch is still owed");
    assert_eq!(delivery(&state, &new.0), Some(Delivery::Queued));
    assert!(revisions_to(&state, new.0).is_empty());
    assert!(!deliver_queued(&state, &topic()).await);
    assert_eq!(wait_revisions(&state, new.0, 1).await.len(), 1);
}

/// WHY: the fallback must be as strict as the grant evaluator: a grantee now
/// bound to another machine is not told, but its watch is kept.
#[tokio::test]
async fn data_changed_is_not_sent_to_a_grantee_bound_to_another_machine() {
    let (state, _dir) = test_state().await;
    let peer = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0)]).await;
    watch(&state, peer).await;
    state
        .agent
        .record_authenticated_binding_for_testing(
            peer.0,
            MachineId(rand::random()),
            now_ms() / 1000,
        )
        .await;
    assert!(!flush_store_change(&state, &topic()).await);
    assert_eq!(delivery(&state, &peer.0), Some(Delivery::Held));
    assert!(registry(&state).outbox.revisions.is_empty());
    assert!(revisions_to(&state, peer.0).is_empty());
}

/// WHY: a revoked granted agent has no authority left to announce changes.
#[tokio::test]
async fn data_changed_is_not_sent_by_a_revoked_agent() {
    let (state, _dir) = test_state().await;
    let peer = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0)]).await;
    watch(&state, peer).await;
    let me = state.agent.identity().agent_keypair();
    let now = now_ms() / 1000;
    let record = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Agent(me.agent_id()),
        me.public_key(),
        me.secret_key(),
        now,
        None,
    )
    .expect("sign revocation");
    assert!(state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert_at(record, None, now)
        .expect("insert revocation"));
    assert!(!flush_store_change(&state, &topic()).await);
    assert_eq!(delivery(&state, &peer.0), None);
    assert!(revisions_to(&state, peer.0).is_empty());
}

/// WHY: a change to a store with many unreachable grantees must not start a
/// send for each of them at once, and must still tell every one.
#[tokio::test]
async fn data_changed_sends_are_bounded_and_reach_every_watcher() {
    let (state, _dir) = test_state().await;
    let peers: Vec<_> = (0..MAX_NOTICE_SENDS * 2 + 3).map(|_| new_peer()).collect();
    let grantees: Vec<Grantee> = peers.iter().map(|p| Grantee::Agent(p.0)).collect();
    install_grants(&state, &grantees).await;
    for peer in &peers {
        watch(&state, *peer).await;
    }
    let gate = crate::server::data_read::test_seam::hold_serves(&state);
    let slots = Arc::clone(&registry(&state).outbox.slots);
    for _ in 0..2 {
        assert!(!flush_store_change(&state, &topic()).await);
        assert_eq!(slots.available_permits(), 0);
        assert!(registry(&state).outbox.revisions.len() <= peers.len());
    }
    assert!(peers.iter().all(|p| revisions_to(&state, p.0).is_empty()));

    let gone = peers[peers.len() - 1];
    apply_watch_request(&state, GROUP, STORE, gone.0, gone.1, None).await;
    let peers = &peers[..peers.len() - 1];

    gate.close();
    let last = registry(&state).last_revision;
    for peer in peers {
        tokio::time::timeout(Duration::from_secs(20), async {
            while revisions_to(&state, peer.0).last() != Some(&last) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("every watcher is told of the last change");
    }
    assert!(registry(&state).outbox.revisions.is_empty());
    assert!(
        revisions_to(&state, gone.0).is_empty(),
        "a watch that ended while its notice waited gets nothing"
    );
}

/// WHY: a revision that is not reserved on disk could be used again after a
/// restart, so it must not leave the daemon until the file can be written.
#[tokio::test]
async fn data_changed_waits_until_its_revision_is_reserved_on_disk() {
    let (state, dir) = test_state().await;
    let peer = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0)]).await;
    watch(&state, peer).await;
    let not_a_dir = dir.path().join("not-a-dir");
    std::fs::write(&not_a_dir, b"x").expect("write");
    let good = registry(&state).path.replace(not_a_dir.join(FILE_NAME));
    {
        let mut registry = registry(&state);
        registry.last_revision = registry.reserved_revision;
    }
    assert!(flush_store_change(&state, &topic()).await, "tried again");
    assert_eq!(delivery(&state, &peer.0), Some(Delivery::Queued));
    assert!(registry(&state).outbox.revisions.is_empty());
    assert!(revisions_to(&state, peer.0).is_empty());

    registry(&state).path = good;
    assert!(!deliver_queued(&state, &topic()).await);
    let sent = wait_revisions(&state, peer.0, 1).await;
    let reloaded = DataWatchRegistry::load(dir.path()).await;
    assert!(reloaded.last_revision >= sent[0]);
}

/// WHY: an unreachable grantee costs a send slot until the send times out. A
/// busy store must not pay that again on every change, and the grantee must
/// still get the newest revision when it is seen.
#[tokio::test]
async fn data_changed_offline_watchers_stay_parked_over_repeated_changes() {
    use crate::server::data_read::test_seam;
    let (state, _dir) = test_state().await;
    let online = new_peer();
    let offline: Vec<_> = (0..MAX_NOTICE_SENDS * 2).map(|_| new_peer()).collect();
    let grantees: Vec<Grantee> = offline
        .iter()
        .chain([&online])
        .map(|p| Grantee::Agent(p.0))
        .collect();
    install_grants(&state, &grantees).await;
    test_seam::set_online(&state, online.0);
    for peer in offline.iter().chain([&online]) {
        watch(&state, *peer).await;
    }
    for peer in &offline {
        apply_signal(&state, GranteeSignal::Lost(GranteeId::Machine(peer.1)));
    }
    for change in 1..=5 {
        assert!(!flush_store_change(&state, &topic()).await);
        assert_eq!(wait_revisions(&state, online.0, change).await.len(), change);
        for peer in &offline {
            wait_parked(&state, &peer.0).await;
        }
        wait_sends_done(&state).await;
    }
    for peer in &offline {
        assert_eq!(
            revisions_to(&state, peer.0).len(),
            1,
            "sent once, then parked"
        );
    }
    assert_eq!(registry(&state).next_retry(), None);

    let back = offline[0];
    let topics = apply_signal(&state, GranteeSignal::Seen(GranteeId::Machine(back.1)));
    assert_eq!(topics, HashSet::from([topic()]));
    assert!(!deliver_queued(&state, &topic()).await);
    let told = wait_revisions(&state, back.0, 2).await;
    assert_eq!(told[1], registry(&state).last_revision, "the newest change");
    assert_eq!(revisions_to(&state, offline[1].0).len(), 1);
}

/// WHY: one lost send does not show that a grantee is offline. One that stays
/// connected and does not poll gives no further sign, so the forwarder alone
/// must get the newest revision to it.
#[tokio::test]
async fn data_changed_failed_send_to_a_reachable_grantee_is_tried_again() {
    let (state, _dir) = test_state().await;
    let peer = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0)]).await;
    watch(&state, peer).await;
    let (kv_tx, task) = spawn_forwarder(&state);
    let change = || crate::kv::KvStoreChanged {
        topic: topic(),
        origin: crate::kv::KvChangeOrigin::Local,
    };
    kv_tx.send(change()).expect("change");
    let first = wait_revisions(&state, peer.0, 1).await;
    wait_parked(&state, &peer.0).await;
    crate::server::data_read::test_seam::set_online(&state, peer.0);
    kv_tx.send(change()).expect("change");
    let sent = wait_revisions(&state, peer.0, 2).await;
    assert!(sent[1] > first[0], "the newest change");
    wait_delivery(&state, &peer.0, Some(Delivery::Current)).await;
    wait_sends_done(&state).await;
    assert_eq!(sent[1], registry(&state).last_revision);
    assert_eq!(registry(&state).next_retry(), None);
    task.abort();
}

/// WHY: a grantee can go away without a sign of it. Its failed sends must back
/// off and end, and a later change must still try it, no sooner than the
/// longest interval. Once it is known to be offline nothing is tried.
#[tokio::test]
async fn data_changed_retries_of_a_failed_send_are_bounded() {
    let (state, _dir) = test_state().await;
    let peer = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0)]).await;
    watch(&state, peer).await;
    let retry_now = || async {
        let at = registry(&state).next_retry().expect("a retry is due");
        let topics = registry(&state).take_due_retries(at);
        assert_eq!(topics, HashSet::from([topic()]));
        assert!(!deliver_queued(&state, &topic()).await);
        wait_parked(&state, &peer.0).await;
        wait_sends_done(&state).await;
    };
    let failed_at = tokio::time::Instant::now();
    flush_store_change(&state, &topic()).await;
    wait_parked(&state, &peer.0).await;
    wait_sends_done(&state).await;
    for seconds in [1, 2, 4, 8, 16, 32] {
        let at = registry(&state).next_retry().expect("a retry is due");
        assert!(at >= failed_at + Duration::from_secs(seconds));
        assert!(
            at <= tokio::time::Instant::now() + Duration::from_secs(seconds),
            "{seconds}"
        );
        retry_now().await;
    }
    let tries = 1 + MAX_SEND_RETRIES as usize;
    assert_eq!(revisions_to(&state, peer.0).len(), tries);
    assert_eq!(registry(&state).next_retry(), None, "no more on its own");

    let before = tokio::time::Instant::now();
    flush_store_change(&state, &topic()).await;
    assert_eq!(revisions_to(&state, peer.0).len(), tries);
    let at = registry(&state).next_retry().expect("the change is tried");
    assert!(at > before + Duration::from_secs(20));
    retry_now().await;
    let sent = revisions_to(&state, peer.0);
    assert_eq!(sent.len(), tries + 1);
    assert_eq!(sent.last(), Some(&registry(&state).last_revision));

    flush_store_change(&state, &topic()).await;
    apply_signal(&state, GranteeSignal::Lost(GranteeId::Agent(peer.0)));
    let at = registry(&state).next_retry().expect("still scheduled");
    assert!(registry(&state).take_due_retries(at).is_empty());
    flush_store_change(&state, &topic()).await;
    assert_eq!(registry(&state).next_retry(), None);
}

/// WHY: changes that come while a send to an offline grantee is still timing
/// out must neither take more slots nor keep it from being parked.
#[tokio::test]
async fn data_changed_during_a_failing_send_does_not_send_again() {
    let (state, _dir) = test_state().await;
    let peer = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0)]).await;
    watch(&state, peer).await;
    let slots = Arc::clone(&registry(&state).outbox.slots);
    let gate = flush_held(&state, peer.0).await;
    for _ in 0..3 {
        assert!(!flush_store_change(&state, &topic()).await);
        assert_eq!(slots.available_permits(), MAX_NOTICE_SENDS - 1);
    }
    gate.close();
    wait_parked(&state, &peer.0).await;
    wait_sends_done(&state).await;
    let last = registry(&state).last_revision;
    assert_eq!(revisions_to(&state, peer.0), vec![last]);
    assert!(registry(&state).outbox.revisions.is_empty());
}

/// WHY: grantees known to be offline must leave slots free for reachable
/// ones, also on the first change after they went.
#[tokio::test]
async fn data_changed_reachable_watchers_do_not_wait_behind_offline_ones() {
    let (state, _dir) = test_state().await;
    let offline: Vec<_> = (0..MAX_NOTICE_SENDS * 3).map(|_| new_peer()).collect();
    let online = new_peer();
    let grantees: Vec<Grantee> = offline
        .iter()
        .chain([&online])
        .map(|p| Grantee::Agent(p.0))
        .collect();
    install_grants(&state, &grantees).await;
    for peer in offline.iter().chain([&online]) {
        watch(&state, *peer).await;
    }
    for peer in &offline {
        let gone = GranteeSignal::Lost(GranteeId::Agent(peer.0));
        assert!(apply_signal(&state, gone).is_empty());
    }
    let gate = flush_held(&state, online.0).await;
    {
        let registry = registry(&state);
        assert_eq!(registry.outbox.in_flight.len(), MAX_UNREACHABLE_SENDS + 1);
        assert_eq!(
            registry.outbox.slots.available_permits(),
            MAX_NOTICE_SENDS - MAX_UNREACHABLE_SENDS - 1
        );
    }
    let back = registry(&state).outbox.unreachable[5].clone();
    let queued = apply_signal(&state, GranteeSignal::Seen(GranteeId::Agent(back.1)));
    assert!(queued.is_empty(), "nothing else would start its send");
    assert!(
        registry(&state).outbox.in_flight.contains(&back),
        "a waiting grantee that is seen again goes first"
    );
    let asks = registry(&state).outbox.unreachable[5].clone();
    let machine = registry(&state).watcher(&asks).expect("watcher").machine;
    let (_kv_tx, task) = spawn_forwarder(&state);
    watch(&state, (asks.1, machine)).await;
    tokio::time::timeout(Duration::from_secs(20), async {
        while !registry(&state).outbox.in_flight.contains(&asks) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("so does one that sends a request");
    task.abort();
    gate.close();
    wait_sends_done(&state).await;
}

/// WHY: the binding or the evidence can go while a notice waits for a slot.
/// Then it must not be sent, and the watch must be kept.
#[tokio::test]
async fn data_changed_waiting_notice_is_held_when_it_can_no_longer_be_decided() {
    for case in ["rebound", "user-grant-without-proof"] {
        let (state, _dir) = test_state().await;
        let peer = new_peer();
        install_grants(&state, &[Grantee::Agent(peer.0)]).await;
        crate::server::data_read::test_seam::set_online(&state, peer.0);
        watch(&state, peer).await;
        let gate = flush_held(&state, peer.0).await;
        if case == "rebound" {
            state
                .agent
                .record_authenticated_binding_for_testing(
                    peer.0,
                    MachineId(rand::random()),
                    now_ms() / 1000,
                )
                .await;
        } else {
            let user = UserKeypair::generate().expect("user").user_id();
            install_grants(&state, &[Grantee::User(user)]).await;
        }
        gate.close();
        wait_delivery(&state, &peer.0, Some(Delivery::Held)).await;
        assert!(revisions_to(&state, peer.0).is_empty(), "{case}");
    }
}

/// WHY: only the grant evaluator can match a grant to a user. A grantee that
/// holds no other grant must still be told.
#[tokio::test]
async fn data_changed_is_sent_to_a_proven_grantee_of_a_user_grant() {
    let (state, _dir) = test_state().await;
    let user = UserKeypair::generate().expect("user");
    let key = AgentKeypair::generate().expect("agent");
    let peer = (key.agent_id(), MachineId(rand::random()));
    install_grants(&state, &[Grantee::User(user.user_id())]).await;
    crate::server::data_read::test_seam::set_online(&state, peer.0);
    let cert = crate::identity::AgentCertificate::issue(&user, &key).expect("cert");
    state
        .agent
        .record_authenticated_binding_for_testing(peer.0, peer.1, now_ms() / 1000)
        .await;
    state
        .agent
        .upsert_discovered_agent_for_test(crate::DiscoveredAgent {
            self_name: None,
            agent_id: peer.0,
            machine_id: peer.1,
            user_id: Some(user.user_id()),
            addresses: Vec::new(),
            announced_at: now_ms() / 1000,
            last_seen: now_ms() / 1000,
            machine_public_key: Vec::new(),
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            cert_not_after: cert.not_after(),
            agent_certificate: Some(cert),
            agent_public_key: key.public_key().as_bytes().to_vec(),
            cert_digest: None,
        })
        .await;
    watch(&state, peer).await;
    assert!(!flush_store_change(&state, &topic()).await);
    assert_eq!(wait_revisions(&state, peer.0, 1).await.len(), 1);
}

/// WHY: a grant that ends while the notice waits for a slot ends the watch,
/// on disk too, so it does not keep one of the store's places.
#[tokio::test]
async fn data_changed_waiting_notice_of_an_ended_grant_removes_the_watch() {
    let (state, dir) = test_state().await;
    let peer = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0)]).await;
    watch(&state, peer).await;
    let gate = flush_held(&state, peer.0).await;
    install_grants(&state, &[]).await;
    gate.close();
    wait_delivery(&state, &peer.0, None).await;
    wait_sends_done(&state).await;
    assert!(revisions_to(&state, peer.0).is_empty());
    let reloaded = DataWatchRegistry::load(dir.path()).await;
    assert!(!reloaded.is_topic_watched(&topic()));
}

/// WHY: a waiting notice was allowed for the machine that had asked then. If
/// the grantee registers from another machine meanwhile, that decision must
/// not be used: the notice goes out only if the new registration allows it.
#[tokio::test]
async fn data_changed_waiting_notice_is_decided_for_the_new_registration() {
    for new_machine_allowed in [false, true] {
        let (state, _dir) = test_state().await;
        let old = new_peer();
        let new = (old.0, MachineId(rand::random()));
        install_grants(&state, &[Grantee::Agent(old.0)]).await;
        crate::server::data_read::test_seam::set_online(&state, old.0);
        watch(&state, old).await;
        let gate = flush_held(&state, old.0).await;
        let bound = if new_machine_allowed { new.1 } else { old.1 };
        state
            .agent
            .record_authenticated_binding_for_testing(old.0, bound, now_ms() / 1000)
            .await;
        watch(&state, new).await;
        gate.close();
        wait_sends_done(&state).await;
        if new_machine_allowed {
            assert_eq!(delivery(&state, &old.0), Some(Delivery::Current));
            assert_eq!(revisions_to(&state, old.0).len(), 1);
        } else {
            assert_eq!(delivery(&state, &old.0), Some(Delivery::Held));
            assert!(revisions_to(&state, old.0).is_empty());
        }
    }
}

/// WHY: a grant evaluation that is busy just before the send must neither
/// send nor lose the notice.
#[tokio::test]
async fn data_changed_busy_at_send_time_is_sent_by_the_forwarder() {
    use crate::server::data_read::test_seam;
    let (state, _dir) = test_state().await;
    let peer = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0)]).await;
    test_seam::set_online(&state, peer.0);
    watch(&state, peer).await;
    let gate = flush_held(&state, peer.0).await;
    test_seam::set_busy(&state, peer.0, true);
    gate.close();
    wait_delivery(&state, &peer.0, Some(Delivery::Queued)).await;
    assert!(revisions_to(&state, peer.0).is_empty());
    let (_kv_tx, task) = spawn_forwarder(&state);
    test_seam::set_busy(&state, peer.0, false);
    assert_eq!(wait_revisions(&state, peer.0, 1).await.len(), 1);
    task.abort();
}

/// WHY: a request from a parked grantee shows that it is back, so its owed
/// notice must go out without another change.
#[tokio::test]
async fn data_changed_parked_notice_is_sent_when_the_grantee_asks_again() {
    let (state, _dir) = test_state().await;
    let peer = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0)]).await;
    watch(&state, peer).await;
    flush_store_change(&state, &topic()).await;
    wait_parked(&state, &peer.0).await;
    wait_sends_done(&state).await;
    let (_kv_tx, task) = spawn_forwarder(&state);
    watch(&state, peer).await;
    assert_eq!(wait_revisions(&state, peer.0, 2).await.len(), 2);
    task.abort();
}

/// WHY: without a saved revision reservation the first notice is not sent, so
/// the grantee must not be told that it will be.
#[tokio::test]
async fn data_changed_watch_is_not_promised_when_it_cannot_be_saved() {
    let (state, dir) = test_state().await;
    let peer = new_peer();
    install_grants(&state, &[Grantee::Agent(peer.0)]).await;
    let not_a_dir = dir.path().join("not-a-dir");
    std::fs::write(&not_a_dir, b"x").expect("write");
    let good = registry(&state).path.replace(not_a_dir.join(FILE_NAME));
    assert_eq!(watch(&state, peer).await, Some(false));
    assert_eq!(watch(&state, peer).await, Some(false), "still not saved");
    assert!(
        !registry(&state).is_topic_watched(&topic()),
        "a refused watch holds no place"
    );
    registry(&state).path = good;
    assert_eq!(watch(&state, peer).await, Some(true));
    let reloaded = DataWatchRegistry::load(dir.path()).await;
    assert!(reloaded.is_topic_watched(&topic()));
}

/// WHY: the revision reserve of an earlier save does not put a later watch on
/// disk, so a restart would lose a watch that was promised. A watch that is
/// already on disk stays promised while the reserve lasts.
#[tokio::test]
async fn data_changed_new_or_moved_watch_is_not_promised_on_an_earlier_reserve() {
    let (state, dir) = test_state().await;
    let first = new_peer();
    let second = new_peer();
    let moved = (first.0, MachineId(rand::random()));
    install_grants(&state, &[Grantee::Agent(first.0), Grantee::Agent(second.0)]).await;
    assert_eq!(watch(&state, first).await, Some(true));

    let not_a_dir = dir.path().join("not-a-dir");
    std::fs::write(&not_a_dir, b"x").expect("write");
    let good = registry(&state).path.replace(not_a_dir.join(FILE_NAME));
    assert_eq!(watch(&state, second).await, Some(false), "new watch");
    assert!(registry(&state).has_reserve());
    assert_eq!(watch(&state, second).await, Some(false), "still not saved");
    assert_eq!(watch(&state, first).await, Some(true), "already on disk");
    assert_eq!(watch(&state, moved).await, Some(false), "moved machine");
    assert_eq!(watch(&state, moved).await, Some(false), "still not saved");
    assert!(registry(&state).has_reserve());

    assert_eq!(delivery(&state, &second.0), None, "the new watch is undone");
    assert_eq!(
        registry(&state).stores[&topic()].watchers[&first.0].machine,
        first.1,
        "the watch on disk is back"
    );
    crate::server::data_read::test_seam::set_online(&state, first.0);
    assert!(!flush_store_change(&state, &topic()).await);
    wait_sends_done(&state).await;
    assert_eq!(revisions_to(&state, first.0).len(), 1);
    assert!(
        revisions_to(&state, second.0).is_empty(),
        "no notice after `watch_registered: false`"
    );

    registry(&state).path = good;
    assert_eq!(watch(&state, second).await, Some(true));
    assert_eq!(watch(&state, moved).await, Some(true));
    let reloaded = DataWatchRegistry::load(dir.path()).await;
    let watchers = &reloaded.stores[&topic()].watchers;
    assert_eq!(watchers[&second.0].machine, second.1);
    assert_eq!(watchers[&first.0].machine, moved.1);
}

/// Start the watch request of `peer` and stop it before it writes the file.
/// It ends when the returned guard is dropped.
async fn watch_held_at_the_write(
    state: &Arc<AppState>,
    peer: (AgentId, MachineId),
) -> (
    tokio::sync::OwnedMutexGuard<()>,
    tokio::task::JoinHandle<Option<bool>>,
) {
    let gate = Arc::clone(&registry(state).write_gate);
    let held = gate.lock_owned().await;
    let task_state = Arc::clone(state);
    let task = tokio::spawn(async move { watch(&task_state, peer).await });
    tokio::time::timeout(Duration::from_secs(20), async {
        while registry(state)
            .watcher(&(topic(), peer.0))
            .is_none_or(|watcher| watcher.machine != peer.1)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("registered");
    (held, task)
}

/// WHY: the store can change while a new or moved watch is being written. A
/// notice sent then would reach a grantee that is told `watch_registered:
/// false` if the write fails, and must still go out if it succeeds.
#[tokio::test]
async fn data_changed_unsaved_watch_gets_its_notice_only_once_saved() {
    for (moves, write_works) in [(false, true), (false, false), (true, true), (true, false)] {
        let case = format!("moves: {moves}, write works: {write_works}");
        let (state, dir) = test_state().await;
        let peer = new_peer();
        install_grants(&state, &[Grantee::Agent(peer.0)]).await;
        crate::server::data_read::test_seam::set_online(&state, peer.0);
        // Reserves revisions, so the change below needs no write.
        assert_eq!(watch(&state, peer).await, Some(true));
        let asks = if moves {
            (peer.0, MachineId(rand::random()))
        } else {
            apply_watch_request(&state, GROUP, STORE, peer.0, peer.1, None).await;
            peer
        };
        let (held, task) = watch_held_at_the_write(&state, asks).await;
        assert!(!flush_store_change(&state, &topic()).await, "{case}");
        wait_sends_done(&state).await;
        assert!(revisions_to(&state, peer.0).is_empty(), "{case}");
        assert_eq!(delivery(&state, &peer.0), Some(Delivery::Queued), "{case}");

        if !write_works {
            // The write replaces the file, which a directory does not allow.
            let file = dir.path().join(FILE_NAME);
            std::fs::remove_file(&file).expect("remove");
            std::fs::create_dir_all(file.join("in-the-way")).expect("dir");
        }
        drop(held);
        assert_eq!(task.await.expect("request"), Some(write_works), "{case}");
        let topics = apply_signal(&state, GranteeSignal::Retry);
        if write_works || moves {
            assert_eq!(topics, HashSet::from([topic()]), "{case}");
            deliver_queued(&state, &topic()).await;
            assert_eq!(wait_revisions(&state, peer.0, 1).await.len(), 1, "{case}");
        } else {
            assert_eq!(delivery(&state, &peer.0), None, "{case}");
            deliver_queued(&state, &topic()).await;
            wait_sends_done(&state).await;
            assert!(revisions_to(&state, peer.0).is_empty(), "{case}");
        }
    }
}

/// WHY: a notice can wait for a slot while its grantee moves to a machine that
/// is not saved yet. It must then wait for the write.
#[tokio::test]
async fn data_changed_waiting_notice_waits_for_the_moved_watch_to_be_saved() {
    let (state, _dir) = test_state().await;
    let old = new_peer();
    install_grants(&state, &[Grantee::Agent(old.0)]).await;
    crate::server::data_read::test_seam::set_online(&state, old.0);
    watch(&state, old).await;
    let sends = flush_held(&state, old.0).await;
    let new = (old.0, MachineId(rand::random()));
    let (held, task) = watch_held_at_the_write(&state, new).await;
    sends.close();
    wait_sends_done(&state).await;
    assert!(revisions_to(&state, old.0).is_empty());
    assert_eq!(delivery(&state, &old.0), Some(Delivery::Queued));
    drop(held);
    assert_eq!(task.await.expect("request"), Some(true));
    assert!(!deliver_queued(&state, &topic()).await);
    assert_eq!(wait_revisions(&state, old.0, 1).await.len(), 1);
}

/// WHY: a request that ends or moves the watch while it is being written takes
/// away what the first request would promise.
#[tokio::test]
async fn data_changed_watch_replaced_during_the_write_is_not_promised() {
    for moves in [false, true] {
        let (state, _dir) = test_state().await;
        let peer = new_peer();
        install_grants(&state, &[Grantee::Agent(peer.0)]).await;
        let (held, first) = watch_held_at_the_write(&state, peer).await;
        let other = (peer.0, MachineId(rand::random()));
        let task_state = Arc::clone(&state);
        let second = tokio::spawn(async move {
            let wants = moves.then_some(true);
            apply_watch_request(&task_state, GROUP, STORE, other.0, other.1, wants).await
        });
        tokio::time::timeout(Duration::from_secs(20), async {
            while registry(&state)
                .watcher(&(topic(), peer.0))
                .is_some_and(|watcher| watcher.machine == peer.1)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("replaced");
        drop(held);
        assert_eq!(first.await.expect("first"), Some(false), "moves: {moves}");
        assert_eq!(second.await.expect("second"), moves.then_some(true));
    }
}

/// WHY: a failed write must undo only its own registration, not one that
/// another request made, or another write saved, meanwhile.
#[tokio::test]
async fn data_changed_undo_leaves_later_or_saved_registrations() {
    let peer = new_peer();
    let mut registry = DataWatchRegistry::default();
    let unsaved = |outcome| match outcome {
        Registered::Unsaved(registration) => registration,
        other => panic!("{other:?}"),
    };
    let first = unsaved(registry.register(GROUP, STORE, peer.0, peer.1));
    let second = unsaved(registry.register(GROUP, STORE, peer.0, peer.1));
    registry.undo_unsaved(&topic(), &peer.0, first);
    assert!(registry.is_topic_watched(&topic()), "replaced meanwhile");

    let machines = registry.machines();
    registry.mark_saved(&machines);
    registry.undo_unsaved(&topic(), &peer.0, second);
    assert!(registry.is_topic_watched(&topic()), "saved meanwhile");

    let moved = unsaved(registry.register(GROUP, STORE, peer.0, MachineId(rand::random())));
    let stale = registry.watch_ref(&(topic(), peer.0)).expect("watch");
    registry.undo_unsaved(&topic(), &peer.0, moved);
    assert!(
        registry.current(&stale).is_none(),
        "a decision for the undone machine is void"
    );
    let back = registry.watcher(&(topic(), peer.0)).expect("watcher");
    assert_eq!(back.machine, peer.1);
    assert!(back.is_saved());
}

/// WHY: no notice can name such a store, so a watch on it must be neither
/// promised nor kept.
#[tokio::test]
async fn data_changed_watch_on_an_unnameable_store_is_refused() {
    let (state, _dir) = test_state().await;
    let peer = new_peer();
    for (group, store) in [(GROUP, "."), (GROUP, ".."), ("..", STORE), ("a/b", STORE)] {
        let promised = apply_watch_request(&state, group, store, peer.0, peer.1, Some(true)).await;
        assert_eq!(promised, Some(false), "{group} {store}");
    }
    assert!(registry(&state).watched_topics().is_empty());
}

/// WHY: a name that no notice can carry would hold a place for ever.
#[tokio::test]
async fn data_watch_file_entries_with_invalid_names_are_ignored() {
    let dir = tempfile::tempdir().expect("dir");
    let long = "x".repeat(257);
    let names = [
        (GROUP, STORE),
        ("", STORE),
        (GROUP, ""),
        (GROUP, ".."),
        ("a/b", STORE),
        (GROUP, long.as_str()),
    ];
    let file = WatchFile {
        version: FORMAT_VERSION,
        revision_floor: 1,
        watches: names
            .iter()
            .map(|(group, store)| WatchEntry {
                group: (*group).to_string(),
                store: (*store).to_string(),
                agent_id: "11".repeat(32),
                machine_id: "22".repeat(32),
            })
            .collect(),
    };
    std::fs::write(
        dir.path().join(FILE_NAME),
        serde_json::to_vec(&file).expect("json"),
    )
    .expect("write");
    let loaded = DataWatchRegistry::load(dir.path()).await;
    assert_eq!(loaded.watched_topics(), vec![topic()]);
}
