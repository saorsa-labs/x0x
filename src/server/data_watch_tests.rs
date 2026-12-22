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

async fn wait_parked(state: &AppState, agent: &AgentId) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while delivery(state, agent) != Some(Delivery::Parked) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("undelivered notice is parked");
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
    assert_eq!(delivery(&state, &peer.0), Some(Delivery::Parked));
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
    assert_eq!(watch(&state, late).await, Some(true));
    assert_eq!(delivery(&state, &peers[0].0), None);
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
