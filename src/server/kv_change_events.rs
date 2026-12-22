//! `kv:changed` and `task:changed` SSE events (#1094).
//!
//! Every KV store and task list the agent opens sends a change notice to an
//! agent-wide channel ([`crate::Agent::subscribe_kv_changes`],
//! [`crate::Agent::subscribe_task_changes`]): one per local mutation and one
//! per merged remote record or delta. One task per channel turns the notices
//! into events on the daemon broadcast (`GET /events`).
//!
//! Bursts are merged: the first notice opens a window of
//! [`CHANGE_COALESCE`]; at its end the task emits ONE event per store (or
//! list) that changed in it, with the set of origins. A sync burst of a
//! hundred records therefore costs one event, not a hundred. An event names
//! the store or list and the origins only; a client reads it to see what
//! changed, through its own authorised path.
//!
//! When a task falls behind and its channel drops notices, it emits one
//! event with a `null` id and `"lagged": true`: the client must re-read
//! every store or list it shows.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use super::sse::SseEvent;
use super::state::AppState;
use crate::crdt::TaskListChanged;
use crate::kv::{KvChangeOrigin, KvStoreChanged};

/// The merge window for change notices.
const CHANGE_COALESCE: Duration = Duration::from_millis(200);

/// Minimum interval between outbound `ShareCap::Data` invalidation pushes per store.
const DATA_INVALIDATION_MIN_INTERVAL: Duration = Duration::from_millis(1000);

/// A change notice the forwarder can merge.
trait ChangeNotice: Clone + Send + 'static {
    /// The SSE event type.
    const EVENT: &'static str;
    /// The JSON field that names the store or list.
    const ID_FIELD: &'static str;
    /// The topic and the origin.
    fn into_parts(self) -> (String, KvChangeOrigin);
}

impl ChangeNotice for KvStoreChanged {
    const EVENT: &'static str = "kv:changed";
    const ID_FIELD: &'static str = "store_id";
    fn into_parts(self) -> (String, KvChangeOrigin) {
        (self.topic, self.origin)
    }
}

impl ChangeNotice for TaskListChanged {
    const EVENT: &'static str = "task:changed";
    const ID_FIELD: &'static str = "list_id";
    fn into_parts(self) -> (String, KvChangeOrigin) {
        (self.topic, self.origin)
    }
}

/// The topics that changed in one window, with their origins.
type Pending = BTreeMap<String, BTreeSet<KvChangeOrigin>>;

/// Start the forwarders for the daemon's agent.
pub(super) fn spawn(state: Arc<AppState>) -> [tokio::task::JoinHandle<()>; 3] {
    let tx = state.broadcast_tx.clone();
    let shutdown = state.shutdown_started.clone();
    let kv_rx = state.agent.subscribe_kv_changes();
    let grant_kv_rx = state.agent.subscribe_kv_changes();
    let task_rx = state.agent.subscribe_task_changes();
    [
        tokio::spawn(forward(
            kv_rx,
            tx.clone(),
            CHANGE_COALESCE,
            shutdown.clone(),
        )),
        tokio::spawn(forward(task_rx, tx, CHANGE_COALESCE, shutdown.clone())),
        tokio::spawn(forward_grant_data_invalidations(
            state,
            grant_kv_rx,
            CHANGE_COALESCE,
            DATA_INVALIDATION_MIN_INTERVAL,
            shutdown,
        )),
    ]
}

/// A store whose notices keep failing to go out is tried again after the
/// minimum interval, doubled this many times at most (32 s).
const RETRY_MAX_DOUBLINGS: u32 = 5;

/// A watched store with notices to send.
#[derive(Debug, Clone, Copy)]
struct Due {
    at: tokio::time::Instant,
    /// The store changed. Otherwise only owed notices are sent again.
    changed: bool,
}

/// The per-store schedule of `ShareCap::Data` invalidation pushes.
struct InvalidationSchedule {
    coalesce_window: Duration,
    min_interval: Duration,
    due: HashMap<String, Due>,
    last_sent: HashMap<String, tokio::time::Instant>,
    /// Flushes in a row that left a notice queued.
    failures: HashMap<String, u32>,
}

impl InvalidationSchedule {
    fn mark(&mut self, state: &AppState, topic: String, changed: bool) {
        let earliest = tokio::time::Instant::now() + self.coalesce_window;
        let at = self
            .last_sent
            .get(&topic)
            .map_or(earliest, |prev| (*prev + self.min_interval).max(earliest));
        if let Some(due) = self.due.get_mut(&topic) {
            due.changed |= changed;
            // A backed-off retry must not hold back this change.
            due.at = due.at.min(at);
            return;
        }
        if !watch_registry(state).is_topic_watched(&topic) {
            return;
        }
        self.due.insert(topic, Due { at, changed });
    }

    /// Try the notices still queued on `topic` again, later each time.
    fn retry_later(&mut self, state: &AppState, topic: String, now: tokio::time::Instant) {
        if !watch_registry(state).is_topic_watched(&topic) {
            self.failures.remove(&topic);
            return;
        }
        let failures = self.failures.entry(topic.clone()).or_default();
        let delay = self
            .min_interval
            .saturating_mul(1 << (*failures).min(RETRY_MAX_DOUBLINGS));
        *failures = failures.saturating_add(1);
        let at = now + delay.max(self.coalesce_window);
        self.due.insert(topic, Due { at, changed: false });
    }

    fn mark_all(&mut self, state: &AppState) {
        let watched = watch_registry(state).watched_topics();
        for topic in watched {
            self.mark(state, topic, true);
        }
    }

    fn next_deadline(&self) -> Option<tokio::time::Instant> {
        self.due.values().map(|due| due.at).min()
    }

    /// Send for every store due by `until` (`None`: every store).
    async fn flush(&mut self, state: &Arc<AppState>, until: Option<tokio::time::Instant>) {
        let mut ready: Vec<(String, bool)> = self
            .due
            .iter()
            .filter(|(_, due)| until.is_none_or(|until| due.at <= until))
            .map(|(topic, due)| (topic.clone(), due.changed))
            .collect();
        ready.sort();
        let now = tokio::time::Instant::now();
        let keep = self.min_interval.saturating_mul(4);
        self.last_sent
            .retain(|_, at| now.saturating_duration_since(*at) < keep);
        for (topic, changed) in ready {
            self.due.remove(&topic);
            self.last_sent.insert(topic.clone(), now);
            let busy = if changed {
                super::data_watch::flush_store_change(state, &topic).await
            } else {
                super::data_watch::deliver_queued(state, &topic).await
            };
            if busy {
                self.retry_later(state, topic, now);
            } else {
                self.failures.remove(&topic);
            }
        }
    }
}

fn watch_registry(
    state: &AppState,
) -> std::sync::MutexGuard<'_, super::data_watch::DataWatchRegistry> {
    state
        .data_watch_registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Event-driven coalescer for `ShareCap::Data` invalidation pushes: merges
/// store mutation bursts within `coalesce_window`, caps outbound pushes per
/// store to at most one per `min_interval`, and sends owed notices again when
/// their grantee is seen or their failed send is due again.
pub(in crate::server) async fn forward_grant_data_invalidations(
    state: Arc<AppState>,
    mut rx: broadcast::Receiver<KvStoreChanged>,
    coalesce_window: Duration,
    min_interval: Duration,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let mut schedule = InvalidationSchedule {
        coalesce_window,
        min_interval,
        due: HashMap::new(),
        last_sent: HashMap::new(),
        failures: HashMap::new(),
    };
    let mut grantees = super::data_watch::GranteeSignals::subscribe(&state).await;
    // Changes merged while this daemon was down or starting were not seen.
    let restored = watch_registry(&state).take_restored();
    if restored {
        schedule.mark_all(&state);
    }

    loop {
        let resend = watch_registry(&state).next_retry();
        let deadline = schedule.next_deadline().into_iter().chain(resend).min();
        let flush_due = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            () = flush_due => {
                let now = tokio::time::Instant::now();
                let resend = watch_registry(&state).take_due_retries(now);
                for topic in resend {
                    schedule.mark(&state, topic, false);
                }
                schedule.flush(&state, Some(now)).await;
            }
            received = rx.recv() => match received {
                Ok(change) => schedule.mark(&state, change.topic, true),
                Err(RecvError::Lagged(_)) => schedule.mark_all(&state),
                Err(RecvError::Closed) => {
                    schedule.flush(&state, None).await;
                    return;
                }
            },
            signal = grantees.next() => {
                for topic in super::data_watch::apply_signal(&state, signal) {
                    schedule.mark(&state, topic, false);
                }
            }
        }
    }
}

/// Forward notices from `rx` to `tx` as merged events, until `rx` closes
/// (the agent is gone) or daemon shutdown starts.
async fn forward<T: ChangeNotice>(
    mut rx: broadcast::Receiver<T>,
    tx: broadcast::Sender<SseEvent>,
    window: Duration,
    shutdown: tokio_util::sync::CancellationToken,
) {
    loop {
        // The first notice opens a window.
        let mut pending = Pending::new();
        let mut lagged = false;
        let first = tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            received = rx.recv() => received,
        };
        let mut closed = absorb(first, &mut pending, &mut lagged);
        if closed && pending.is_empty() && !lagged {
            return;
        }
        // Collect until the window ends.
        let deadline = tokio::time::Instant::now() + window;
        while !closed {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                res = tokio::time::timeout_at(deadline, rx.recv()) => match res {
                    Err(_elapsed) => break,
                    Ok(received) => closed = absorb(received, &mut pending, &mut lagged),
                },
            }
        }
        if lagged {
            emit_lagged::<T>(&tx);
        }
        for (id, origins) in pending {
            emit_changed::<T>(&tx, id, origins);
        }
        if closed {
            return;
        }
    }
}

/// Add one receive result to the window. Returns whether `rx` is closed.
fn absorb<T: ChangeNotice>(
    received: Result<T, RecvError>,
    pending: &mut Pending,
    lagged: &mut bool,
) -> bool {
    match received {
        Ok(change) => {
            let (topic, origin) = change.into_parts();
            pending.entry(topic).or_default().insert(origin);
            false
        }
        Err(RecvError::Lagged(_)) => {
            *lagged = true;
            false
        }
        Err(RecvError::Closed) => true,
    }
}

/// `{ID_FIELD: id, "origins": [...]}` for one store or list.
fn emit_changed<T: ChangeNotice>(
    tx: &broadcast::Sender<SseEvent>,
    id: String,
    origins: BTreeSet<KvChangeOrigin>,
) {
    send::<T>(
        tx,
        serde_json::json!(id),
        "origins",
        serde_json::json!(origins),
    );
}

/// `{ID_FIELD: null, "lagged": true}`: notices were lost.
fn emit_lagged<T: ChangeNotice>(tx: &broadcast::Sender<SseEvent>) {
    send::<T>(
        tx,
        serde_json::Value::Null,
        "lagged",
        serde_json::json!(true),
    );
}

fn send<T: ChangeNotice>(
    tx: &broadcast::Sender<SseEvent>,
    id: serde_json::Value,
    field: &str,
    value: serde_json::Value,
) {
    let mut data = serde_json::Map::new();
    data.insert(T::ID_FIELD.to_string(), id);
    data.insert(field.to_string(), value);
    let _ = tx.send(SseEvent {
        event_type: T::EVENT.to_string(),
        data: serde_json::Value::Object(data),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(topic: &str, origin: KvChangeOrigin) -> KvStoreChanged {
        KvStoreChanged {
            topic: topic.to_string(),
            origin,
        }
    }

    /// WHY: a notice that cannot go out for long must not be tried (and the
    /// watch file written) every second for ever, but a new change must not
    /// wait for the longer retry interval.
    #[tokio::test]
    async fn data_changed_failed_flushes_back_off_until_a_change() {
        use crate::server::data_read::test_seam::set_busy;
        use crate::server::data_watch::apply_watch_request;
        let (state, _dir) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .expect("state");
        let (group, store) = ("1094d1aa1094d1aa1094d1aa1094d1aa", "scratch");
        let grantee = crate::identity::AgentId([7; 32]);
        let machine = crate::identity::MachineId([8; 32]);
        apply_watch_request(&state, group, store, grantee, machine, Some(true)).await;
        set_busy(&state, grantee, true);
        let topic = crate::kv::encrypted::group_store_identity(group, store).1;
        let mut schedule = InvalidationSchedule {
            coalesce_window: CHANGE_COALESCE,
            min_interval: DATA_INVALIDATION_MIN_INTERVAL,
            due: HashMap::new(),
            last_sent: HashMap::new(),
            failures: HashMap::new(),
        };
        schedule.mark(&state, topic.clone(), true);
        for seconds in [1, 2, 4, 8, 16, 32, 32] {
            schedule.flush(&state, None).await;
            assert_eq!(
                schedule.due[&topic].at - schedule.last_sent[&topic],
                Duration::from_secs(seconds)
            );
        }
        schedule.mark(&state, topic.clone(), true);
        let due = schedule.due[&topic];
        assert!(due.changed);
        assert!(due.at - schedule.last_sent[&topic] < Duration::from_secs(32));
        assert!(due.at - schedule.last_sent[&topic] >= DATA_INVALIDATION_MIN_INTERVAL);

        set_busy(&state, grantee, false);
        schedule.flush(&state, None).await;
        assert!(schedule.due.is_empty() && schedule.failures.is_empty());
    }

    /// WHY (#1094): a burst of notices inside one window gives ONE event per
    /// store, with the union of origins, and nothing else.
    #[tokio::test(start_paused = true)]
    async fn issue1094_a_burst_gives_one_event_per_store() {
        let (ntx, nrx) = broadcast::channel(64);
        let (etx, mut erx) = broadcast::channel(64);
        let task = tokio::spawn(forward(
            nrx,
            etx,
            Duration::from_millis(200),
            tokio_util::sync::CancellationToken::new(),
        ));
        for _ in 0..50 {
            ntx.send(notice("store-a", KvChangeOrigin::Remote)).unwrap();
        }
        ntx.send(notice("store-a", KvChangeOrigin::Local)).unwrap();
        ntx.send(notice("store-b", KvChangeOrigin::Local)).unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        let a = erx.recv().await.unwrap();
        assert_eq!(a.event_type, "kv:changed");
        assert_eq!(
            a.data,
            serde_json::json!({"store_id": "store-a", "origins": ["local", "remote"]})
        );
        let b = erx.recv().await.unwrap();
        assert_eq!(
            b.data,
            serde_json::json!({"store_id": "store-b", "origins": ["local"]})
        );
        assert!(matches!(
            erx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));

        // A later change opens a new window and gives a new event.
        ntx.send(notice("store-a", KvChangeOrigin::Remote)).unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        let again = erx.recv().await.unwrap();
        assert_eq!(
            again.data,
            serde_json::json!({"store_id": "store-a", "origins": ["remote"]})
        );

        drop(ntx);
        task.await.unwrap();
    }

    /// WHY (#1094 `task:changed`): task-list notices give `task:changed`
    /// events keyed by `list_id`, merged the same way.
    #[tokio::test(start_paused = true)]
    async fn issue1094_task_notices_give_task_changed_events() {
        let (ntx, nrx) = broadcast::channel(16);
        let (etx, mut erx) = broadcast::channel(16);
        let task = tokio::spawn(forward(
            nrx,
            etx,
            Duration::from_millis(200),
            tokio_util::sync::CancellationToken::new(),
        ));
        for origin in [
            KvChangeOrigin::Local,
            KvChangeOrigin::Remote,
            KvChangeOrigin::Local,
        ] {
            ntx.send(TaskListChanged {
                topic: "list-a".to_string(),
                origin,
            })
            .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        let event = erx.recv().await.unwrap();
        assert_eq!(event.event_type, "task:changed");
        assert_eq!(
            event.data,
            serde_json::json!({"list_id": "list-a", "origins": ["local", "remote"]})
        );
        assert!(matches!(
            erx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        drop(ntx);
        task.await.unwrap();
    }

    /// WHY (#1094): a forwarder that lost notices says so, so a client
    /// re-reads instead of trusting a partial picture.
    #[tokio::test(start_paused = true)]
    async fn issue1094_lost_notices_give_a_lagged_event() {
        let (ntx, nrx) = broadcast::channel(2);
        let (etx, mut erx) = broadcast::channel(64);
        for i in 0..5 {
            ntx.send(notice(&format!("s{i}"), KvChangeOrigin::Remote))
                .unwrap();
        }
        let task = tokio::spawn(forward(
            nrx,
            etx,
            Duration::from_millis(200),
            tokio_util::sync::CancellationToken::new(),
        ));
        tokio::time::sleep(Duration::from_millis(250)).await;
        let first = erx.recv().await.unwrap();
        assert_eq!(
            first.data,
            serde_json::json!({"store_id": null, "lagged": true})
        );
        drop(ntx);
        task.await.unwrap();
    }
}
