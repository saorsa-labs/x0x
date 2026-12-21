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

fn mark_watched_topic_dirty(
    state: &AppState,
    topic: String,
    now: tokio::time::Instant,
    coalesce_window: Duration,
    min_interval: Duration,
    dirty: &mut HashMap<String, tokio::time::Instant>,
    last_sent: &HashMap<String, tokio::time::Instant>,
) {
    if dirty.contains_key(&topic) {
        return;
    }
    let watched = state
        .data_watch_registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_topic_watched(&topic);
    if !watched {
        return;
    }
    let earliest = now + coalesce_window;
    let ready_at = last_sent
        .get(&topic)
        .map_or(earliest, |prev| (*prev + min_interval).max(earliest));
    dirty.insert(topic, ready_at);
}

fn mark_all_watched_topics_dirty(
    state: &AppState,
    now: tokio::time::Instant,
    coalesce_window: Duration,
    min_interval: Duration,
    dirty: &mut HashMap<String, tokio::time::Instant>,
    last_sent: &HashMap<String, tokio::time::Instant>,
) {
    let watched = state
        .data_watch_registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .watched_topics();
    for topic in watched {
        mark_watched_topic_dirty(
            state,
            topic,
            now,
            coalesce_window,
            min_interval,
            dirty,
            last_sent,
        );
    }
}

/// Event-driven coalescer for `ShareCap::Data` invalidation pushes: merges
/// store mutation bursts within `coalesce_window` and caps outbound pushes
/// per store to at most one per `min_interval`.
pub(in crate::server) async fn forward_grant_data_invalidations(
    state: Arc<AppState>,
    mut rx: broadcast::Receiver<KvStoreChanged>,
    coalesce_window: Duration,
    min_interval: Duration,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let mut dirty: HashMap<String, tokio::time::Instant> = HashMap::new();
    let mut last_sent: HashMap<String, tokio::time::Instant> = HashMap::new();

    loop {
        if dirty.is_empty() {
            let received = tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                res = rx.recv() => res,
            };
            let now = tokio::time::Instant::now();
            match received {
                Ok(change) => {
                    mark_watched_topic_dirty(
                        &state,
                        change.topic,
                        now,
                        coalesce_window,
                        min_interval,
                        &mut dirty,
                        &last_sent,
                    );
                }
                Err(RecvError::Lagged(_)) => {
                    mark_all_watched_topics_dirty(
                        &state,
                        now,
                        coalesce_window,
                        min_interval,
                        &mut dirty,
                        &last_sent,
                    );
                }
                Err(RecvError::Closed) => return,
            }
            continue;
        }

        let Some(&next_deadline) = dirty.values().min() else {
            continue;
        };
        let outcome = tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            res = tokio::time::timeout_at(next_deadline, rx.recv()) => res,
        };
        match outcome {
            Ok(Ok(change)) => {
                let now = tokio::time::Instant::now();
                mark_watched_topic_dirty(
                    &state,
                    change.topic,
                    now,
                    coalesce_window,
                    min_interval,
                    &mut dirty,
                    &last_sent,
                );
            }
            Ok(Err(RecvError::Lagged(_))) => {
                let now = tokio::time::Instant::now();
                mark_all_watched_topics_dirty(
                    &state,
                    now,
                    coalesce_window,
                    min_interval,
                    &mut dirty,
                    &last_sent,
                );
            }
            Ok(Err(RecvError::Closed)) => {
                let mut topics: Vec<String> = dirty.into_keys().collect();
                topics.sort();
                for topic in topics {
                    let _ =
                        super::data_read::flush_watched_store_invalidation(&state, &topic).await;
                }
                return;
            }
            Err(_elapsed) => {
                let now = tokio::time::Instant::now();
                let mut ready: Vec<String> = dirty
                    .iter()
                    .filter(|(_, deadline)| **deadline <= now)
                    .map(|(topic, _)| topic.clone())
                    .collect();
                ready.sort();
                let prune_horizon = min_interval.saturating_mul(4);
                last_sent.retain(|_, ts| now.saturating_duration_since(*ts) < prune_horizon);
                for topic in ready {
                    dirty.remove(&topic);
                    last_sent.insert(topic.clone(), now);
                    if super::data_read::flush_watched_store_invalidation(&state, &topic).await {
                        mark_watched_topic_dirty(
                            &state,
                            topic,
                            now,
                            coalesce_window,
                            min_interval,
                            &mut dirty,
                            &last_sent,
                        );
                    }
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
