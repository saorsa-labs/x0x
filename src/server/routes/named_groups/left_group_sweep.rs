//! XX-312: drops the per-group memory of groups this node no longer stores.
//!
//! A leave clears at once only what no peer can still need. The catch-up
//! log stays for [`LEFT_GROUP_GRACE`]: it serves a peer this node added
//! just before it left, and it holds this node's own removal. The sweeper
//! then drops it, with the maps that [`ids_with_group_memory`] lists,
//! however the record went away, so a leave that stops half way is cleaned
//! too.
//!
//! The sweeper never touches the self-leave rekey outbox file: it is the
//! durable side of a rekey that can still be owed.
//!
//! Lock order: `public_message_tasks`, then `named_groups`, then one
//! per-group map at a time.

use super::*;

/// How long a group must be absent from `named_groups` before the sweeper
/// drops what is left of it.
pub(super) const LEFT_GROUP_GRACE: Duration = Duration::from_secs(600);

const LEFT_GROUP_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Since when each group id has had per-group memory but no stored record.
#[derive(Debug, Default)]
pub(in crate::server) struct LeftGroupClock(
    std::sync::Mutex<HashMap<String, tokio::time::Instant>>,
);

impl LeftGroupClock {
    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, tokio::time::Instant>> {
        lock_map(&self.0)
    }
}

/// Every id that a stored record answers to.
fn stored_group_ids(groups: &HashMap<String, x0x::groups::GroupInfo>) -> HashSet<&str> {
    groups
        .iter()
        .flat_map(|(key, info)| {
            [
                key.as_str(),
                info.stable_group_id(),
                info.mls_group_id.as_str(),
            ]
        })
        .collect()
}

/// Starts the sweep grace window for a pre-captured alias set without reading
/// `named_groups`, for callers that run after the record is already gone.
pub(super) fn begin_group_leave_aliases(state: &AppState, aliases: &HashSet<String>) {
    let now = tokio::time::Instant::now();
    let mut absent_since = state.left_group_clock.lock();
    for alias in aliases {
        if !alias.is_empty() {
            absent_since.insert(alias.clone(), now);
        }
    }
}

/// Call before a leave removes the record of `id`: afterwards the record
/// cannot name its aliases. The grace of each alias starts again here, so an
/// earlier absence does not shorten it.
pub(super) async fn begin_group_leave(
    state: &AppState,
    id: &str,
    stable_group_id: Option<&str>,
) -> HashSet<String> {
    let groups = state.named_groups.live_read().await;
    let aliases = collect_same_stable_group_aliases(&groups, id, stable_group_id);
    begin_group_leave_aliases(state, &aliases);
    aliases
}

/// Call after the removal is durable, with the aliases of
/// [`begin_group_leave`]. An alias that a stored record still answers to
/// keeps everything. The live map decides, so a removal inside a re-seat
/// staging clears nothing of the live record.
pub(super) async fn clear_left_group_caches(state: &AppState, aliases: &HashSet<String>) {
    let gone: HashSet<String> = {
        let groups = state.named_groups.live_read().await;
        let stored = stored_group_ids(&groups);
        aliases
            .iter()
            .filter(|alias| !stored.contains(alias.as_str()))
            .cloned()
            .collect()
    };
    if gone.is_empty() {
        return;
    }
    crate::server::reseat_scope::outside_reseat_scope(async {
        for alias in &gone {
            listener_lifecycle::retire_unwanted_public_message_listener(state, alias).await;
        }
    })
    .await;

    let tasks = state.public_message_tasks.read().await;
    let groups = state.named_groups.live_read().await;
    let stored = stored_group_ids(&groups);
    let gone: HashSet<String> = gone
        .into_iter()
        .filter(|alias| !stored.contains(alias.as_str()))
        .collect();
    state
        .treekem_pending_events
        .write()
        .await
        .retain(|id, _| !gone.contains(id));
    remove_treekem_catchup_throttle(state, &gone).await;
    state
        .public_messages
        .write()
        .await
        .retain(|id, _| !gone.contains(id) || has_live_public_listener(&tasks, id));
}

/// The throttle keys are `group:peer:revision:epoch` and
/// `group:member:member:peer`, never the bare group id.
pub(super) async fn remove_treekem_catchup_throttle(state: &AppState, aliases: &HashSet<String>) {
    state
        .treekem_catchup_throttle
        .write()
        .await
        .retain(|key, _| !join_result_key_matches_any_group_alias(key, aliases));
}

/// `GET /groups/:id/messages` serves an id with no stored record from the
/// cache its listener fills.
fn has_live_public_listener(
    tasks: &HashMap<String, tokio::task::JoinHandle<()>>,
    group_id: &str,
) -> bool {
    tasks
        .get(group_id)
        .is_some_and(|handle| !handle.is_finished())
}

fn lock_map<T>(map: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    map.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The keys of a map that is keyed by group id.
pub(super) fn map_keys<V>(map: &std::sync::Mutex<HashMap<String, V>>) -> Vec<String> {
    lock_map(map).keys().cloned().collect()
}

async fn ids_with_group_memory(state: &AppState) -> HashSet<String> {
    let mut ids: HashSet<String> = HashSet::new();
    ids.extend(state.treekem_event_log.read().await.keys().cloned());
    ids.extend(state.treekem_pending_events.read().await.keys().cloned());
    ids.extend(state.public_messages.read().await.keys().cloned());
    ids.extend(state.group_membership_locks.read().await.keys().cloned());
    ids.extend(map_keys(&state.parked_role_updates));
    ids.extend(map_keys(&state.treekem_catchup_refusals));
    ids.extend(
        map_keys(&state.pending_join_result_processing)
            .iter()
            .filter_map(|key| key.split_once(':'))
            .map(|(group_id, _)| group_id.to_string()),
    );
    ids.extend(treekem_page_bookkeeping_group_ids(state));
    ids.extend(gss_share_hold::group_keys(state));
    ids
}

/// One sweep at `now`. The `named_groups` guard is held from the absence
/// check to the last removal, so a group stored again in between cannot lose
/// its new state.
pub(super) async fn sweep_left_groups(
    state: &AppState,
    now: tokio::time::Instant,
    grace: Duration,
) {
    // For stored groups too. An entry past the throttle window still orders
    // the epoch-ahead peer rotation, so it is not dropped at that window.
    state
        .treekem_catchup_throttle
        .write()
        .await
        .retain(|_, last| now.saturating_duration_since(*last) < grace);

    let logs_removed: Vec<String> = {
        let tasks = state.public_message_tasks.read().await;
        let groups = state.named_groups.live_read().await;
        let mut absent = ids_with_group_memory(state).await;
        {
            let stored = stored_group_ids(&groups);
            absent.retain(|id| !stored.contains(id.as_str()));
        }
        let expired: HashSet<String> = {
            let mut absent_since = state.left_group_clock.lock();
            absent_since.retain(|id, _| absent.contains(id));
            for id in absent {
                absent_since.entry(id).or_insert(now);
            }
            absent_since
                .extract_if(|_, since| now.saturating_duration_since(*since) >= grace)
                .map(|(id, _)| id)
                .collect()
        };
        if expired.is_empty() {
            return;
        }
        state
            .treekem_pending_events
            .write()
            .await
            .retain(|id, _| !expired.contains(id));
        state
            .public_messages
            .write()
            .await
            .retain(|id, _| !expired.contains(id) || has_live_public_listener(&tasks, id));
        // A clone of the lock can be made only under this map's lock, so a
        // count of one means that no task holds it or waits for it.
        state
            .group_membership_locks
            .write()
            .await
            .retain(|id, lock| !expired.contains(id) || Arc::strong_count(lock) > 1);
        lock_map(&state.pending_join_result_processing).retain(|key, lock| {
            !join_result_key_matches_any_group_alias(key, &expired) || Arc::strong_count(lock) > 1
        });
        lock_map(&state.parked_role_updates).retain(|id, _| !expired.contains(id));
        lock_map(&state.treekem_catchup_refusals).retain(|id, _| !expired.contains(id));
        let expired_ids: Vec<String> = expired.iter().cloned().collect();
        treekem_page_stopped_peers_drop_group(state, &expired_ids);
        let held: Vec<String> = gss_share_hold::group_keys(state)
            .into_iter()
            .filter(|id| expired.contains(id))
            .collect();
        if !held.is_empty() {
            gss_share_hold::forget_group(state, &held).await;
        }
        let mut logs = state.treekem_event_log.write().await;
        expired
            .into_iter()
            .filter(|id| logs.remove(id).is_some())
            .collect()
    };
    // Writes the log as it is now: the file goes only while the log is empty.
    for id in &logs_removed {
        persist_treekem_catchup_log(state, id).await;
    }
    if !logs_removed.is_empty() {
        tracing::debug!(
            groups = logs_removed.len(),
            "dropped the catch-up logs of groups this node left"
        );
    }
}

pub(in crate::server) async fn run_left_group_sweeper(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(LEFT_GROUP_SWEEP_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
        tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => break,
            _ = ticker.tick() => {}
        }
        sweep_left_groups(&state, tokio::time::Instant::now(), LEFT_GROUP_GRACE).await;
    }
}
