//! Issue #1094 slice D1 (A03 amendment of 15 Nov 2026): a grantee reads a
//! store it holds a `ShareCap::Data` grant for.
//!
//! - Granted-agent side ([`serve_data_read`]): checks the sender's grants
//!   with `Agent::share_grant_access` (the transport-authenticated machine,
//!   the grantee binding, revocation), then reads this daemon's own copy of
//!   the store and replies once.
//! - Grantee side ([`read_granted_store`], the `GET /grants/data/...`
//!   routes): sends one request and waits for the matching reply from the
//!   agent it was sent to.
//! - Slice D2 (A03 amendment of 16 Nov 2026): an `rw` grantee writes the
//!   store ([`serve_data_write`], the `PUT`/`DELETE /grants/data/...`
//!   routes). The granted agent applies the write through the same code as
//!   its own `PUT`/`DELETE /stores/:id/:key`, so the store's plane, access
//!   policy and the ADR 0110 write refusal apply unchanged.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::dm_inbox::{DmTypedPayload, DmTypedPayloadCompletion};
use crate::groups::eviction::WaitingCause;
use crate::identity::{AgentId, MachineId};
use crate::share_grant::data_read::{
    DataChangedKind, DataChangedNotice, DataReadEntry, DataReadKey, DataReadOp, DataReadReply,
    DataReadRequest, DataReadStatus, DataWriteOp, DataWriteRefusal, DataWriteRequest,
    DATA_READ_REPLY_DM_PREFIX, DATA_READ_REQUEST_DM_PREFIX, DATA_WRITE_REQUEST_DM_PREFIX,
    MAX_DATA_READ_CONTENT_TYPE_BYTES, MAX_DATA_READ_VALUE_BYTES, MAX_DATA_WRITE_VALUE_BYTES,
};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use base64::Engine as _;
use tokio::sync::{oneshot, Semaphore};

use super::state::AppState;
use super::{api_error, parse_agent_id_hex};

/// How long a grantee's HTTP call waits for the reply.
const DATA_READ_REPLY_TIMEOUT: Duration = Duration::from_secs(15);

/// Most reads a grantee may have in flight at once on this daemon.
const DATA_READ_WAITER_CAP: usize = 64;

/// Request serves (reads and writes) in flight at once on this daemon. The
/// same bound as the TreeKEM catch-up serves. Each serve holds one request
/// of at most `MAX_DATA_WRITE_VALUE_BYTES` and, for a write, one store
/// publish; 16 lets several grantees write at once without a burst of slow
/// publishes taking unbounded tasks and memory.
const DATA_SERVE_SLOTS: usize = 16;

/// Per-sender serve limit: at most this many requests per window.
const DATA_READ_SERVE_PER_WINDOW: u32 = 30;
const DATA_READ_SERVE_WINDOW_MS: u64 = 10_000;
/// Grantees the serve limiter remembers.
const DATA_READ_SERVE_SENDERS_CAP: usize = 256;
/// Senders with no data grant here share a smaller, separate bucket, so
/// strangers cannot fill the grantees' slots.
const DATA_READ_SERVE_STRANGERS_CAP: usize = 32;

/// Grantee-side waiters, by request id: the agent the request went to, and
/// where its reply goes.
pub(super) type DataReadWaiters = HashMap<String, (AgentId, oneshot::Sender<DataReadReply>)>;

/// Per-sender serve counters: window start (Unix ms) and count.
pub(super) type DataReadServeCounts = HashMap<AgentId, (u64, u32)>;

/// Serve counters: senders that hold a data grant here, and the rest.
#[derive(Debug, Default)]
pub(super) struct DataReadServeLimits {
    grantees: DataReadServeCounts,
    strangers: DataReadServeCounts,
}

/// Local event name emitted on `/events`, `/ws`, scoped `/rider/events`, and webhooks.
pub(in crate::server) const GRANT_DATA_CHANGED_EVENT: &str = "grant.data_changed";

const MAX_DATA_WATCHED_STORES: usize = 256;
const MAX_DATA_WATCHERS_PER_STORE: usize = 64;
const MAX_GRANTS_PER_NOTICE_FANOUT: usize = 2;
const MAX_RETAINED_DATA_CHANGES: usize = 256;
const DATA_CHANGED_INBOUND_PER_WINDOW: u32 = 60;
const DATA_CHANGED_INBOUND_WINDOW_MS: u64 = 10_000;
const DATA_CHANGED_INBOUND_SENDERS_CAP: usize = 256;

#[derive(Debug)]
struct WatchedStoreEntry {
    group: String,
    store: String,
    revision: u64,
    last_touch: u64,
    watchers: HashMap<(AgentId, MachineId), u64>,
}

/// Granted-agent side registry of opted-in active `ShareCap::Data` watchers.
#[derive(Debug, Default)]
pub(super) struct DataWatchRegistry {
    next_touch: u64,
    stores: HashMap<String, WatchedStoreEntry>,
}

impl DataWatchRegistry {
    pub(super) fn register(
        &mut self,
        group: &str,
        store: &str,
        agent: AgentId,
        machine: MachineId,
    ) {
        let (_, topic) = crate::kv::encrypted::group_store_identity(group, store);
        self.next_touch = self.next_touch.saturating_add(1);
        let touch = self.next_touch;
        if !self.stores.contains_key(&topic) && self.stores.len() >= MAX_DATA_WATCHED_STORES {
            if let Some(evict_topic) = self
                .stores
                .iter()
                .min_by_key(|(_, entry)| entry.last_touch)
                .map(|(t, _)| t.clone())
            {
                self.stores.remove(&evict_topic);
            }
        }
        let entry = self
            .stores
            .entry(topic)
            .or_insert_with(|| WatchedStoreEntry {
                group: group.to_string(),
                store: store.to_string(),
                revision: 0,
                last_touch: touch,
                watchers: HashMap::new(),
            });
        entry.last_touch = touch;
        if !entry.watchers.contains_key(&(agent, machine))
            && entry.watchers.len() >= MAX_DATA_WATCHERS_PER_STORE
        {
            if let Some(evict_peer) = entry
                .watchers
                .iter()
                .min_by_key(|(_, t)| **t)
                .map(|(peer, _)| *peer)
            {
                entry.watchers.remove(&evict_peer);
            }
        }
        entry.watchers.insert((agent, machine), touch);
    }

    pub(in crate::server) fn is_topic_watched(&self, topic: &str) -> bool {
        self.stores
            .get(topic)
            .is_some_and(|entry| !entry.watchers.is_empty())
    }

    pub(in crate::server) fn watched_topics(&self) -> Vec<String> {
        self.stores
            .iter()
            .filter(|(_, entry)| !entry.watchers.is_empty())
            .map(|(topic, _)| topic.clone())
            .collect()
    }
}

/// Verified invalidation event broadcast locally and retained for `?backfill`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(in crate::server) struct GrantDataChangedEvent {
    pub grant_id: String,
    pub agent_id: String,
    pub group_id: String,
    pub store_id: String,
    pub revision: u64,
    pub received_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(in crate::server) struct GrantDataChangeKey {
    pub grant_id: String,
    pub agent_id: String,
    pub group_id: String,
    pub store_id: String,
}

impl GrantDataChangedEvent {
    pub(in crate::server) fn key(&self) -> GrantDataChangeKey {
        GrantDataChangeKey {
            grant_id: self.grant_id.clone(),
            agent_id: self.agent_id.clone(),
            group_id: self.group_id.clone(),
            store_id: self.store_id.clone(),
        }
    }
}

pub(in crate::server) fn grant_data_change_key_and_rev(
    data: &serde_json::Value,
) -> Option<(GrantDataChangeKey, u64)> {
    let key = GrantDataChangeKey {
        grant_id: data.get("grant_id")?.as_str()?.to_string(),
        agent_id: data.get("agent_id")?.as_str()?.to_string(),
        group_id: data.get("group_id")?.as_str()?.to_string(),
        store_id: data.get("store_id")?.as_str()?.to_string(),
    };
    let rev = data.get("revision")?.as_u64()?;
    Some((key, rev))
}

/// Grantee-side tracker of verified `grant.data_changed` notices.
#[derive(Debug, Default)]
pub(super) struct DataChangedTracker {
    next_seq: u64,
    entries: HashMap<GrantDataChangeKey, (u64, GrantDataChangedEvent)>,
    inbound_limits: DataReadServeCounts,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The data-read DM consumer: every typed DM of the data-read routes.
/// Replies complete their waiter here; request serves run on detached
/// tasks, at most [`DATA_SERVE_SLOTS`] at once.
pub(super) async fn run_data_read_consumer(
    state: Arc<AppState>,
    mut rx: tokio::sync::mpsc::Receiver<DmTypedPayload>,
) {
    let slots = Arc::new(Semaphore::new(DATA_SERVE_SLOTS));
    loop {
        let typed = tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => break,
            typed = rx.recv() => typed,
        };
        let Some(typed) = typed else { break };
        handle_data_read_typed(&state, &slots, typed);
    }
}

/// Handle one data-read typed DM (any of the three prefixes).
///
/// A write waits on the store's disk write and gossip publish (up to the
/// 30 s GSS publish deadline), and a read on the store; a grantee's waiter
/// gives up after [`DATA_READ_REPLY_TIMEOUT`]. So a serve runs on a
/// detached task, and the consumer stays free for the next reply. With no
/// free slot the request is dropped unserved, as over the serve limit: the
/// grantee's call times out.
pub(super) fn handle_data_read_typed(
    state: &Arc<AppState>,
    slots: &Arc<Semaphore>,
    mut typed: DmTypedPayload,
) {
    // The inbox needs only the hand-off, not the serve.
    if let Some(tx) = typed.completion.take() {
        let _ = tx.send(Ok(DmTypedPayloadCompletion::Inserted));
    }
    let write = typed.payload.starts_with(DATA_WRITE_REQUEST_DM_PREFIX);
    if write || typed.payload.starts_with(DATA_READ_REQUEST_DM_PREFIX) {
        let Ok(permit) = Arc::clone(slots).try_acquire_owned() else {
            tracing::debug!("#1094: data-read serve slots full; request dropped");
            return;
        };
        let task_state = Arc::clone(state);
        if !state.spawn_detached(async move {
            let _permit = permit;
            let reply = if write {
                serve_data_write(&task_state, &typed).await
            } else {
                serve_data_read(&task_state, &typed).await
            };
            if let Some((to, reply)) = reply {
                send_payload(&task_state, to, reply);
            }
        }) {
            tracing::debug!("#1094: data-read serve skipped: shutdown closed task admission");
        }
    } else if typed.payload.starts_with(DATA_READ_REPLY_DM_PREFIX) && typed.verified {
        if let Some(reply) = DataReadReply::decode(&typed.payload) {
            complete_waiter(state, &typed.sender, reply);
        } else if let Some(notice) = DataChangedNotice::decode(&typed.payload) {
            let task_state = Arc::clone(state);
            let sender = typed.sender;
            let machine_id = typed.machine_id;
            let _ = state.spawn_detached(async move {
                handle_data_changed_notice(&task_state, sender, machine_id, notice).await;
            });
        }
    }
}

/// Whether `sender` is under the serve limit; counts this request. A
/// sender with a data grant here counts in the grantees' bucket.
fn admit_sender(state: &AppState, sender: &AgentId, grantee: bool, now: u64) -> bool {
    let mut all = state
        .data_read_serve_limits
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (limits, cap) = if grantee {
        (&mut all.grantees, DATA_READ_SERVE_SENDERS_CAP)
    } else {
        (&mut all.strangers, DATA_READ_SERVE_STRANGERS_CAP)
    };
    limits.retain(|_, (start, _)| now.saturating_sub(*start) < DATA_READ_SERVE_WINDOW_MS);
    if !limits.contains_key(sender) && limits.len() >= cap {
        return false;
    }
    let (_, count) = limits.entry(*sender).or_insert((now, 0));
    if *count >= DATA_READ_SERVE_PER_WINDOW {
        return false;
    }
    *count += 1;
    true
}

/// Granted-agent side: the reply to one request, and who gets it. `None`
/// when nothing is sent (unverified, malformed, or over the serve limit).
pub(super) async fn serve_data_read(
    state: &AppState,
    typed: &DmTypedPayload,
) -> Option<(AgentId, Vec<u8>)> {
    #[cfg(test)]
    test_seam::wait_hold(state).await;
    if !typed.verified {
        return None;
    }
    let request = DataReadRequest::decode(&typed.payload)?;
    let access = state
        .agent
        .share_grant_access(&typed.sender, &typed.machine_id)
        .await;
    if !admit_sender(state, &typed.sender, !access.data.is_empty(), now_ms()) {
        return None;
    }
    let watch_registered = if !access.allows_data_read(&request.group, &request.store) {
        None
    } else if request.watch == Some(true) {
        register_data_watcher(
            state,
            &request.group,
            &request.store,
            typed.sender,
            typed.machine_id,
        );
        Some(true)
    } else {
        None
    };
    let reply = if !access.allows_data_read(&request.group, &request.store) {
        DataReadReply::status(&request.request_id, DataReadStatus::Forbidden).encode()
    } else {
        read_local_store(state, &request, watch_registered).await
    };
    let reply = reply.or_else(|| {
        DataReadReply {
            watch_registered,
            ..DataReadReply::status(&request.request_id, DataReadStatus::Unavailable)
        }
        .encode()
    })?;
    Some((typed.sender, reply))
}

/// The reply bytes for an admitted request; `None` when this daemon cannot
/// serve it (the caller then sends `unavailable`).
async fn read_local_store(
    state: &AppState,
    request: &DataReadRequest,
    watch_registered: Option<bool>,
) -> Option<Vec<u8>> {
    let (_, topic) = crate::kv::encrypted::group_store_identity(&request.group, &request.store);
    let handle = state.kv_stores.read().await.get(&topic).cloned()?;
    let with_watch = |status| DataReadReply {
        watch_registered,
        ..DataReadReply::status(&request.request_id, status)
    };
    match &request.op {
        DataReadOp::Keys => {
            let entries = handle.keys().await.ok()?;
            let keys = entries
                .iter()
                .map(|e| DataReadKey {
                    key: e.key.clone(),
                    content_type: e.content_type.clone(),
                    size: e.value.len(),
                    updated_at: e.updated_at,
                })
                .collect();
            DataReadReply::keys_fitting_watched(&request.request_id, keys, watch_registered)
        }
        DataReadOp::Get { key } => match handle.get(key).await {
            Ok(Some(entry)) if entry.content_type.len() > MAX_DATA_READ_CONTENT_TYPE_BYTES => {
                with_watch(DataReadStatus::ContentTypeTooLong).encode()
            }
            Ok(Some(entry)) if entry.value.len() > MAX_DATA_READ_VALUE_BYTES => {
                with_watch(DataReadStatus::TooLarge).encode()
            }
            Ok(Some(entry)) => DataReadReply {
                entry: Some(DataReadEntry {
                    key: entry.key.clone(),
                    value_b64: base64::engine::general_purpose::STANDARD.encode(&entry.value),
                    content_type: entry.content_type.clone(),
                    updated_at: entry.updated_at,
                }),
                watch_registered,
                ..DataReadReply::status(&request.request_id, DataReadStatus::Ok)
            }
            .encode(),
            Ok(None) => with_watch(DataReadStatus::NotFound).encode(),
            Err(_) => None,
        },
    }
}

/// Slice D2, granted-agent side: the reply to one write request, and who
/// gets it. `None` when nothing is sent (unverified, malformed, or over the
/// serve limit, which reads and writes share).
pub(super) async fn serve_data_write(
    state: &Arc<AppState>,
    typed: &DmTypedPayload,
) -> Option<(AgentId, Vec<u8>)> {
    #[cfg(test)]
    test_seam::wait_hold(state).await;
    if !typed.verified {
        return None;
    }
    let request = DataWriteRequest::decode(&typed.payload)?;
    let access = state
        .agent
        .share_grant_access(&typed.sender, &typed.machine_id)
        .await;
    if !admit_sender(state, &typed.sender, !access.data.is_empty(), now_ms()) {
        return None;
    }
    let watch_registered = if access.allows_data_write(&request.group, &request.store)
        && request.watch == Some(true)
    {
        register_data_watcher(
            state,
            &request.group,
            &request.store,
            typed.sender,
            typed.machine_id,
        );
        Some(true)
    } else {
        None
    };
    let mut reply = if access.allows_data_write(&request.group, &request.store) {
        write_local_store(state, &request).await
    } else {
        DataReadReply::status(&request.request_id, DataReadStatus::Forbidden)
    };
    reply.watch_registered = watch_registered;
    let reply = reply.encode().or_else(|| {
        DataReadReply {
            watch_registered,
            ..DataReadReply::status(&request.request_id, DataReadStatus::Unavailable)
        }
        .encode()
    })?;
    Some((typed.sender, reply))
}

/// Apply an admitted write as this daemon's own write to the store, through
/// the `PUT`/`DELETE /stores/:id/:key` handlers.
async fn write_local_store(state: &Arc<AppState>, request: &DataWriteRequest) -> DataReadReply {
    let (_, topic) = crate::kv::encrypted::group_store_identity(&request.group, &request.store);
    let (code, Json(body)) = match &request.op {
        DataWriteOp::Put {
            key,
            value_b64,
            content_type,
        } => {
            super::routes::stores::put_kv_value(
                None,
                State(Arc::clone(state)),
                Path((topic, key.clone())),
                Json(super::routes::stores::PutValueRequest {
                    value: value_b64.clone(),
                    content_type: Some(content_type.clone()),
                }),
            )
            .await
        }
        DataWriteOp::Delete { key } => {
            super::routes::stores::delete_kv_value(
                State(Arc::clone(state)),
                Path((topic, key.clone())),
                axum::extract::Query(super::routes::stores::DeleteValueQuery::default()),
            )
            .await
        }
    };
    write_reply(&request.request_id, code, &body)
}

/// The write reply for the store handler's answer.
fn write_reply(request_id: &str, code: StatusCode, body: &serde_json::Value) -> DataReadReply {
    let status = match code {
        StatusCode::OK | StatusCode::ACCEPTED => DataReadStatus::Ok,
        // The store is not open here, or the key is not held.
        StatusCode::NOT_FOUND => DataReadStatus::Unavailable,
        StatusCode::PAYLOAD_TOO_LARGE => DataReadStatus::TooLarge,
        code if code.is_client_error() => DataReadStatus::Refused,
        _ => DataReadStatus::Unavailable,
    };
    let mut reply = DataReadReply::status(request_id, status);
    match status {
        DataReadStatus::Ok => reply.published = Some(code == StatusCode::OK),
        DataReadStatus::Refused => {
            reply.error = Some(refusal_for(code, body).as_str().to_string());
        }
        _ => {}
    }
    reply
}

/// The fixed refusal code for a store handler's refusal. The handler's own
/// error text stays on this daemon (review of #1953).
fn refusal_for(code: StatusCode, body: &serde_json::Value) -> DataWriteRefusal {
    match code {
        StatusCode::FORBIDDEN => DataWriteRefusal::StorePolicy,
        StatusCode::GONE => DataWriteRefusal::GroupAdminRevoked,
        StatusCode::CONFLICT
            if body["reason"].as_str()
                == Some(WaitingCause::WaitingForEligibleAdminRevocation.as_str()) =>
        {
            DataWriteRefusal::WaitingForEligibleAdminRevocation
        }
        StatusCode::CONFLICT => DataWriteRefusal::ImmutableKey,
        _ => DataWriteRefusal::Other,
    }
}

/// Send one data-read DM, one attempt, off the caller's task.
fn send_payload(state: &AppState, to: AgentId, payload: Vec<u8>) {
    #[cfg(test)]
    test_seam::record(state, to, payload.clone());
    let agent = Arc::clone(&state.agent);
    state.spawn_detached(async move {
        let mut config = crate::server::routes::named_groups::named_group_direct_delivery_config();
        config.require_gossip = true;
        config.max_retries = 0;
        if let Err(error) = agent.send_direct_with_config(&to, payload, config).await {
            tracing::debug!(%error, "#1094: data-read DM was not delivered (best effort)");
        }
    });
}

/// Grantee side: hand a reply to the waiter for its request id, when the
/// reply comes from the agent that request went to.
pub(super) fn complete_waiter(state: &AppState, from: &AgentId, reply: DataReadReply) {
    let mut waiters = state
        .data_read_waiters
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if waiters
        .get(&reply.request_id)
        .is_some_and(|(to, _)| to == from)
    {
        if let Some((_, tx)) = waiters.remove(&reply.request_id) {
            let _ = tx.send(reply);
        }
    }
}

fn register_data_watcher(
    state: &AppState,
    group: &str,
    store: &str,
    agent: AgentId,
    machine: MachineId,
) {
    state
        .data_watch_registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .register(group, store, agent, machine);
}

/// Granted-agent side: push one coalesced `DataChangedNotice` to each active,
/// non-revoked opted-in grantee watching `topic`, pruning expired/revoked
/// watchers immediately. Returns `true` when any watcher evaluation returned
/// `Busy` so the coalescer can retry after `min_interval` without pruning.
pub(in crate::server) async fn flush_watched_store_invalidation(
    state: &AppState,
    topic: &str,
) -> bool {
    let snapshot = {
        let registry = state
            .data_watch_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        registry.stores.get(topic).map(|entry| {
            (
                entry.group.clone(),
                entry.store.clone(),
                entry.watchers.keys().copied().collect::<Vec<_>>(),
            )
        })
    };
    let Some((group, store, watchers)) = snapshot else {
        return false;
    };
    if watchers.is_empty() {
        return false;
    }

    let key = (group.clone(), store.clone());
    let mut stale = Vec::new();
    let mut any_busy = false;
    let mut active_by_agent: HashMap<AgentId, std::collections::BTreeSet<[u8; 32]>> =
        HashMap::new();
    for (grantee_agent, grantee_machine) in watchers {
        match state
            .agent
            .share_grant_access_nonblocking(&grantee_agent, &grantee_machine)
            .await
        {
            crate::owner_trust::NonblockingEval::Busy => {
                any_busy = true;
            }
            crate::owner_trust::NonblockingEval::Done(eval) => {
                match eval.data_grant_ids.get(&key) {
                    Some(ids) if !ids.is_empty() => {
                        let slot = active_by_agent.entry(grantee_agent).or_default();
                        for id in ids {
                            if slot.len() >= MAX_GRANTS_PER_NOTICE_FANOUT {
                                break;
                            }
                            slot.insert(*id);
                        }
                    }
                    _ => stale.push((grantee_agent, grantee_machine)),
                }
            }
        }
    }

    let revision = {
        let mut registry = state
            .data_watch_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = registry.stores.get_mut(topic) else {
            return false;
        };
        for peer in stale {
            entry.watchers.remove(&peer);
        }
        if entry.watchers.is_empty() {
            registry.stores.remove(topic);
            return false;
        }
        if active_by_agent.is_empty() {
            return any_busy;
        }
        entry.revision = entry.revision.saturating_add(1);
        entry.revision
    };

    for (grantee_agent, grant_ids) in active_by_agent {
        for grant_id in grant_ids {
            let notice = DataChangedNotice {
                kind: DataChangedKind::DataChanged,
                grant_id: hex::encode(grant_id),
                group_id: group.clone(),
                store_id: store.clone(),
                revision,
            };
            if let Some(payload) = notice.encode() {
                send_payload(state, grantee_agent, payload);
            }
        }
    }
    any_busy
}

fn admit_inbound_notice(state: &AppState, sender: &AgentId, now: u64) -> bool {
    let mut tracker = state
        .data_changed_tracker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    tracker
        .inbound_limits
        .retain(|_, (start, _)| now.saturating_sub(*start) < DATA_CHANGED_INBOUND_WINDOW_MS);
    if !tracker.inbound_limits.contains_key(sender)
        && tracker.inbound_limits.len() >= DATA_CHANGED_INBOUND_SENDERS_CAP
    {
        return false;
    }
    let (_, count) = tracker.inbound_limits.entry(*sender).or_insert((now, 0));
    if *count >= DATA_CHANGED_INBOUND_PER_WINDOW {
        return false;
    }
    *count += 1;
    true
}

async fn received_grant_allows_notice(
    state: &AppState,
    grant_id: &[u8; 32],
    sender: &AgentId,
    machine_id: Option<&MachineId>,
    group_id: &str,
    store_id: &str,
) -> bool {
    let Some(store) = state.agent.share_grant_store() else {
        return false;
    };
    let Some(grant) = store.received_grant(grant_id) else {
        return false;
    };
    let now_unix = state.agent.owner_trust().now_unix_secs();
    if now_unix == 0 || !grant.is_active_at(now_unix) {
        return false;
    }
    if !grant.agents.contains(sender) {
        return false;
    }
    let covers_store = grant.caps.iter().any(|cap| {
        matches!(
            cap,
            crate::share_grant::ShareCap::Data { group, store, .. }
                if group == group_id && store == store_id
        )
    });
    if !covers_store {
        return false;
    }
    {
        let contacts = state.contacts.read().await;
        if let Some(machine) = machine_id {
            let decision = crate::trust::TrustEvaluator::new(&contacts).evaluate(
                &crate::trust::TrustContext {
                    agent_id: sender,
                    machine_id: machine,
                },
            );
            if matches!(
                decision,
                crate::trust::TrustDecision::RejectBlocked
                    | crate::trust::TrustDecision::RejectMachineMismatch
            ) {
                return false;
            }
        } else if contacts
            .get(sender)
            .is_some_and(|c| c.trust_level == crate::contacts::TrustLevel::Blocked)
        {
            return false;
        }
    }
    let revoked_arc = state.agent.revocation_set();
    let revoked = revoked_arc.read().await;
    if revoked.revocation_resync_required()
        || revoked.is_share_grant_revoked(&grant.grant_id, &grant.owner)
        || revoked.is_agent_revoked(sender)
    {
        return false;
    }
    if let Some(machine) = machine_id {
        if revoked.is_machine_revoked(machine) || revoked.is_binding_revoked(sender, machine) {
            return false;
        }
    }
    true
}

/// Grantee side: verify that `notice` was sent by an active, non-revoked
/// grantor bound to `notice.grant_id` covering `(group_id, store_id)`, retain
/// the latest revision for `?backfill`, and emit `grant.data_changed`.
pub(super) async fn handle_data_changed_notice(
    state: &AppState,
    sender: AgentId,
    machine_id: MachineId,
    notice: DataChangedNotice,
) {
    let Some(grant_id_bytes) = notice.grant_id_bytes() else {
        return;
    };
    let received_at = now_ms();
    if !admit_inbound_notice(state, &sender, received_at) {
        return;
    }
    if !received_grant_allows_notice(
        state,
        &grant_id_bytes,
        &sender,
        Some(&machine_id),
        &notice.group_id,
        &notice.store_id,
    )
    .await
    {
        return;
    }
    let event = GrantDataChangedEvent {
        grant_id: notice.grant_id,
        agent_id: hex::encode(sender.as_bytes()),
        group_id: notice.group_id,
        store_id: notice.store_id,
        revision: notice.revision,
        received_at,
    };
    let accepted = {
        let mut tracker = state
            .data_changed_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = event.key();
        if tracker
            .entries
            .get(&key)
            .is_some_and(|(_, prev)| prev.revision >= event.revision)
        {
            false
        } else {
            if !tracker.entries.contains_key(&key)
                && tracker.entries.len() >= MAX_RETAINED_DATA_CHANGES
            {
                if let Some(evict_key) = tracker
                    .entries
                    .iter()
                    .min_by_key(|(_, (seq, _))| *seq)
                    .map(|(k, _)| k.clone())
                {
                    tracker.entries.remove(&evict_key);
                }
            }
            tracker.next_seq = tracker.next_seq.saturating_add(1);
            let seq = tracker.next_seq;
            tracker.entries.insert(key, (seq, event.clone()));
            true
        }
    };
    if !accepted {
        return;
    }
    let _ = state.broadcast_tx.send(super::sse::SseEvent {
        event_type: GRANT_DATA_CHANGED_EVENT.to_string(),
        data: serde_json::to_value(&event).unwrap_or_default(),
    });
}

/// Snapshot up to `limit` active, non-revoked retained `grant.data_changed`
/// events in oldest-to-newest arrival order for `?backfill` consumers.
pub(in crate::server) async fn active_grant_data_changes_for_backfill(
    state: &AppState,
    limit: usize,
) -> Vec<GrantDataChangedEvent> {
    if limit == 0 {
        return Vec::new();
    }
    let mut snapshot: Vec<(u64, GrantDataChangeKey, GrantDataChangedEvent)> = {
        let tracker = state
            .data_changed_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tracker
            .entries
            .iter()
            .map(|(k, (seq, ev))| (*seq, k.clone(), ev.clone()))
            .collect()
    };
    snapshot.sort_by_key(|(seq, _, _)| *seq);

    let mut stale_keys = Vec::new();
    let mut active = Vec::new();
    for (_, key, ev) in snapshot {
        let mut grant_id = [0u8; 32];
        let Ok(sender) = parse_agent_id_hex(&ev.agent_id) else {
            stale_keys.push(key);
            continue;
        };
        if hex::decode_to_slice(&ev.grant_id, &mut grant_id).is_err() {
            stale_keys.push(key);
            continue;
        };
        if received_grant_allows_notice(state, &grant_id, &sender, None, &ev.group_id, &ev.store_id)
            .await
        {
            active.push(ev);
        } else {
            stale_keys.push(key);
        }
    }
    if !stale_keys.is_empty() {
        let mut tracker = state
            .data_changed_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for key in stale_keys {
            tracker.entries.remove(&key);
        }
    }
    if active.len() > limit {
        active.drain(0..(active.len() - limit));
    }
    active
}

/// Removes its waiter on drop (timeout, send failure, or a dropped call).
struct WaiterGuard<'a> {
    state: &'a AppState,
    request_id: String,
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.state
            .data_read_waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.request_id);
    }
}

fn reply_response(reply: DataReadReply) -> (StatusCode, Json<serde_json::Value>) {
    match reply.status {
        DataReadStatus::Ok => {
            let mut body = serde_json::json!({ "ok": true });
            if let Some(keys) = reply.keys {
                body["keys"] = serde_json::json!(keys);
                body["truncated"] = serde_json::json!(reply.truncated);
            }
            if let Some(entry) = reply.entry {
                body["key"] = serde_json::json!(entry.key);
                body["value"] = serde_json::json!(entry.value_b64);
                body["content_type"] = serde_json::json!(entry.content_type);
                body["updated_at"] = serde_json::json!(entry.updated_at);
            }
            if let Some(published) = reply.published {
                body["published"] = serde_json::json!(published);
            }
            (StatusCode::OK, Json(body))
        }
        DataReadStatus::Refused => api_error(
            StatusCode::CONFLICT,
            format!(
                "the granted agent's store refused the write: {}",
                DataWriteRefusal::from_wire(reply.error.as_deref().unwrap_or_default()).describe()
            ),
        ),
        DataReadStatus::Forbidden => api_error(
            StatusCode::FORBIDDEN,
            "the granted agent holds no grant that lets this agent do this to the store",
        ),
        DataReadStatus::NotFound => api_error(StatusCode::NOT_FOUND, "key not found"),
        DataReadStatus::TooLarge => api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "the value is over the {MAX_DATA_READ_VALUE_BYTES}-byte limit of a granted read"
            ),
        ),
        DataReadStatus::ContentTypeTooLong => api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "the value's content type is over the {MAX_DATA_READ_CONTENT_TYPE_BYTES}-byte limit of a granted read"
            ),
        ),
        DataReadStatus::Unavailable => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "the granted agent cannot serve this store now",
        ),
    }
}

/// Review of #1966: a group, store or key that is empty, `.` or `..` is
/// refused (400). A URL client resolves dot segments, so such a part never
/// names what the caller meant, and the CLI refuses it too.
fn dot_segment_refusal(
    parts: [&str; 2],
    key: Option<&str>,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    parts
        .into_iter()
        .chain(key)
        .any(|part| matches!(part, "" | "." | ".."))
        .then(|| {
            api_error(
                StatusCode::BAD_REQUEST,
                "group, store and key cannot be empty, `.` or `..`",
            )
        })
}

/// Grantee side: read `op` of `(group, store)` from `agent`.
pub(super) async fn read_granted_store(
    state: &AppState,
    agent: AgentId,
    group: String,
    store: String,
    op: DataReadOp,
) -> (StatusCode, Json<serde_json::Value>) {
    if let Some(refusal) = dot_segment_refusal([group.as_str(), store.as_str()], op.key()) {
        return refusal;
    }
    let encode = |request_id| {
        DataReadRequest {
            request_id,
            group,
            store,
            op,
            watch: Some(true),
        }
        .encode()
    };
    let bit = crate::dm::CapabilityRegistry::DATA_READ_V1;
    call_granted_agent(state, agent, encode, bit, "data_read_v1").await
}

/// Slice D2, grantee side: write `op` to `(group, store)` on `agent`.
pub(super) async fn write_granted_store(
    state: &AppState,
    agent: AgentId,
    group: String,
    store: String,
    op: DataWriteOp,
) -> (StatusCode, Json<serde_json::Value>) {
    if let Some(refusal) = dot_segment_refusal([group.as_str(), store.as_str()], Some(op.key())) {
        return refusal;
    }
    let encode = |request_id| {
        DataWriteRequest {
            request_id,
            group,
            store,
            op,
            watch: Some(true),
        }
        .encode()
    };
    let bit = crate::dm::CapabilityRegistry::DATA_WRITE_V1;
    call_granted_agent(state, agent, encode, bit, "data_write_v1").await
}

/// Send one request, built by `encode` from a fresh request id, to `agent`
/// when its current verified advert sets `bit`, and answer with its reply.
async fn call_granted_agent(
    state: &AppState,
    agent: AgentId,
    encode: impl FnOnce(String) -> Option<Vec<u8>>,
    bit: u64,
    capability: &str,
) -> (StatusCode, Json<serde_json::Value>) {
    let request_id = hex::encode(rand::random::<[u8; 16]>());
    let Some(payload) = encode(request_id.clone()) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "group, store or key is empty or too long",
        );
    };
    if state
        .agent
        .capability_store()
        .verified_registry_supports(&agent, bit)
        != Some(true)
    {
        return api_error(
            StatusCode::FAILED_DEPENDENCY,
            format!("the agent does not advertise {capability}"),
        );
    }
    let rx = {
        let mut waiters = state
            .data_read_waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if waiters.len() >= DATA_READ_WAITER_CAP {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many requests in flight",
            );
        }
        let (tx, rx) = oneshot::channel();
        waiters.insert(request_id.clone(), (agent, tx));
        rx
    };
    let _guard = WaiterGuard { state, request_id };
    send_payload(state, agent, payload);
    match tokio::time::timeout(DATA_READ_REPLY_TIMEOUT, rx).await {
        Ok(Ok(reply)) => reply_response(reply),
        _ => api_error(
            StatusCode::GATEWAY_TIMEOUT,
            "no reply from the granted agent",
        ),
    }
}

/// `GET /grants/data/:agent/:group/:store`: the keys of a granted store.
pub(super) async fn get_granted_store_keys(
    State(state): State<Arc<AppState>>,
    Path((agent, group, store)): Path<(String, String, String)>,
) -> (StatusCode, Json<serde_json::Value>) {
    let Ok(agent) = parse_agent_id_hex(&agent) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid agent id");
    };
    read_granted_store(&state, agent, group, store, DataReadOp::Keys).await
}

/// `GET /grants/data/:agent/:group/:store/:key`: one value of a granted
/// store.
pub(super) async fn get_granted_store_value(
    State(state): State<Arc<AppState>>,
    Path((agent, group, store, key)): Path<(String, String, String, String)>,
) -> (StatusCode, Json<serde_json::Value>) {
    let Ok(agent) = parse_agent_id_hex(&agent) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid agent id");
    };
    read_granted_store(&state, agent, group, store, DataReadOp::Get { key }).await
}

/// Body of `PUT /grants/data/:agent/:group/:store/:key`.
#[derive(Debug, serde::Deserialize)]
pub(super) struct PutGrantedValueRequest {
    /// Base64 of the value bytes.
    value: String,
    /// The value's content type (default `application/octet-stream`).
    content_type: Option<String>,
}

/// `PUT /grants/data/:agent/:group/:store/:key`: set one value of a granted
/// store (slice D2; the grant must be `rw`).
pub(super) async fn put_granted_store_value(
    State(state): State<Arc<AppState>>,
    Path((agent, group, store, key)): Path<(String, String, String, String)>,
    Json(req): Json<PutGrantedValueRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    let Ok(agent) = parse_agent_id_hex(&agent) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid agent id");
    };
    let Ok(value) = base64::engine::general_purpose::STANDARD.decode(&req.value) else {
        return api_error(StatusCode::BAD_REQUEST, "value is not base64");
    };
    if value.len() > MAX_DATA_WRITE_VALUE_BYTES {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "the value is over the {MAX_DATA_WRITE_VALUE_BYTES}-byte limit of a granted write"
            ),
        );
    }
    let content_type = req
        .content_type
        .unwrap_or_else(|| "application/octet-stream".to_string());
    if content_type.len() > MAX_DATA_READ_CONTENT_TYPE_BYTES {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "the content type is over the {MAX_DATA_READ_CONTENT_TYPE_BYTES}-byte limit of a granted write"
            ),
        );
    }
    let op = DataWriteOp::Put {
        key,
        value_b64: base64::engine::general_purpose::STANDARD.encode(value),
        content_type,
    };
    write_granted_store(&state, agent, group, store, op).await
}

/// `DELETE /grants/data/:agent/:group/:store/:key`: remove one key of a
/// granted store (slice D2; the grant must be `rw`).
pub(super) async fn delete_granted_store_value(
    State(state): State<Arc<AppState>>,
    Path((agent, group, store, key)): Path<(String, String, String, String)>,
) -> (StatusCode, Json<serde_json::Value>) {
    let Ok(agent) = parse_agent_id_hex(&agent) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid agent id");
    };
    write_granted_store(&state, agent, group, store, DataWriteOp::Delete { key }).await
}

#[cfg(test)]
pub(super) mod test_seam {
    use crate::identity::AgentId;
    use crate::server::state::AppState;
    use std::sync::{Arc, Mutex};

    type Sent = (String, AgentId, Vec<u8>);
    static SENT: Mutex<Vec<Sent>> = Mutex::new(Vec::new());
    type Hold = (String, Arc<tokio::sync::Semaphore>);
    static HOLDS: Mutex<Vec<Hold>> = Mutex::new(Vec::new());

    /// Hold every request serve on `state` until the returned gate is
    /// closed.
    pub(in crate::server) fn hold_serves(state: &AppState) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        HOLDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((
                hex::encode(state.agent.agent_id().as_bytes()),
                Arc::clone(&gate),
            ));
        gate
    }

    /// Wait while a hold on `state` is open.
    pub(super) async fn wait_hold(state: &AppState) {
        let me = hex::encode(state.agent.agent_id().as_bytes());
        let gate = HOLDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(agent, _)| *agent == me)
            .map(|(_, gate)| Arc::clone(gate));
        if let Some(gate) = gate {
            // A closed gate is an error here: the hold is released.
            let _ = gate.acquire().await;
        }
    }

    pub(super) fn record(state: &AppState, to: AgentId, payload: Vec<u8>) {
        let from = hex::encode(state.agent.agent_id().as_bytes());
        SENT.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((from, to, payload));
    }

    /// The data-read DMs `state` sent, oldest first.
    pub(in crate::server) fn sent_by(state: &AppState) -> Vec<(AgentId, Vec<u8>)> {
        let from = hex::encode(state.agent.agent_id().as_bytes());
        SENT.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(sender, _, _)| *sender == from)
            .map(|(_, to, payload)| (*to, payload.clone()))
            .collect()
    }
}

#[cfg(test)]
#[path = "data_read_tests.rs"]
mod tests;
