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

use crate::contacts::{ContactStore, IdentityType, TrustLevel};
use crate::dm_inbox::{DmTypedPayload, DmTypedPayloadCompletion};
use crate::groups::eviction::WaitingCause;
use crate::identity::{AgentId, MachineId};
use crate::revocation::RevocationSet;
use crate::share_grant::data_read::{
    DataChangedNotice, DataReadEntry, DataReadKey, DataReadOp, DataReadReply, DataReadRequest,
    DataReadStatus, DataWriteOp, DataWriteRefusal, DataWriteRequest, DATA_READ_REPLY_DM_PREFIX,
    DATA_READ_REQUEST_DM_PREFIX, DATA_WRITE_REQUEST_DM_PREFIX, MAX_DATA_READ_CONTENT_TYPE_BYTES,
    MAX_DATA_READ_VALUE_BYTES, MAX_DATA_WRITE_VALUE_BYTES,
};
use crate::share_grant::ShareGrant;
use crate::trust::{TrustContext, TrustDecision, TrustEvaluator};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use base64::Engine as _;
use tokio::sync::{oneshot, Notify, Semaphore};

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

/// Local event name emitted on `/events`, `/ws` and webhooks, never to riders.
pub(in crate::server) const GRANT_DATA_CHANGED_EVENT: &str = "grant.data_changed";

/// Internal broadcast event: inbound notices were dropped, so every listener
/// gets a `resync` for `grant.data_changed`.
pub(in crate::server) const GRANT_DATA_RESYNC_EVENT: &str = "grant.data_changed.resync";

pub(in crate::server) const MAX_RETAINED_DATA_CHANGES: usize = 2048;
/// Most retained changes of one sender. Over it, its own oldest one goes.
const MAX_RETAINED_DATA_CHANGES_PER_SENDER: usize = 256;
/// Senders whose notices are taken at once, one task each.
const DATA_CHANGED_INBOUND_SENDERS_CAP: usize = 256;
/// Stores (per grant) followed at once for one sender: every notice that one
/// granted agent can owe this install.
const DATA_CHANGED_INBOUND_STORES_CAP: usize = super::data_watch::MAX_NOTICES_PER_GRANTEE;
/// Notices for one store closer than this are merged. A granted agent sends no
/// faster.
const DATA_CHANGED_INBOUND_INTERVAL: Duration = Duration::from_secs(1);
const DATA_CHANGED_RESYNC_DELAY: Duration = Duration::from_secs(10);

/// Verified invalidation event broadcast locally and retained for `?backfill`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub(in crate::server) struct GrantDataChangedEvent {
    pub grant_id: String,
    pub agent_id: String,
    pub group_id: String,
    pub store_id: String,
    pub revision: u64,
    /// Local arrival time (Unix ms), strictly increasing per daemon run.
    pub received_at: u64,
}

impl serde::Serialize for GrantDataChangedEvent {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self {
            grant_id,
            agent_id,
            group_id,
            store_id,
            revision,
            received_at,
        } = self;

        #[derive(serde::Serialize)]
        struct View<'a> {
            grant_id: &'a str,
            agent_id: &'a str,
            group_id: &'a str,
            store_id: &'a str,
            revision: u64,
            received_at: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            received_at_utc: Option<String>,
        }
        View {
            grant_id,
            agent_id,
            group_id,
            store_id,
            revision: *revision,
            received_at: *received_at,
            received_at_utc: x0x_api::timestamp::try_format_utc_rfc3339_ms(*received_at),
        }
        .serialize(serializer)
    }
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

/// Delivers each `grant.data_changed` once to one listener whose backfill
/// overlaps its live tap.
#[derive(Debug, Default)]
pub(in crate::server) struct GrantDataReplayGate {
    replaying: bool,
    delivered: HashMap<GrantDataChangeKey, u64>,
}

impl GrantDataReplayGate {
    /// `replaying`: a backfill is about to run; end it with
    /// [`Self::finish_replay`].
    pub(in crate::server) fn new(replaying: bool) -> Self {
        Self {
            replaying,
            delivered: HashMap::new(),
        }
    }

    /// Whether to deliver `event`, from either source.
    pub(in crate::server) fn admit(&mut self, event: &GrantDataChangedEvent) -> bool {
        let key = event.key();
        if self
            .delivered
            .get(&key)
            .is_some_and(|stamp| *stamp >= event.received_at)
        {
            return false;
        }
        if self.replaying {
            self.delivered.insert(key, event.received_at);
        } else {
            self.delivered.remove(&key);
        }
        true
    }

    /// [`Self::admit`] for a broadcast event's JSON.
    pub(in crate::server) fn admit_live(&mut self, data: &serde_json::Value) -> bool {
        <GrantDataChangedEvent as serde::Deserialize>::deserialize(data)
            .is_ok_and(|event| self.admit(&event))
    }

    pub(in crate::server) fn finish_replay(&mut self) {
        self.replaying = false;
    }
}

#[derive(Debug, Clone)]
struct RetainedChange {
    machine: MachineId,
    event: GrantDataChangedEvent,
    /// The granted agent confirmed the watch after this event, so its next
    /// lower revision is a restarted count, not a late notice.
    watch_confirmed: bool,
    /// The highest lower revision already answered with a `resync`, so a
    /// repeat of it is not.
    resynced_revision: u64,
    /// A backfill already gave a `resync` for this entry while it was `Held`.
    held_resynced: bool,
}

impl DataChangedTracker {
    /// `agent` confirmed the watch on `(group, store)`. Its revisions may have
    /// restarted if it lost its watch file, so a lower one is accepted next.
    fn confirm_watch(&mut self, agent: &AgentId, group: &str, store: &str) {
        let agent = hex::encode(agent.as_bytes());
        for (key, retained) in &mut self.entries {
            if key.agent_id == agent && key.group_id == group && key.store_id == store {
                retained.watch_confirmed = true;
            }
        }
    }

    /// Make room for a new entry of `agent_id`. A sender at its share loses
    /// its own oldest entry. If all shares together are full, the sender with
    /// the most entries loses one, so a sender with few keeps them.
    fn make_room(&mut self, agent_id: &str) {
        let mut held: HashMap<&str, usize> = HashMap::new();
        for key in self.entries.keys() {
            *held.entry(&key.agent_id).or_default() += 1;
        }
        let own = held.get(agent_id).copied().unwrap_or_default();
        let from = if own >= MAX_RETAINED_DATA_CHANGES_PER_SENDER {
            Some(agent_id)
        } else if self.entries.len() >= MAX_RETAINED_DATA_CHANGES {
            held.into_iter()
                .max_by_key(|(id, count)| (*count, *id == agent_id))
                .map(|(id, _)| id)
        } else {
            None
        };
        let oldest = from.and_then(|from| {
            self.entries
                .iter()
                .filter(|(key, _)| key.agent_id == from)
                .min_by_key(|(_, retained)| retained.event.received_at)
                .map(|(key, _)| key.clone())
        });
        if let Some(oldest) = oldest {
            self.entries.remove(&oldest);
        }
    }
}

/// Grantee-side tracker of verified `grant.data_changed` notices.
#[derive(Debug, Default)]
pub(super) struct DataChangedTracker {
    last_received_at: u64,
    entries: HashMap<GrantDataChangeKey, RetainedChange>,
    inbound: HashMap<AgentId, SenderInbox>,
    resync_scheduled: bool,
}

fn tracker(state: &AppState) -> std::sync::MutexGuard<'_, DataChangedTracker> {
    state
        .data_changed_tracker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn now_ms() -> u64 {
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
        handle_data_read_typed(&state, &slots, typed).await;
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
pub(super) async fn handle_data_read_typed(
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
            receive_data_changed_notice(state, typed.sender, typed.machine_id, notice);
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
    let allowed = access.allows_data_read(&request.group, &request.store);
    // Before the read: a change that lands between the two is then notified.
    let watch_registered = if allowed {
        super::data_watch::apply_watch_request(
            state,
            &request.group,
            &request.store,
            typed.sender,
            typed.machine_id,
            request.watch,
        )
        .await
    } else {
        None
    };
    let reply = if allowed {
        read_local_store(state, &request, watch_registered).await
    } else {
        DataReadReply::status(&request.request_id, DataReadStatus::Forbidden).encode()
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
            // Within the bounds above the reply always fits (const-checked
            // in `share_grant::data_read`); `None` would answer unavailable.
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
    let allowed = access.allows_data_write(&request.group, &request.store);
    let watch_registered = if allowed {
        super::data_watch::apply_watch_request(
            state,
            &request.group,
            &request.store,
            typed.sender,
            typed.machine_id,
            request.watch,
        )
        .await
    } else {
        None
    };
    let mut reply = if allowed {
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
                None,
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
        send_once(&agent, to, payload).await;
    });
}

/// Send one data-read DM, one attempt. Returns whether the recipient
/// acknowledged it.
pub(super) async fn send_frame(state: &AppState, to: AgentId, payload: Vec<u8>) -> bool {
    #[cfg(test)]
    {
        test_seam::record(state, to, payload.clone());
        if test_seam::is_online(state, &to) {
            return true;
        }
    }
    send_once(&state.agent, to, payload).await
}

/// Gossip only, and only with the recipient's ACK. A recipient whose data-read
/// route is full withholds that ACK, so a notice it dropped counts as not
/// delivered. A raw-QUIC receipt would not show the drop.
fn send_config() -> crate::dm::DmSendConfig {
    let mut config = crate::server::routes::named_groups::named_group_direct_delivery_config();
    config.require_gossip = true;
    config.max_retries = 0;
    config
}

async fn send_once(agent: &crate::Agent, to: AgentId, payload: Vec<u8>) -> bool {
    match agent
        .send_direct_with_config(&to, payload, send_config())
        .await
    {
        Ok(_) => true,
        Err(error) => {
            tracing::debug!(%error, "#1094: data-read DM was not delivered");
            false
        }
    }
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

/// The machine is part of the key, so a notice from another machine of the
/// sender cannot replace one that is still to be checked.
type InboundKey = (MachineId, String, String, String);

fn inbound_key(machine: MachineId, notice: &DataChangedNotice) -> InboundKey {
    (
        machine,
        notice.grant_id.clone(),
        notice.group_id.clone(),
        notice.store_id.clone(),
    )
}

/// One store of one sender: the newest notice not yet handled, and when it may
/// be.
#[derive(Debug)]
struct InboundStore {
    due: tokio::time::Instant,
    waiting: Option<DataChangedNotice>,
}

/// Notices of one sender, merged per store. It exists while its task runs.
#[derive(Debug, Default)]
struct SenderInbox {
    stores: HashMap<InboundKey, InboundStore>,
    wake: Arc<Notify>,
}

enum InboxStep {
    Handle(Vec<(MachineId, DataChangedNotice)>),
    Wait(tokio::time::Instant, Arc<Notify>),
}

impl SenderInbox {
    /// Whether the notice was taken or is covered by a newer one.
    fn push(&mut self, machine: MachineId, notice: DataChangedNotice) -> bool {
        let key = inbound_key(machine, &notice);
        if let Some(store) = self.stores.get_mut(&key) {
            if store
                .waiting
                .as_ref()
                .is_none_or(|waiting| waiting.revision < notice.revision)
            {
                store.waiting = Some(notice);
            }
        } else if self.stores.len() < DATA_CHANGED_INBOUND_STORES_CAP {
            self.stores.insert(
                key,
                InboundStore {
                    due: tokio::time::Instant::now(),
                    waiting: Some(notice),
                },
            );
        } else {
            return false;
        }
        self.wake.notify_one();
        true
    }

    /// What its task does next; `None` when nothing is left.
    fn step(&mut self) -> Option<InboxStep> {
        let now = tokio::time::Instant::now();
        self.stores
            .retain(|_, store| store.waiting.is_some() || store.due > now);
        let mut ready = Vec::new();
        for ((machine, ..), store) in &mut self.stores {
            if store.due <= now {
                if let Some(notice) = store.waiting.take() {
                    store.due = now + DATA_CHANGED_INBOUND_INTERVAL;
                    ready.push((*machine, notice));
                }
            }
        }
        if !ready.is_empty() {
            return Some(InboxStep::Handle(ready));
        }
        let due = self.stores.values().map(|store| store.due).min()?;
        Some(InboxStep::Wait(due, Arc::clone(&self.wake)))
    }
}

/// Grantee side: take one notice from the wire, without waiting: replies need
/// this task. Only an accepted grantor with an active grant
/// ([`grant_standing`]) may use an inbox, so nobody else can suppress a
/// grantor's notices. While a writer holds the contacts or revocations, the
/// sender cannot be checked here; its inbox task then waits for the locks. A
/// notice with no room becomes a `resync`.
fn receive_data_changed_notice(
    state: &Arc<AppState>,
    sender: AgentId,
    machine: MachineId,
    notice: DataChangedNotice,
) {
    let Some(grant) = notice
        .grant_id_bytes()
        .and_then(|id| held_grant(state, &id, &sender, &notice.group_id, &notice.store_id))
    else {
        return;
    };
    if try_grant_standing(state, &grant, &sender, &machine) == Some(NoticeStanding::Denied) {
        return;
    }
    let (taken, start) = {
        let mut tracker = tracker(state);
        let start = !tracker.inbound.contains_key(&sender);
        if start && tracker.inbound.len() >= DATA_CHANGED_INBOUND_SENDERS_CAP {
            (false, false)
        } else {
            let inbox = tracker.inbound.entry(sender).or_default();
            (inbox.push(machine, notice), start)
        }
    };
    if !taken {
        schedule_data_changed_resync(state);
    }
    if start {
        let task_state = Arc::clone(state);
        if !state.spawn_detached(async move { run_sender_inbox(&task_state, sender).await }) {
            tracker(state).inbound.remove(&sender);
        }
    }
}

async fn run_sender_inbox(state: &Arc<AppState>, sender: AgentId) {
    loop {
        let step = {
            let mut tracker = tracker(state);
            let step = tracker.inbound.get_mut(&sender).and_then(SenderInbox::step);
            if step.is_none() {
                tracker.inbound.remove(&sender);
            }
            step
        };
        match step {
            None => return,
            Some(InboxStep::Handle(ready)) => {
                for (machine, notice) in ready {
                    let key = inbound_key(machine, &notice);
                    let standing = handle_data_changed_notice(state, sender, machine, notice).await;
                    if standing == NoticeStanding::Denied {
                        forget_denied(state, &sender, &key);
                    }
                }
            }
            Some(InboxStep::Wait(due, wake)) => tokio::select! {
                biased;
                () = state.shutdown_started.cancelled() => {
                    tracker(state).inbound.remove(&sender);
                    return;
                }
                () = wake.notified() => {}
                () = tokio::time::sleep_until(due) => {}
            },
        }
    }
}

/// Free the room of a sender that turned out not to be accepted.
fn forget_denied(state: &AppState, sender: &AgentId, key: &InboundKey) {
    if let Some(inbox) = tracker(state).inbound.get_mut(sender) {
        if inbox
            .stores
            .get(key)
            .is_some_and(|store| store.waiting.is_none())
        {
            inbox.stores.remove(key);
        }
    }
}

/// Tell every listener to re-read its granted stores, once, after
/// [`DATA_CHANGED_RESYNC_DELAY`], so the one `resync` covers every drop before
/// it.
fn schedule_data_changed_resync(state: &Arc<AppState>) {
    if std::mem::replace(&mut tracker(state).resync_scheduled, true) {
        return;
    }
    let task_state = Arc::clone(state);
    let admitted = state.spawn_detached(async move {
        tokio::select! {
            biased;
            () = task_state.shutdown_started.cancelled() => return,
            () = tokio::time::sleep(DATA_CHANGED_RESYNC_DELAY) => {}
        }
        tracker(&task_state).resync_scheduled = false;
        let _ = task_state.broadcast_tx.send(super::sse::SseEvent {
            event_type: GRANT_DATA_RESYNC_EVENT.to_string(),
            data: serde_json::json!({}),
        });
    });
    if !admitted {
        tracker(state).resync_scheduled = false;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoticeStanding {
    Allowed,
    /// Cannot be decided now (no clock, or a revocation resync is pending).
    Held,
    Denied,
}

fn held_grant(
    state: &AppState,
    grant_id: &[u8; 32],
    sender: &AgentId,
    group_id: &str,
    store_id: &str,
) -> Option<ShareGrant> {
    state
        .agent
        .share_grant_store()?
        .data_grant_from(grant_id, sender, group_id, store_id)
}

/// What the grant `grant_id` says about a notice from `(sender, machine)` for
/// `(group_id, store_id)`.
async fn notice_standing(
    state: &AppState,
    grant_id: &[u8; 32],
    sender: &AgentId,
    machine: &MachineId,
    group_id: &str,
    store_id: &str,
) -> NoticeStanding {
    match held_grant(state, grant_id, sender, group_id, store_id) {
        Some(grant) => grant_standing(state, &grant, sender, Some(machine)).await,
        None => NoticeStanding::Denied,
    }
}

/// Whether `grant` lets `sender` announce changes here. Anyone can deliver a
/// self-signed grant, so holding one is not enough: the sender must be a
/// `Known` or `Trusted` contact (or pinned to `machine`), or the grant must be
/// signed by this install's owner. `machine` is `None` before the sender's
/// machine is known; its checks are then skipped.
async fn grant_standing(
    state: &AppState,
    grant: &ShareGrant,
    sender: &AgentId,
    machine: Option<&MachineId>,
) -> NoticeStanding {
    if !contacts_accept(
        &*state.contacts.read().await,
        same_owner(state, grant),
        sender,
        machine,
    ) {
        return NoticeStanding::Denied;
    }
    let revocations = state.agent.revocation_set();
    let revoked = revocations.read().await;
    unrevoked_standing(state, &revoked, grant, sender, machine)
}

/// [`grant_standing`] without waiting: `None` while a writer holds the
/// contacts or the revocations.
fn try_grant_standing(
    state: &AppState,
    grant: &ShareGrant,
    sender: &AgentId,
    machine: &MachineId,
) -> Option<NoticeStanding> {
    let accepted = contacts_accept(
        &*state.contacts.try_read().ok()?,
        same_owner(state, grant),
        sender,
        Some(machine),
    );
    if !accepted {
        return Some(NoticeStanding::Denied);
    }
    let revocations = state.agent.revocation_set();
    let revoked = revocations.try_read().ok()?;
    Some(unrevoked_standing(
        state,
        &revoked,
        grant,
        sender,
        Some(machine),
    ))
}

fn same_owner(state: &AppState, grant: &ShareGrant) -> bool {
    state
        .agent
        .share_grant_store()
        .and_then(|grants| grants.local_owner())
        == Some(grant.owner)
}

fn contacts_accept(
    contacts: &ContactStore,
    same_owner: bool,
    sender: &AgentId,
    machine: Option<&MachineId>,
) -> bool {
    let accepted = match machine {
        Some(machine_id) => match TrustEvaluator::new(contacts).evaluate(&TrustContext {
            agent_id: sender,
            machine_id,
        }) {
            TrustDecision::Accept | TrustDecision::AcceptWithFlag => true,
            TrustDecision::Unknown => same_owner,
            TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch => false,
        },
        None => match contacts.get(sender) {
            Some(contact) => match contact.trust_level {
                TrustLevel::Blocked => false,
                TrustLevel::Known | TrustLevel::Trusted => true,
                TrustLevel::Unknown => same_owner || contact.identity_type == IdentityType::Pinned,
            },
            None => same_owner,
        },
    };
    accepted && !contacts.is_revoked(sender)
}

fn unrevoked_standing(
    state: &AppState,
    revoked: &RevocationSet,
    grant: &ShareGrant,
    sender: &AgentId,
    machine: Option<&MachineId>,
) -> NoticeStanding {
    if revoked.is_share_grant_revoked(&grant.grant_id, &grant.owner)
        || revoked.is_agent_revoked(sender)
        || machine.is_some_and(|machine| {
            revoked.is_machine_revoked(machine) || revoked.is_binding_revoked(sender, machine)
        })
    {
        return NoticeStanding::Denied;
    }
    let now_unix = state.agent.owner_trust().now_unix_secs();
    if now_unix != 0 && !grant.is_active_at(now_unix) {
        return NoticeStanding::Denied;
    }
    if now_unix == 0 || revoked.revocation_resync_required() {
        return NoticeStanding::Held;
    }
    NoticeStanding::Allowed
}

/// Whether notices from `agent` for `(group, store)` can be accepted here. A
/// watch is asked for only then, so `watch_registered: true` is never a
/// promise this daemon would break.
async fn accepts_notices_from(state: &AppState, agent: &AgentId, group: &str, store: &str) -> bool {
    let Some(grants) = state.agent.share_grant_store() else {
        return false;
    };
    for grant in grants.data_grants_from(agent, group, store) {
        if grant_standing(state, &grant, agent, None).await != NoticeStanding::Denied {
            return true;
        }
    }
    false
}

/// Grantee side: verify that `notice` was sent by an active, non-revoked
/// grantor bound to `notice.grant_id` covering `(group_id, store_id)`, retain
/// the latest revision for `?backfill`, and emit `grant.data_changed`.
async fn handle_data_changed_notice(
    state: &Arc<AppState>,
    sender: AgentId,
    machine: MachineId,
    notice: DataChangedNotice,
) -> NoticeStanding {
    let Some(grant_id) = notice.grant_id_bytes() else {
        return NoticeStanding::Denied;
    };
    let standing = notice_standing(
        state,
        &grant_id,
        &sender,
        &machine,
        &notice.group_id,
        &notice.store_id,
    )
    .await;
    match standing {
        NoticeStanding::Allowed => {}
        NoticeStanding::Held => {
            schedule_data_changed_resync(state);
            return standing;
        }
        NoticeStanding::Denied => return standing,
    }
    let mut event = GrantDataChangedEvent {
        grant_id: notice.grant_id,
        agent_id: hex::encode(sender.as_bytes()),
        group_id: notice.group_id,
        store_id: notice.store_id,
        revision: notice.revision,
        received_at: 0,
    };
    let key = event.key();
    let mut tracker = tracker(state);
    let known = tracker.entries.get_mut(&key);
    let is_new = known.is_none();
    if let Some(prev) = known {
        if event.revision == prev.event.revision {
            return standing;
        }
        if event.revision < prev.event.revision && !prev.watch_confirmed {
            // A late notice, or the count restarted without a new watch (an
            // older watch file was restored). Only a re-read tells which.
            let unanswered = event.revision > prev.resynced_revision;
            prev.resynced_revision = prev.resynced_revision.max(event.revision);
            drop(tracker);
            if unanswered {
                schedule_data_changed_resync(state);
            }
            return standing;
        }
    }
    if is_new {
        tracker.make_room(&key.agent_id);
    }
    tracker.last_received_at = tracker.last_received_at.saturating_add(1).max(now_ms());
    event.received_at = tracker.last_received_at;
    tracker.entries.insert(
        key,
        RetainedChange {
            machine,
            event: event.clone(),
            watch_confirmed: false,
            resynced_revision: 0,
            held_resynced: false,
        },
    );
    // Sent under the lock so listeners see `received_at` in order.
    let _ = state.broadcast_tx.send(super::sse::SseEvent {
        event_type: GRANT_DATA_CHANGED_EVENT.to_string(),
        data: serde_json::to_value(&event).unwrap_or_default(),
    });
    standing
}

/// Snapshot up to `limit` active, non-revoked retained `grant.data_changed`
/// events in oldest-to-newest arrival order for `?backfill` consumers.
pub(in crate::server) async fn active_grant_data_changes_for_backfill(
    state: &Arc<AppState>,
    limit: usize,
) -> Vec<GrantDataChangedEvent> {
    if limit == 0 {
        return Vec::new();
    }
    let mut snapshot: Vec<RetainedChange> = tracker(state).entries.values().cloned().collect();
    snapshot.sort_by_key(|retained| retained.event.received_at);

    let mut denied = Vec::new();
    let mut held = Vec::new();
    let mut active = Vec::new();
    for RetainedChange { machine, event, .. } in snapshot {
        let mut grant_id = [0u8; 32];
        let standing = match parse_agent_id_hex(&event.agent_id) {
            Ok(sender) if hex::decode_to_slice(&event.grant_id, &mut grant_id).is_ok() => {
                notice_standing(
                    state,
                    &grant_id,
                    &sender,
                    &machine,
                    &event.group_id,
                    &event.store_id,
                )
                .await
            }
            _ => NoticeStanding::Denied,
        };
        match standing {
            NoticeStanding::Allowed => active.push(event),
            NoticeStanding::Held => held.push(event.key()),
            NoticeStanding::Denied => denied.push(event.key()),
        }
    }
    let mut resync = false;
    {
        let mut tracker = tracker(state);
        for key in denied {
            tracker.entries.remove(&key);
        }
        for event in &active {
            if let Some(retained) = tracker.entries.get_mut(&event.key()) {
                retained.held_resynced = false;
            }
        }
        // Once per entry: a listener that reconnects on `resync` would
        // otherwise loop for as long as the entry is held.
        for key in held {
            if let Some(retained) = tracker.entries.get_mut(&key) {
                resync |= !std::mem::replace(&mut retained.held_resynced, true);
            }
        }
    }
    if resync {
        schedule_data_changed_resync(state);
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
    let watch = accepts_notices_from(state, &agent, &group, &store)
        .await
        .then_some(true);
    let encode = |request_id| {
        DataReadRequest {
            request_id,
            group: group.clone(),
            store: store.clone(),
            op,
            watch,
        }
        .encode()
    };
    let bit = crate::dm::CapabilityRegistry::DATA_READ_V1;
    let watched = watch.map(|_| (group.as_str(), store.as_str()));
    call_granted_agent(state, agent, encode, bit, "data_read_v1", watched).await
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
    let watch = accepts_notices_from(state, &agent, &group, &store)
        .await
        .then_some(true);
    let encode = |request_id| {
        DataWriteRequest {
            request_id,
            group: group.clone(),
            store: store.clone(),
            op,
            watch,
        }
        .encode()
    };
    let bit = crate::dm::CapabilityRegistry::DATA_WRITE_V1;
    let watched = watch.map(|_| (group.as_str(), store.as_str()));
    call_granted_agent(state, agent, encode, bit, "data_write_v1", watched).await
}

/// Send one request, built by `encode` from a fresh request id, to `agent`
/// when its current verified advert sets `bit`, and answer with its reply.
/// `watched` is the `(group, store)` a watch was asked for; without one, a
/// granted reply says so.
async fn call_granted_agent(
    state: &AppState,
    agent: AgentId,
    encode: impl FnOnce(String) -> Option<Vec<u8>>,
    bit: u64,
    capability: &str,
    watched: Option<(&str, &str)>,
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
        Ok(Ok(reply)) => {
            let watch_registered = if watched.is_some() || reply.status == DataReadStatus::Forbidden
            {
                reply.watch_registered
            } else {
                Some(false)
            };
            if let (Some((group, store)), Some(true)) = (watched, watch_registered) {
                tracker(state).confirm_watch(&agent, group, store);
            }
            let (code, Json(mut body)) = reply_response(reply);
            if let Some(registered) = watch_registered {
                body["watch_registered"] = serde_json::json!(registered);
            }
            (code, Json(body))
        }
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

    /// Hold every request serve and notice send on `state` until the
    /// returned gate is closed.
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

    static BUSY: Mutex<Vec<(String, AgentId)>> = Mutex::new(Vec::new());

    /// Make the grant evaluation of `grantee` on `state` answer `Busy`, or
    /// stop doing so.
    pub(in crate::server) fn set_busy(state: &AppState, grantee: AgentId, busy: bool) {
        let me = hex::encode(state.agent.agent_id().as_bytes());
        let mut all = BUSY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        all.retain(|(agent, to)| *agent != me || *to != grantee);
        if busy {
            all.push((me, grantee));
        }
    }

    pub(in crate::server) fn is_busy(state: &AppState, grantee: &AgentId) -> bool {
        let me = hex::encode(state.agent.agent_id().as_bytes());
        BUSY.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|(agent, to)| *agent == me && to == grantee)
    }

    static ONLINE: Mutex<Vec<(String, AgentId)>> = Mutex::new(Vec::new());

    /// Make `peer` acknowledge every notice `state` sends it.
    pub(in crate::server) fn set_online(state: &AppState, peer: AgentId) {
        ONLINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((hex::encode(state.agent.agent_id().as_bytes()), peer));
    }

    pub(super) fn is_online(state: &AppState, peer: &AgentId) -> bool {
        let me = hex::encode(state.agent.agent_id().as_bytes());
        ONLINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|(agent, to)| *agent == me && to == peer)
    }

    /// Wait while a hold on `state` is open.
    pub(in crate::server) async fn wait_hold(state: &AppState) {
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
