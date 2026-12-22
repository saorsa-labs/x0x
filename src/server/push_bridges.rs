//! Reactive push bridges from daemon-internal state changes onto
//! `state.broadcast_tx` (`/events` SSE, `/ws`, and `[[notify.webhook]]`) and
//! `state.presence_sse_tx` (`/presence/events` SSE).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, watch};

use crate::identity::{AgentId, MachineId, UserId};
use crate::owner_sync::OwnerSyncService;
use crate::revocation::RevocationLocalEvent;
use crate::{DiscoveredAgent, DiscoveredMachine, DiscoveryCacheEvent};

use super::routes::discovery::{discovered_agent_entry, discovered_machine_entry};
use super::sse::SseEvent;
use super::state::AppState;

pub(in crate::server) const PRESENCE_ONLINE_EVENT: &str = "presence.online";
pub(in crate::server) const PRESENCE_OFFLINE_EVENT: &str = "presence.offline";
pub(in crate::server) const PRESENCE_AGENT_DISCOVERED_EVENT: &str = "presence.agent_discovered";
pub(in crate::server) const PRESENCE_MACHINE_DISCOVERED_EVENT: &str = "presence.machine_discovered";
pub(in crate::server) const SYSTEM_REVOCATION_STATUS_EVENT: &str = "system.revocation_status";
pub(in crate::server) const IDENTITY_REVOKED_EVENT: &str = "identity.revoked";
pub(in crate::server) const OWNER_SYNCED_EVENT: &str = "owner.synced";
pub(in crate::server) const GROUP_DISCOVERED_EVENT: &str = "group.discovered";

pub(in crate::server) const PRESENCE_SSE_CAPACITY: usize = 512;
const OWNER_SYNC_COALESCE_WINDOW: Duration = Duration::from_millis(100);
/// Sub-second margin added to whole-second TTL deadlines so waking guarantees
/// `unix_now_secs() >= expires_at_secs` without an early-wake retry spin.
const EXPIRY_DEADLINE_MARGIN_MS: u64 = 25;
/// Discovery changes emitted between drain waits. Each is at most two events.
const EMIT_BATCH: usize = 4;
const EMIT_DRAIN_CAP: Duration = Duration::from_millis(50);

/// Typed online/offline transition driving `GET /presence/events` SSE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::server) enum PresenceSseFrame {
    Online {
        agent_id: String,
        reachable: Option<bool>,
    },
    Offline {
        agent_id: String,
    },
}

impl PresenceSseFrame {
    pub(in crate::server) fn to_sse_json_string(&self) -> String {
        match self {
            Self::Online {
                agent_id,
                reachable,
            } => serde_json::json!({
                "event": "online",
                "agent_id": agent_id,
                "reachable": reachable,
            })
            .to_string(),
            Self::Offline { agent_id } => serde_json::json!({
                "event": "offline",
                "agent_id": agent_id,
            })
            .to_string(),
        }
    }
}

pub(in crate::server) fn revocation_status_event_data(
    revocation_resync_required: bool,
    message: Option<&str>,
) -> serde_json::Value {
    match message {
        Some(msg) if revocation_resync_required => serde_json::json!({
            "revocation_resync_required": true,
            "message": msg,
        }),
        _ => serde_json::json!({
            "revocation_resync_required": revocation_resync_required,
        }),
    }
}

pub(in crate::server) fn revocation_status_event(data: serde_json::Value) -> SseEvent {
    SseEvent {
        event_type: SYSTEM_REVOCATION_STATUS_EVENT.to_string(),
        data,
    }
}

/// Whether a revocation resync hold is active, and the matching event payload.
pub(in crate::server) async fn current_revocation_status(
    state: &AppState,
) -> (bool, serde_json::Value) {
    let set = state.agent.revocation_set();
    let guard = set.read().await;
    let held = guard.revocation_resync_required();
    let message = held.then(|| guard.revocation_status_sentence());
    (held, revocation_status_event_data(held, message))
}

/// Spreads bridge emissions so a burst cannot overflow `broadcast_tx`, which
/// every other daemon event shares.
#[derive(Default)]
struct EmitPacer {
    since_drain: usize,
}

impl EmitPacer {
    /// Call after each discovery change. Every [`EMIT_BATCH`] calls it waits for
    /// subscribers to drain the channel, for at most [`EMIT_DRAIN_CAP`] so a
    /// stalled client cannot block the bridge.
    async fn pace(&mut self, state: &AppState) {
        self.since_drain += 1;
        if self.since_drain < EMIT_BATCH {
            return;
        }
        self.since_drain = 0;
        let deadline = tokio::time::Instant::now() + EMIT_DRAIN_CAP;
        while !state.broadcast_tx.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

fn sorted_addresses(addresses: &[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> {
    let mut sorted = addresses.to_vec();
    sorted.sort_unstable();
    sorted
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AgentVisibleKey {
    machine_id: MachineId,
    user_id: Option<UserId>,
    addresses: Vec<std::net::SocketAddr>,
    self_name: Option<String>,
}

impl AgentVisibleKey {
    fn from_agent(agent: &DiscoveredAgent) -> Self {
        Self {
            machine_id: agent.machine_id,
            user_id: agent.user_id,
            addresses: sorted_addresses(&agent.addresses),
            self_name: agent.self_name.clone().filter(|n| !n.is_empty()),
        }
    }
}

#[derive(Debug, Clone)]
struct LiveAgentState {
    last_seen: u64,
    visible: AgentVisibleKey,
}

impl LiveAgentState {
    fn from_agent(agent: &DiscoveredAgent) -> Self {
        Self {
            last_seen: agent.last_seen,
            visible: AgentVisibleKey::from_agent(agent),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MachineVisibleKey {
    addresses: Vec<std::net::SocketAddr>,
    nat_type: Option<String>,
    can_receive_direct: Option<bool>,
    is_relay: Option<bool>,
    is_coordinator: Option<bool>,
    agent_ids: Vec<AgentId>,
    user_ids: Vec<UserId>,
}

impl MachineVisibleKey {
    fn from_machine(machine: &DiscoveredMachine) -> Self {
        Self {
            addresses: sorted_addresses(&machine.addresses),
            nat_type: machine.nat_type.clone(),
            can_receive_direct: machine.can_receive_direct,
            is_relay: machine.is_relay,
            is_coordinator: machine.is_coordinator,
            agent_ids: machine.agent_ids.clone(),
            user_ids: machine.user_ids.clone(),
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn emit_agent_online(state: &AppState, agent: DiscoveredAgent) {
    let entry = discovered_agent_entry(agent);
    let reachable = Some(!entry.addresses.is_empty());
    let _ = state.presence_sse_tx.send(PresenceSseFrame::Online {
        agent_id: entry.agent_id.clone(),
        reachable,
    });
    if let Ok(data) = serde_json::to_value(&entry) {
        let _ = state.broadcast_tx.send(SseEvent {
            event_type: PRESENCE_AGENT_DISCOVERED_EVENT.to_string(),
            data,
        });
    }
    let _ = state.broadcast_tx.send(SseEvent {
        event_type: PRESENCE_ONLINE_EVENT.to_string(),
        data: serde_json::json!({
            "agent_id": entry.agent_id,
            "machine_id": entry.machine_id,
            "reachable": reachable,
            "addresses": entry.addresses,
            "self_name": entry.self_name,
        }),
    });
}

fn emit_agent_discovered_update(state: &AppState, agent: DiscoveredAgent) {
    let entry = discovered_agent_entry(agent);
    if let Ok(data) = serde_json::to_value(&entry) {
        let _ = state.broadcast_tx.send(SseEvent {
            event_type: PRESENCE_AGENT_DISCOVERED_EVENT.to_string(),
            data,
        });
    }
}

fn emit_agent_offline(state: &AppState, agent_id: AgentId, reason: &'static str) {
    let agent_hex = hex::encode(agent_id.as_bytes());
    let _ = state.presence_sse_tx.send(PresenceSseFrame::Offline {
        agent_id: agent_hex.clone(),
    });
    let _ = state.broadcast_tx.send(SseEvent {
        event_type: PRESENCE_OFFLINE_EVENT.to_string(),
        data: serde_json::json!({
            "agent_id": agent_hex,
            "reason": reason,
        }),
    });
}

fn emit_machine_discovered(state: &AppState, machine: DiscoveredMachine) {
    let entry = discovered_machine_entry(machine);
    if let Ok(data) = serde_json::to_value(&entry) {
        let _ = state.broadcast_tx.send(SseEvent {
            event_type: PRESENCE_MACHINE_DISCOVERED_EVENT.to_string(),
            data,
        });
    }
}

/// Subscribes to discovery events and snapshots the current caches before
/// returning, closing the startup seam between spawn and first worker poll.
pub(in crate::server) async fn spawn_presence_discovery_bridge(
    state: Arc<AppState>,
    shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let discovery_rx = state.agent.subscribe_discovery_events();
    let ttl_secs = state.agent.identity_ttl_secs();
    let mut live_agents: HashMap<AgentId, LiveAgentState> = HashMap::new();
    let mut known_machines: HashMap<MachineId, MachineVisibleKey> = HashMap::new();

    {
        let cutoff = unix_now_secs().saturating_sub(ttl_secs);
        let id_cache = state.agent.identity_discovery_cache();
        let guard = id_cache.read().await;
        for (id, agent) in guard.iter() {
            if crate::discovery_record_is_live(agent.announced_at, agent.last_seen, cutoff) {
                live_agents.insert(*id, LiveAgentState::from_agent(agent));
            }
        }
    }
    {
        let cutoff = unix_now_secs().saturating_sub(ttl_secs);
        let m_cache = state.agent.machine_discovery_cache();
        let guard = m_cache.read().await;
        for m in guard.values() {
            if crate::discovery_record_is_live(m.announced_at, m.last_seen, cutoff) {
                known_machines.insert(m.machine_id, MachineVisibleKey::from_machine(m));
            }
        }
    }

    tokio::spawn(run_presence_discovery_bridge(
        state,
        discovery_rx,
        live_agents,
        known_machines,
        shutdown_rx,
    ))
}

async fn run_presence_discovery_bridge(
    state: Arc<AppState>,
    mut discovery_rx: broadcast::Receiver<DiscoveryCacheEvent>,
    mut live_agents: HashMap<AgentId, LiveAgentState>,
    mut known_machines: HashMap<MachineId, MachineVisibleKey>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let ttl_secs = state.agent.identity_ttl_secs();
    let mut pacer = EmitPacer::default();

    loop {
        if *shutdown_rx.borrow() {
            return;
        }

        let next_expiry_secs = live_agents
            .values()
            .map(|rec| rec.last_seen.saturating_add(ttl_secs).saturating_add(1))
            .min();

        let expiry_sleep = async {
            match next_expiry_secs {
                Some(exp_secs) => {
                    let now_ms = unix_now_ms();
                    let target_ms = exp_secs
                        .saturating_mul(1_000)
                        .saturating_add(EXPIRY_DEADLINE_MARGIN_MS);
                    let wait_ms = target_ms.saturating_sub(now_ms);
                    if wait_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                    }
                }
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            _ = shutdown_rx.changed() => return,
            res = discovery_rx.recv() => {
                match res {
                    Ok(DiscoveryCacheEvent::AgentUpserted(agent)) => {
                        let cutoff = unix_now_secs().saturating_sub(ttl_secs);
                        let is_live = crate::discovery_record_is_live(
                            agent.announced_at,
                            agent.last_seen,
                            cutoff,
                        );
                        if is_live {
                            let new_state = LiveAgentState::from_agent(&agent);
                            match live_agents.get(&agent.agent_id) {
                                None => {
                                    live_agents.insert(agent.agent_id, new_state);
                                    emit_agent_online(&state, *agent);
                                    pacer.pace(&state).await;
                                }
                                Some(prev) => {
                                    let changed = prev.visible != new_state.visible;
                                    live_agents.insert(agent.agent_id, new_state);
                                    if changed {
                                        emit_agent_discovered_update(&state, *agent);
                                        pacer.pace(&state).await;
                                    }
                                }
                            }
                        } else if live_agents.remove(&agent.agent_id).is_some() {
                            emit_agent_offline(&state, agent.agent_id, "ttl_expired");
                            pacer.pace(&state).await;
                        }
                    }
                    Ok(DiscoveryCacheEvent::AgentRemoved { agent_id, reason }) => {
                        if live_agents.remove(&agent_id).is_some() {
                            emit_agent_offline(&state, agent_id, reason);
                            pacer.pace(&state).await;
                        }
                    }
                    Ok(DiscoveryCacheEvent::MachineUpserted(machine)) => {
                        let cutoff = unix_now_secs().saturating_sub(ttl_secs);
                        if crate::discovery_record_is_live(
                            machine.announced_at,
                            machine.last_seen,
                            cutoff,
                        ) {
                            let vis = MachineVisibleKey::from_machine(&machine);
                            let changed = known_machines.get(&machine.machine_id) != Some(&vis);
                            known_machines.insert(machine.machine_id, vis);
                            if changed {
                                emit_machine_discovered(&state, *machine);
                                pacer.pace(&state).await;
                            }
                        } else {
                            known_machines.remove(&machine.machine_id);
                        }
                    }
                    Ok(DiscoveryCacheEvent::MachineRemoved { machine_id }) => {
                        known_machines.remove(&machine_id);
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        tokio::select! {
                            _ = shutdown_rx.changed() => return,
                            () = reconcile_after_lag(
                                &state,
                                ttl_secs,
                                &mut live_agents,
                                &mut known_machines,
                                &mut pacer,
                            ) => {}
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
            () = expiry_sleep => {
                let cutoff = unix_now_secs().saturating_sub(ttl_secs);
                let id_cache = state.agent.identity_discovery_cache();
                let mut expired = Vec::new();
                {
                    let guard = id_cache.read().await;
                    live_agents.retain(|agent_id, tracked| {
                        match guard.get(agent_id) {
                            Some(cached)
                                if crate::discovery_record_is_live(
                                    cached.announced_at,
                                    cached.last_seen,
                                    cutoff,
                                ) =>
                            {
                                tracked.last_seen = cached.last_seen;
                                true
                            }
                            _ => {
                                expired.push((*agent_id, tracked.clone()));
                                false
                            }
                        }
                    });
                }
                for (agent_id, tracked) in expired {
                    let reason = departure_reason(&state, agent_id, &tracked, cutoff).await;
                    emit_agent_offline(&state, agent_id, reason);
                    pacer.pace(&state).await;
                }
                let live_machine_ids: std::collections::HashSet<MachineId> = {
                    let m_cache = state.agent.machine_discovery_cache();
                    let guard = m_cache.read().await;
                    guard
                        .values()
                        .filter(|m| {
                            crate::discovery_record_is_live(m.announced_at, m.last_seen, cutoff)
                        })
                        .map(|m| m.machine_id)
                        .collect()
                };
                known_machines.retain(|id, _| live_machine_ids.contains(id));
            }
        }
    }
}

/// Why an agent left the live set when no `AgentRemoved` event says so.
async fn departure_reason(
    state: &AppState,
    agent_id: AgentId,
    tracked: &LiveAgentState,
    cutoff: u64,
) -> &'static str {
    let revoked = {
        let set = state.agent.revocation_set();
        let guard = set.read().await;
        guard.is_agent_revoked(&agent_id) || guard.is_machine_revoked(&tracked.visible.machine_id)
    };
    if revoked {
        "revoked"
    } else if tracked.last_seen < cutoff {
        "ttl_expired"
    } else {
        "evicted"
    }
}

async fn reconcile_after_lag(
    state: &AppState,
    ttl_secs: u64,
    live_agents: &mut HashMap<AgentId, LiveAgentState>,
    known_machines: &mut HashMap<MachineId, MachineVisibleKey>,
    pacer: &mut EmitPacer,
) {
    let cutoff = unix_now_secs().saturating_sub(ttl_secs);
    let current_agents: HashMap<AgentId, DiscoveredAgent> = {
        let id_cache = state.agent.identity_discovery_cache();
        let guard = id_cache.read().await;
        guard
            .iter()
            .filter(|(_, a)| crate::discovery_record_is_live(a.announced_at, a.last_seen, cutoff))
            .map(|(id, a)| (*id, a.clone()))
            .collect()
    };

    let departed: Vec<AgentId> = live_agents
        .keys()
        .filter(|id| !current_agents.contains_key(id))
        .copied()
        .collect();
    for id in departed {
        if let Some(tracked) = live_agents.remove(&id) {
            let reason = departure_reason(state, id, &tracked, cutoff).await;
            emit_agent_offline(state, id, reason);
            pacer.pace(state).await;
        }
    }

    for (id, agent) in current_agents {
        let new_state = LiveAgentState::from_agent(&agent);
        match live_agents.get(&id) {
            None => {
                live_agents.insert(id, new_state);
                emit_agent_online(state, agent);
                pacer.pace(state).await;
            }
            Some(prev) => {
                let changed = prev.visible != new_state.visible;
                live_agents.insert(id, new_state);
                if changed {
                    emit_agent_discovered_update(state, agent);
                    pacer.pace(state).await;
                }
            }
        }
    }

    let current_machines: Vec<DiscoveredMachine> = {
        let m_cache = state.agent.machine_discovery_cache();
        let guard = m_cache.read().await;
        guard
            .values()
            .filter(|m| crate::discovery_record_is_live(m.announced_at, m.last_seen, cutoff))
            .cloned()
            .collect()
    };
    let mut next_machines = HashMap::with_capacity(current_machines.len());
    for machine in current_machines {
        let vis = MachineVisibleKey::from_machine(&machine);
        let changed = known_machines.get(&machine.machine_id) != Some(&vis);
        next_machines.insert(machine.machine_id, vis);
        if changed {
            emit_machine_discovered(state, machine);
            pacer.pace(state).await;
        }
    }
    *known_machines = next_machines;
}

/// Subscribes to [`RevocationSet`] local events before returning so mutations
/// racing worker scheduling cannot miss the broadcast receiver.
pub(in crate::server) async fn spawn_revocation_bridge(
    state: Arc<AppState>,
    shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let rev_rx = state.agent.subscribe_revocation_events();
    let (_, last_status) = current_revocation_status(&state).await;
    tokio::spawn(run_revocation_bridge(
        state,
        rev_rx,
        last_status,
        shutdown_rx,
    ))
}

async fn run_revocation_bridge(
    state: Arc<AppState>,
    mut rev_rx: broadcast::Receiver<RevocationLocalEvent>,
    mut last_status: serde_json::Value,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => return,
            res = rev_rx.recv() => {
                match res {
                    Ok(RevocationLocalEvent::StatusChanged {
                        revocation_resync_required,
                        message,
                    }) => {
                        last_status =
                            revocation_status_event_data(revocation_resync_required, message);
                        let _ = state
                            .broadcast_tx
                            .send(revocation_status_event(last_status.clone()));
                    }
                    Ok(RevocationLocalEvent::Revoked { record }) => {
                        let _ = state.broadcast_tx.send(SseEvent {
                            event_type: IDENTITY_REVOKED_EVENT.to_string(),
                            data: record.to_identity_revoked_json(),
                        });
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            skipped,
                            "revocation bridge lagged; identity.revoked events may be lost"
                        );
                        let (_, status) = current_revocation_status(&state).await;
                        if status != last_status {
                            last_status = status.clone();
                            let _ = state.broadcast_tx.send(revocation_status_event(status));
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        }
    }
}

/// Generation receiver plus the register digests it is measured against.
///
/// The receiver must stay untouched after the snapshot. Marking it seen there
/// would drop the wake for a mutation that landed in between. `after_snapshot`
/// lets a test place a mutation at that point.
async fn owner_sync_baseline(
    sync: &OwnerSyncService,
    after_snapshot: impl std::future::Future<Output = ()>,
) -> (watch::Receiver<u64>, BTreeMap<&'static str, [u8; 32]>) {
    let gen_rx = sync.subscribe_generation();
    let baseline = sync.store().register_digests().await;
    after_snapshot.await;
    (gen_rx, baseline)
}

/// Subscribes to [`OwnerSyncService::subscribe_generation`] and snapshots
/// initial register digests before returning so mutations racing worker
/// scheduling are observed against the pre-mutation baseline.
pub(in crate::server) async fn spawn_owner_sync_bridge(
    state: Arc<AppState>,
    sync: Arc<OwnerSyncService>,
    shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let (gen_rx, baseline) = owner_sync_baseline(&sync, std::future::ready(())).await;
    tokio::spawn(run_owner_sync_bridge(
        state,
        sync,
        gen_rx,
        baseline,
        shutdown_rx,
    ))
}

async fn run_owner_sync_bridge(
    state: Arc<AppState>,
    sync: Arc<OwnerSyncService>,
    mut gen_rx: watch::Receiver<u64>,
    mut baseline: BTreeMap<&'static str, [u8; 32]>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => return,
            res = gen_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
        }

        tokio::select! {
            _ = shutdown_rx.changed() => return,
            () = tokio::time::sleep(OWNER_SYNC_COALESCE_WINDOW) => {}
        }

        let generation = *gen_rx.borrow_and_update();
        let current = sync.store().register_digests().await;
        let mut registers: Vec<&'static str> = Vec::new();
        for (name, digest) in &current {
            if baseline.get(name) != Some(digest) {
                registers.push(*name);
            }
        }
        baseline = current;
        if !registers.is_empty() {
            let _ = state.broadcast_tx.send(SseEvent {
                event_type: OWNER_SYNCED_EVENT.to_string(),
                data: serde_json::json!({
                    "generation": generation,
                    "registers": registers,
                }),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path, Query, State};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::Json;
    use futures::StreamExt;
    use std::collections::BTreeSet;
    use std::net::SocketAddr;

    use crate::groups::directory::GroupCard;
    use crate::groups::policy::{
        GroupAdmission, GroupConfidentiality, GroupDiscoverability, GroupPolicySummary,
        GroupReadAccess, GroupWriteAccess,
    };
    use crate::groups::{shard_of, DirectoryMessage, ShardKind, SubscriptionRecord};
    use crate::identity::{AgentCertificate, AgentKeypair, MachineKeypair, UserKeypair};
    use crate::owner_sync::{
        HarnessDirectoryEntry, HomeRosterEntry, OwnerEnrollment, RecordClock, SyncKind, SyncValue,
        VersionedRecord, HOME_POINTER_KEY,
    };
    use crate::revocation::{
        encode_revocation_batches, AgentMachineBinding, RevocationRecord, RevokedSubject,
        ShareGrantRevocation, REVOCATION_CARRIER_V1, REVOCATION_RESYNC_STATUS,
    };
    use crate::server::rider_auth::ActorContext;
    use crate::server::routes::direct::{connect_agent, ConnectAgentRequest};
    use crate::server::routes::discovery::{discovered_agent, DiscoveredAgentQuery};
    use crate::server::routes::named_groups::{
        group_card_change_is_visible, handle_directory_message,
    };
    use crate::server::routes::status::status;
    use crate::server::sse::{events_sse, presence_events, EventsParams};
    use crate::server::webhook::{
        NotifyConfig, WebhookBodyMode, WebhookConfig, WebhookPostBody, WebhookService,
    };

    fn run_with_large_stack<F>(fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(16 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .expect("build tokio runtime");
                rt.block_on(fut);
            })
            .expect("spawn test thread")
            .join()
            .expect("join test thread");
    }

    async fn build_test_state(
        identity_ttl_secs: u64,
        with_owner: bool,
    ) -> (Arc<AppState>, tempfile::TempDir, Option<UserKeypair>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path();
        let owner_seed = [0x77u8; 32];
        let agent_kp = AgentKeypair::generate().expect("agent key");
        let mut builder = crate::Agent::builder()
            .with_identity_dir(data_dir)
            .with_machine_key(data_dir.join("machine.key"))
            .with_agent_key(agent_kp)
            .with_identity_ttl(identity_ttl_secs)
            .with_peer_cache_disabled()
            .with_contact_store_path(data_dir.join("contacts.json"))
            .with_history(crate::history::HistoryConfig {
                enabled: true,
                db_path: Some(data_dir.join("history.db")),
                ..crate::history::HistoryConfig::default()
            });
        if with_owner {
            let ukp = UserKeypair::from_seed(&owner_seed).expect("user key");
            builder = builder
                .with_user_key(ukp)
                .with_agent_cert_path(data_dir.join("agent.cert"));
        }
        let owner_kp = with_owner.then(|| UserKeypair::from_seed(&owner_seed).expect("user key"));
        let agent = Arc::new(builder.build().await.expect("agent"));
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            data_dir, agent,
        )
        .await
        .expect("test state");
        (state, dir, owner_kp)
    }

    async fn read_sse_until<S>(stream: &mut S, needle: &str, timeout: Duration) -> String
    where
        S: futures::Stream<Item = Result<bytes::Bytes, axum::Error>> + Unpin,
    {
        let mut buf = String::new();
        let res = tokio::time::timeout(timeout, async {
            while let Some(chunk) = stream.next().await {
                let bytes = chunk.expect("sse chunk");
                buf.push_str(&String::from_utf8_lossy(&bytes));
                if buf.contains(needle) {
                    return;
                }
            }
        })
        .await;
        assert!(
            res.is_ok(),
            "timed out waiting for `{needle}` in SSE stream; got so far:\n{buf}"
        );
        buf
    }

    /// Reads `owner.synced` frames until every register in `expected` was
    /// reported. How a burst splits into frames depends on disk and signing
    /// speed, so this checks the union. A register that is not expected fails.
    async fn read_owner_synced_registers<S>(stream: &mut S, expected: &[&str], timeout: Duration)
    where
        S: futures::Stream<Item = Result<bytes::Bytes, axum::Error>> + Unpin,
    {
        let expected: BTreeSet<String> = expected.iter().map(|r| r.to_string()).collect();
        let mut seen = BTreeSet::new();
        let mut buf = String::new();
        let res = tokio::time::timeout(timeout, async {
            while seen != expected {
                let chunk = stream.next().await.expect("open SSE stream");
                buf.push_str(&String::from_utf8_lossy(&chunk.expect("sse chunk")));
                while let Some(end) = buf.find("\n\n") {
                    let frame: String = buf.drain(..end + 2).collect();
                    let Some(data) = frame.lines().find_map(|l| l.strip_prefix("data: ")) else {
                        continue;
                    };
                    let event: serde_json::Value =
                        serde_json::from_str(data).expect("SSE data is JSON");
                    if event["type"] != OWNER_SYNCED_EVENT {
                        continue;
                    }
                    let registers = event["data"]["registers"]
                        .as_array()
                        .expect("registers array");
                    assert!(!registers.is_empty(), "{frame}");
                    for register in registers {
                        let register = register.as_str().expect("register name");
                        assert!(expected.contains(register), "unexpected register: {frame}");
                        seen.insert(register.to_string());
                    }
                }
            }
        })
        .await;
        assert!(
            res.is_ok(),
            "timed out waiting for registers {expected:?}; got {seen:?}"
        );
    }

    /// Changes the devices, profile and harnesses registers with three writes.
    async fn mint_local_register_burst(
        state: &AppState,
        sync: &OwnerSyncService,
        owner_kp: &UserKeypair,
        peer_machine: crate::identity::MachineId,
        now_ms: u64,
    ) {
        let local_machine = state.agent.machine_id();
        let enrollment =
            OwnerEnrollment::sign(peer_machine, owner_kp, now_ms, None).expect("enrollment");
        sync.store().enroll(enrollment).await.expect("enroll peer");
        sync.store()
            .mint(
                SyncKind::OwnerProfile,
                "owner",
                &SyncValue::OwnerProfile {
                    human_name: Some("Alice".to_string()),
                },
                owner_kp,
                local_machine,
            )
            .await
            .expect("mint profile");
        sync.store()
            .mint(
                SyncKind::HarnessDirectory,
                &hex::encode(local_machine.0),
                &SyncValue::HarnessDirectory {
                    machine_id: hex::encode(local_machine.0),
                    daemon_agent_id: hex::encode(state.agent.agent_id().as_bytes()),
                    group_id: "aa".repeat(32),
                    entries: vec![HarnessDirectoryEntry {
                        label: "claude".to_string(),
                        sub_agent_id: "ab".repeat(32),
                        group_id: "aa".repeat(32),
                    }],
                },
                owner_kp,
                local_machine,
            )
            .await
            .expect("mint harness directory");
    }

    async fn assert_no_sse_match<S>(stream: &mut S, forbidden: &str, window: Duration)
    where
        S: futures::Stream<Item = Result<bytes::Bytes, axum::Error>> + Unpin,
    {
        let mut buf = String::new();
        let _ = tokio::time::timeout(window, async {
            while let Some(chunk) = stream.next().await {
                let bytes = chunk.expect("sse chunk");
                buf.push_str(&String::from_utf8_lossy(&bytes));
                assert!(
                    !buf.contains(forbidden),
                    "unexpected `{forbidden}` emitted on SSE stream:\n{buf}"
                );
            }
        })
        .await;
    }

    fn make_discovered_peer(
        agent_kp: &AgentKeypair,
        machine_kp: &MachineKeypair,
        addr: SocketAddr,
        now_secs: u64,
        self_name: Option<String>,
    ) -> DiscoveredAgent {
        DiscoveredAgent {
            self_name,
            agent_id: agent_kp.agent_id(),
            machine_id: machine_kp.machine_id(),
            user_id: None,
            addresses: vec![addr],
            announced_at: now_secs,
            last_seen: now_secs,
            machine_public_key: machine_kp.public_key().as_bytes().to_vec(),
            nat_type: Some("FullCone".to_string()),
            can_receive_direct: Some(true),
            is_relay: Some(false),
            is_coordinator: Some(false),
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            cert_not_after: None,
            agent_certificate: None,
            cert_digest: None,
            agent_public_key: agent_kp.public_key().as_bytes().to_vec(),
        }
    }

    #[test]
    fn presence_and_discovery_push_events_and_deadline_ttl_expiry_without_polling() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(2, false).await;
            let shutdown_rx = state.shutdown_notify.subscribe();
            let _bridge = spawn_presence_discovery_bridge(Arc::clone(&state), shutdown_rx).await;

            let pres_resp = presence_events(State(Arc::clone(&state)))
                .await
                .into_response();
            assert_eq!(pres_resp.status(), StatusCode::OK);
            let mut pres_stream = pres_resp.into_body().into_data_stream();

            let ev_resp = events_sse(
                State(Arc::clone(&state)),
                Some(axum::extract::Extension(ActorContext::Owner {
                    durable: true,
                })),
                Query(EventsParams::default()),
            )
            .await
            .into_response();
            assert_eq!(ev_resp.status(), StatusCode::OK);
            let mut ev_stream = ev_resp.into_body().into_data_stream();

            let peer_agent = AgentKeypair::generate().expect("peer agent");
            let peer_machine = MachineKeypair::generate().expect("peer machine");
            let peer_hex = hex::encode(peer_agent.agent_id().as_bytes());
            let machine_hex = hex::encode(peer_machine.machine_id().as_bytes());
            let addr: SocketAddr = "203.0.113.42:5483".parse().expect("addr");
            let now = unix_now_secs();

            state
                .agent
                .insert_discovered_agent_for_testing(make_discovered_peer(
                    &peer_agent,
                    &peer_machine,
                    addr,
                    now,
                    None,
                ))
                .await;

            // 1. /presence/events receives byte-compatible `event: presence` online JSON without polling.
            let pres_online =
                read_sse_until(&mut pres_stream, &peer_hex, Duration::from_secs(2)).await;
            assert!(pres_online.contains("event: presence"), "{pres_online}");
            assert!(
                pres_online.contains("\"event\":\"online\""),
                "{pres_online}"
            );
            assert!(pres_online.contains("\"reachable\":true"), "{pres_online}");

            // 2. /events receives presence.machine_discovered, presence.agent_discovered, and presence.online.
            let ev_initial =
                read_sse_until(&mut ev_stream, "presence.online", Duration::from_secs(2)).await;
            assert!(
                ev_initial.contains("event: presence.machine_discovered")
                    && ev_initial.contains(&machine_hex),
                "{ev_initial}"
            );
            assert!(
                ev_initial.contains("event: presence.agent_discovered")
                    && ev_initial.contains(&peer_hex),
                "{ev_initial}"
            );
            assert!(
                ev_initial.contains("event: presence.online"),
                "{ev_initial}"
            );

            // 3. Unchanged heartbeat refresh emits neither duplicate online nor duplicate agent_discovered.
            let refreshed_now = unix_now_secs();
            state
                .agent
                .insert_discovered_agent_for_testing(make_discovered_peer(
                    &peer_agent,
                    &peer_machine,
                    addr,
                    refreshed_now,
                    None,
                ))
                .await;
            assert_no_sse_match(&mut ev_stream, "presence.", Duration::from_millis(150)).await;

            // 4. Metadata change (self_name) emits presence.agent_discovered without duplicate presence.online.
            let renamed_now = unix_now_secs();
            state
                .agent
                .insert_discovered_agent_for_testing(make_discovered_peer(
                    &peer_agent,
                    &peer_machine,
                    addr,
                    renamed_now,
                    Some("atlas".to_string()),
                ))
                .await;
            let ev_update = read_sse_until(
                &mut ev_stream,
                "\"self_name\":\"atlas\"",
                Duration::from_secs(2),
            )
            .await;
            assert!(
                ev_update.contains("event: presence.agent_discovered"),
                "{ev_update}"
            );
            assert!(!ev_update.contains("event: presence.online"), "{ev_update}");

            // 5. Passive wait for deadline-driven TTL expiry (ttl = 2s, zero client polling).
            let pres_offline = read_sse_until(
                &mut pres_stream,
                "\"event\":\"offline\"",
                Duration::from_secs(5),
            )
            .await;
            assert!(pres_offline.contains(&peer_hex), "{pres_offline}");

            let ev_offline = read_sse_until(
                &mut ev_stream,
                "event: presence.offline",
                Duration::from_secs(5),
            )
            .await;
            assert!(ev_offline.contains(&peer_hex), "{ev_offline}");
            assert!(
                ev_offline.contains("\"reason\":\"ttl_expired\""),
                "{ev_offline}"
            );

            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn discovered_agent_and_direct_connect_wait_secs_reactively_wake_and_bound_timeout() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;

            let peer_agent = AgentKeypair::generate().expect("peer agent");
            let peer_machine = MachineKeypair::generate().expect("peer machine");
            let peer_hex = hex::encode(peer_agent.agent_id().as_bytes());
            let addr: SocketAddr = "203.0.113.77:5483".parse().expect("addr");

            // Inject discovery 80ms after `GET /agents/discovered/:id?wait_secs=5` starts waiting.
            let inject_state = Arc::clone(&state);
            let inject_peer =
                make_discovered_peer(&peer_agent, &peer_machine, addr, unix_now_secs(), None);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                inject_state
                    .agent
                    .insert_discovered_agent_for_testing(inject_peer)
                    .await;
            });

            let t0 = std::time::Instant::now();
            let resp = discovered_agent(
                State(Arc::clone(&state)),
                Path(peer_hex.clone()),
                Query(DiscoveredAgentQuery {
                    wait: false,
                    wait_secs: Some(5),
                }),
            )
            .await
            .into_response();
            let elapsed = t0.elapsed();
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(
                elapsed < Duration::from_millis(1500),
                "reactive wait should wake on discovery event well before 5s budget, took {elapsed:?}"
            );

            // Absent agent with wait_secs=1 must bound at ~1s (not 10s).
            let missing_hex = "99".repeat(32);
            let t1 = std::time::Instant::now();
            let miss_resp = discovered_agent(
                State(Arc::clone(&state)),
                Path(missing_hex.clone()),
                Query(DiscoveredAgentQuery {
                    wait: false,
                    wait_secs: Some(1),
                }),
            )
            .await
            .into_response();
            let miss_elapsed = t1.elapsed();
            assert_eq!(miss_resp.status(), StatusCode::NOT_FOUND);
            assert!(
                miss_elapsed >= Duration::from_millis(850) && miss_elapsed < Duration::from_secs(4),
                "bounded wait_secs=1 took {miss_elapsed:?}"
            );

            // POST /agents/connect (`x0x direct connect --wait 1`) also respects bounded reactive wait.
            let req: ConnectAgentRequest = serde_json::from_value(serde_json::json!({
                "agent_id": missing_hex,
                "wait_secs": 1,
            }))
            .expect("connect req");
            let t2 = std::time::Instant::now();
            let conn_resp = connect_agent(State(Arc::clone(&state)), Json(req))
                .await
                .into_response();
            let conn_elapsed = t2.elapsed();
            assert_eq!(conn_resp.status(), StatusCode::OK);
            let body_bytes = axum::body::to_bytes(conn_resp.into_body(), 16 * 1024)
                .await
                .expect("connect body");
            let body_json: serde_json::Value =
                serde_json::from_slice(&body_bytes).expect("connect json");
            assert_eq!(body_json["outcome"], "NotFound", "{body_json}");
            assert!(
                conn_elapsed >= Duration::from_millis(850) && conn_elapsed < Duration::from_secs(4),
                "connect wait_secs=1 took {conn_elapsed:?}"
            );
        });
    }

    #[test]
    fn revocation_status_pushes_immediately_to_events_and_webhook_without_status_poll() {
        run_with_large_stack(async {
            let (state, dir, _) = build_test_state(60, false).await;

            // Start a local HTTP sink for webhook verification.
            let (wh_tx, mut wh_rx) = tokio::sync::mpsc::unbounded_channel::<WebhookPostBody>();
            let wh_app = axum::Router::new().route(
                "/hook",
                axum::routing::post(move |Json(payload): Json<WebhookPostBody>| {
                    let tx = wh_tx.clone();
                    async move {
                        let _ = tx.send(payload);
                        StatusCode::OK
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind webhook sink");
            let hook_addr = listener.local_addr().expect("hook addr");
            let _hook_srv = tokio::spawn(async move {
                let _ = axum::serve(listener, wh_app).await;
            });

            let wh_cfg = WebhookConfig {
                name: "sec-ops".to_string(),
                url: format!("http://127.0.0.1:{}/hook", hook_addr.port()),
                events: vec!["system".to_string(), "identity".to_string()],
                fast_window_ms: 10,
                batch_window_ms: 20,
                max_per_hour: 100,
                max_per_day: 1000,
                body_mode: WebhookBodyMode::Full,
                allow_insecure_loopback_for_test: true,
                ..WebhookConfig::default()
            };
            let wh_service = WebhookService::new(
                &NotifyConfig {
                    webhook: vec![wh_cfg],
                },
                dir.path(),
            )
            .expect("webhook service");
            wh_service.start(Arc::clone(&state)).await;

            let shutdown_rx = state.shutdown_notify.subscribe();
            let _rev_bridge = spawn_revocation_bridge(Arc::clone(&state), shutdown_rx).await;

            let ev_resp = events_sse(
                State(Arc::clone(&state)),
                Some(axum::extract::Extension(ActorContext::Owner {
                    durable: true,
                })),
                Query(EventsParams::default()),
            )
            .await
            .into_response();
            let mut ev_stream = ev_resp.into_body().into_data_stream();

            // Set the hold WITHOUT polling GET /status.
            state
                .agent
                .revocation_set()
                .write()
                .await
                .hold_carrier_until_reconciled(REVOCATION_CARRIER_V1);

            let pushed = read_sse_until(
                &mut ev_stream,
                "event: system.revocation_status",
                Duration::from_secs(2),
            )
            .await;
            assert!(
                pushed.contains("\"revocation_resync_required\":true"),
                "{pushed}"
            );
            assert!(pushed.contains(REVOCATION_RESYNC_STATUS), "{pushed}");

            let wh_post = tokio::time::timeout(Duration::from_secs(3), wh_rx.recv())
                .await
                .expect("webhook push timeout")
                .expect("webhook payload");
            assert!(
                wh_post
                    .items
                    .iter()
                    .any(|item| item.kind == "system.revocation_status"),
                "expected system.revocation_status in webhook items: {wh_post:?}"
            );

            // GET /status must continue returning the exact same fields & warning sentence.
            let Json(status_resp) = status(State(Arc::clone(&state))).await;
            let status_val = serde_json::to_value(&status_resp).expect("serialize status");
            assert_eq!(
                status_val["revocation_resync_required"], true,
                "{status_val}"
            );
            let warnings = status_val["warnings"].as_array().expect("warnings");
            assert!(
                warnings
                    .iter()
                    .any(|w| w.as_str() == Some(REVOCATION_RESYNC_STATUS)),
                "{status_val}"
            );

            // Releasing the reconciled carrier pushes revocation_resync_required: false.
            state
                .agent
                .revocation_set()
                .write()
                .await
                .release_reconciled_carrier(REVOCATION_CARRIER_V1);
            let cleared = read_sse_until(
                &mut ev_stream,
                "\"revocation_resync_required\":false",
                Duration::from_secs(2),
            )
            .await;
            assert!(
                cleared.contains("event: system.revocation_status"),
                "{cleared}"
            );

            wh_service.shutdown_and_wait().await;
            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn incoming_revocations_all_four_kinds_including_v3_push_identity_revoked() {
        run_with_large_stack(async {
            let (state, dir, owner_kp) = build_test_state(60, true).await;
            let owner_kp = owner_kp.expect("owner keypair");

            let shutdown_rx = state.shutdown_notify.subscribe();
            let _rev_bridge = spawn_revocation_bridge(Arc::clone(&state), shutdown_rx).await;

            let ev_resp = events_sse(
                State(Arc::clone(&state)),
                Some(axum::extract::Extension(ActorContext::Owner {
                    durable: true,
                })),
                Query(EventsParams::default()),
            )
            .await
            .into_response();
            let mut ev_stream = ev_resp.into_body().into_data_stream();

            let now = unix_now_secs();

            // 1. Agent revocation
            let target_agent = AgentKeypair::generate().expect("target agent");
            let target_agent_hex = hex::encode(target_agent.agent_id().as_bytes());
            let agent_rec = RevocationRecord::sign(
                RevokedSubject::Agent(target_agent.agent_id()),
                target_agent.public_key(),
                target_agent.secret_key(),
                now,
                Some("compromised".to_string()),
            )
            .expect("sign agent revocation");
            assert!(state
                .agent
                .revocation_set()
                .write()
                .await
                .verify_and_insert(agent_rec, None)
                .expect("insert agent revocation"));
            let ev_agent =
                read_sse_until(&mut ev_stream, &target_agent_hex, Duration::from_secs(2)).await;
            assert!(ev_agent.contains("event: identity.revoked"), "{ev_agent}");
            assert!(ev_agent.contains("\"kind\":\"agent\""), "{ev_agent}");

            // 2. Machine revocation
            let target_machine = MachineKeypair::generate().expect("target machine");
            let target_machine_hex = hex::encode(target_machine.machine_id().as_bytes());
            let machine_rec = RevocationRecord::sign(
                RevokedSubject::Machine(target_machine.machine_id()),
                target_machine.public_key(),
                target_machine.secret_key(),
                now,
                None,
            )
            .expect("sign machine revocation");
            assert!(state
                .agent
                .revocation_set()
                .write()
                .await
                .verify_and_insert(machine_rec, None)
                .expect("insert machine revocation"));
            let ev_machine =
                read_sse_until(&mut ev_stream, &target_machine_hex, Duration::from_secs(2)).await;
            assert!(
                ev_machine.contains("event: identity.revoked"),
                "{ev_machine}"
            );
            assert!(ev_machine.contains("\"kind\":\"machine\""), "{ev_machine}");

            // 3. Binding revocation (v2 subject)
            let bound_agent = AgentKeypair::generate().expect("bound agent");
            let bound_machine = MachineKeypair::generate().expect("bound machine");
            let bound_cert = AgentCertificate::issue_for_public_key(
                &owner_kp,
                bound_agent.public_key().as_bytes(),
                None,
            )
            .expect("issue cert");
            let bound_agent_hex = hex::encode(bound_agent.agent_id().as_bytes());
            let bound_machine_hex = hex::encode(bound_machine.machine_id().as_bytes());
            let binding_rec = RevocationRecord::sign(
                RevokedSubject::AgentMachineBinding(AgentMachineBinding {
                    agent: bound_agent.agent_id(),
                    machine: bound_machine.machine_id(),
                    move_epoch: 4,
                }),
                owner_kp.public_key(),
                owner_kp.secret_key(),
                now,
                None,
            )
            .expect("sign binding revocation");
            assert!(state
                .agent
                .revocation_set()
                .write()
                .await
                .verify_and_insert(binding_rec, Some(&bound_cert))
                .expect("insert binding revocation"));
            let ev_binding =
                read_sse_until(&mut ev_stream, &bound_machine_hex, Duration::from_secs(2)).await;
            assert!(
                ev_binding.contains("event: identity.revoked"),
                "{ev_binding}"
            );
            assert!(ev_binding.contains("\"kind\":\"binding\""), "{ev_binding}");
            assert!(ev_binding.contains(&bound_agent_hex), "{ev_binding}");
            assert!(ev_binding.contains("\"move_epoch\":4"), "{ev_binding}");

            // 4. ShareGrant revocation arriving over the `x0x.revocation.v3` batch decoder
            let grant_id = [0x5Au8; 32];
            let grant_hex = hex::encode(grant_id);
            let owner_hex = hex::encode(owner_kp.user_id().as_bytes());
            let grant_rec = RevocationRecord::sign(
                RevokedSubject::ShareGrant(ShareGrantRevocation {
                    grant_id,
                    owner: owner_kp.user_id(),
                    grant_expiry: now + 3600,
                }),
                owner_kp.public_key(),
                owner_kp.secret_key(),
                now,
                None,
            )
            .expect("sign share grant revocation");
            let v3_batches =
                encode_revocation_batches(&[grant_rec]).expect("encode x0x.revocation.v3 batch");
            assert!(
                crate::ingest_share_grant_revocations(
                    state.agent.owner_trust(),
                    &state.agent.revocation_set(),
                    Some(dir.path().to_path_buf()),
                    &v3_batches[0],
                )
                .await
            );
            let ev_grant = read_sse_until(&mut ev_stream, &grant_hex, Duration::from_secs(2)).await;
            assert!(ev_grant.contains("event: identity.revoked"), "{ev_grant}");
            assert!(ev_grant.contains("\"kind\":\"share_grant\""), "{ev_grant}");
            assert!(ev_grant.contains(&owner_hex), "{ev_grant}");

            // Re-ingesting the same v3 batch must not emit a duplicate identity.revoked.
            assert!(
                !crate::ingest_share_grant_revocations(
                    state.agent.owner_trust(),
                    &state.agent.revocation_set(),
                    Some(dir.path().to_path_buf()),
                    &v3_batches[0],
                )
                .await
            );
            assert_no_sse_match(
                &mut ev_stream,
                "identity.revoked",
                Duration::from_millis(150),
            )
            .await;

            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn owner_sync_generation_bridge_pushes_coalesced_local_and_remote_register_changes() {
        run_with_large_stack(async {
            let (state, _dir, owner_kp) = build_test_state(60, true).await;
            let owner_kp = owner_kp.expect("owner keypair");
            let sync = Arc::clone(state.owner_sync.as_ref().expect("owner_sync configured"));

            let shutdown_rx = state.shutdown_notify.subscribe();
            let _sync_bridge =
                spawn_owner_sync_bridge(Arc::clone(&state), Arc::clone(&sync), shutdown_rx).await;

            let ev_resp = events_sse(
                State(Arc::clone(&state)),
                Some(axum::extract::Extension(ActorContext::Owner {
                    durable: true,
                })),
                Query(EventsParams::default()),
            )
            .await
            .into_response();
            let mut ev_stream = ev_resp.into_body().into_data_stream();

            // 1. A burst of local mutations reports each changed register.
            let peer_machine = MachineKeypair::generate()
                .expect("peer machine")
                .machine_id();
            let now_ms = unix_now_ms();
            mint_local_register_burst(&state, &sync, &owner_kp, peer_machine, now_ms).await;
            read_owner_synced_registers(
                &mut ev_stream,
                &["devices", "harnesses", "profile"],
                Duration::from_secs(10),
            )
            .await;

            // 2. Remote CRDT batch merge (names + home) triggers owner.synced without polling.
            let clock = RecordClock {
                version: 10,
                signed_at_ms: now_ms + 1_000,
                writer_machine: peer_machine.0,
            };
            let remote_names = VersionedRecord::sign(
                SyncKind::MachineNames,
                &hex::encode(peer_machine.0),
                &SyncValue::MachineNames {
                    display_name: Some("Studio".to_string()),
                    machine_name: Some("studio1".to_string()),
                },
                clock,
                &owner_kp,
            )
            .expect("sign remote names");
            let remote_home = VersionedRecord::sign(
                SyncKind::HomePointer,
                HOME_POINTER_KEY,
                &SyncValue::HomePointer {
                    group_id: "cd".repeat(32),
                    policy: crate::groups::GroupPolicy::default(),
                    roster: vec![HomeRosterEntry {
                        agent_id: "ef".repeat(32),
                        role: crate::groups::GroupRole::Owner,
                        state: crate::groups::GroupMemberState::Active,
                    }],
                    primary_agent: "ef".repeat(32),
                    provisioned_at_ms: now_ms,
                },
                clock,
                &owner_kp,
            )
            .expect("sign remote home");
            let remote_agent_issue = VersionedRecord::sign(
                SyncKind::IssuanceJournal,
                &"12".repeat(32),
                &SyncValue::IssuanceJournal {
                    agent_id: "12".repeat(32),
                    cert_digest: "34".repeat(32),
                    issued_at: now_ms / 1_000,
                    not_after: None,
                },
                clock,
                &owner_kp,
            )
            .expect("sign remote issuance journal");
            sync.store()
                .commit_batch(
                    vec![remote_names, remote_home, remote_agent_issue],
                    &owner_kp.user_id(),
                )
                .await
                .expect("commit remote CRDT batch");

            read_owner_synced_registers(
                &mut ev_stream,
                &["agents", "home", "names"],
                Duration::from_secs(10),
            )
            .await;

            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn directory_shard_insert_and_update_push_group_discovered_and_skip_unchanged_reinsert() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;

            let shard = shard_of(ShardKind::Tag, "rust");
            state
                .directory_subscriptions
                .write()
                .await
                .add(SubscriptionRecord {
                    kind: ShardKind::Tag,
                    shard,
                    key: Some("rust".to_string()),
                    subscribed_at: unix_now_ms(),
                });

            let ev_resp = events_sse(
                State(Arc::clone(&state)),
                Some(axum::extract::Extension(ActorContext::Owner {
                    durable: true,
                })),
                Query(EventsParams::default()),
            )
            .await
            .into_response();
            let mut ev_stream = ev_resp.into_body().into_data_stream();

            let authority = AgentKeypair::generate().expect("card authority");
            let authority_hex = hex::encode(authority.agent_id().as_bytes());
            let group_id = "42".repeat(32);
            let now_ms = unix_now_ms();
            let mut card = GroupCard {
                group_id: group_id.clone(),
                name: "Rust Systems".to_string(),
                description: "Async Rust".to_string(),
                avatar_url: None,
                banner_url: None,
                tags: vec!["rust".to_string()],
                policy_summary: GroupPolicySummary {
                    discoverability: GroupDiscoverability::PublicDirectory,
                    admission: GroupAdmission::RequestAccess,
                    confidentiality: GroupConfidentiality::MlsEncrypted,
                    read_access: GroupReadAccess::MembersOnly,
                    write_access: GroupWriteAccess::MembersOnly,
                },
                owner_agent_id: authority_hex,
                admin_count: 1,
                member_count: 3,
                created_at: now_ms,
                updated_at: now_ms,
                request_access_enabled: true,
                metadata_topic: None,
                revision: 1,
                state_hash: "state-rev-1".to_string(),
                prev_state_hash: None,
                issued_at: now_ms,
                expires_at: now_ms + 3_600_000,
                authority_agent_id: String::new(),
                authority_public_key: String::new(),
                withdrawn: false,
                signature: String::new(),
                delegation: None,
                delegation_floor: None,
            };
            card.sign(&authority).expect("sign card rev 1");
            let msg_v1 = DirectoryMessage::Card {
                card: Box::new(card.clone()),
            }
            .encode();

            // 1. First insert on subscribed shard emits group.discovered.
            handle_directory_message(&state, ShardKind::Tag, shard, &msg_v1, None).await;
            let first = read_sse_until(
                &mut ev_stream,
                "event: group.discovered",
                Duration::from_secs(2),
            )
            .await;
            assert!(first.contains(&group_id), "{first}");
            assert!(first.contains("\"shard_kind\":\"tag\""), "{first}");
            assert!(first.contains(&format!("\"shard\":{shard}")), "{first}");
            assert!(first.contains("\"revision\":1"), "{first}");

            // 2. Re-inserting the unchanged card must NOT emit group.discovered.
            handle_directory_message(&state, ShardKind::Tag, shard, &msg_v1, None).await;
            assert_no_sse_match(
                &mut ev_stream,
                "group.discovered",
                Duration::from_millis(150),
            )
            .await;

            // 3. Higher-revision update emits group.discovered with revision 2.
            let mut card_v2 = card;
            card_v2.revision = 2;
            card_v2.issued_at = now_ms + 1_000;
            card_v2.description = "Async Rust & QUIC".to_string();
            card_v2.state_hash = "state-rev-2".to_string();
            card_v2.sign(&authority).expect("sign card rev 2");
            let msg_v2 = DirectoryMessage::Card {
                card: Box::new(card_v2.clone()),
            }
            .encode();
            handle_directory_message(&state, ShardKind::Tag, shard, &msg_v2, None).await;
            let second =
                read_sse_until(&mut ev_stream, "\"revision\":2", Duration::from_secs(2)).await;
            assert!(second.contains("event: group.discovered"), "{second}");
            assert!(second.contains("Async Rust & QUIC"), "{second}");

            // A replay of the older revision is refused, so it announces nothing.
            handle_directory_message(&state, ShardKind::Tag, shard, &msg_v1, None).await;
            assert_no_sse_match(
                &mut ev_stream,
                "group.discovered",
                Duration::from_millis(150),
            )
            .await;

            // 4. A periodic re-sign with a new issue time is not a visible change.
            let mut resigned = card_v2.clone();
            resigned.issued_at += 1_000;
            resigned.updated_at += 1_000;
            resigned.expires_at += 1_000;
            resigned.sign(&authority).expect("re-sign card");
            assert!(!group_card_change_is_visible(
                Some(&card_v2),
                &resigned,
                now_ms
            ));
            assert!(
                group_card_change_is_visible(Some(&card_v2), &resigned, u64::MAX),
                "a refresh of an expired card is visible"
            );
            let resigned_msg = DirectoryMessage::Card {
                card: Box::new(resigned.clone()),
            }
            .encode();
            handle_directory_message(&state, ShardKind::Tag, shard, &resigned_msg, None).await;
            assert_no_sse_match(
                &mut ev_stream,
                "group.discovered",
                Duration::from_millis(150),
            )
            .await;

            // 5. Withdrawal emits once; the card is gone, so a repeat is silent.
            let mut withdrawn = resigned;
            withdrawn.revision = 3;
            withdrawn.issued_at += 1_000;
            withdrawn.withdrawn = true;
            withdrawn.sign(&authority).expect("sign withdrawal");
            let withdrawn_msg = DirectoryMessage::Card {
                card: Box::new(withdrawn),
            }
            .encode();
            handle_directory_message(&state, ShardKind::Tag, shard, &withdrawn_msg, None).await;
            let gone =
                read_sse_until(&mut ev_stream, "\"withdrawn\":true", Duration::from_secs(2)).await;
            assert!(gone.contains("event: group.discovered"), "{gone}");
            handle_directory_message(&state, ShardKind::Tag, shard, &withdrawn_msg, None).await;
            assert_no_sse_match(
                &mut ev_stream,
                "group.discovered",
                Duration::from_millis(150),
            )
            .await;
        });
    }

    fn synthetic_peer(seed: u8) -> DiscoveredAgent {
        let now = unix_now_secs();
        DiscoveredAgent {
            self_name: None,
            agent_id: AgentId([seed; 32]),
            machine_id: MachineId([seed; 32]),
            user_id: None,
            addresses: vec![
                "203.0.113.1:5483".parse().expect("addr"),
                "203.0.113.2:5483".parse().expect("addr"),
            ],
            announced_at: now,
            last_seen: now,
            machine_public_key: Vec::new(),
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            cert_not_after: None,
            agent_certificate: None,
            cert_digest: None,
            agent_public_key: Vec::new(),
        }
    }

    async fn next_event(rx: &mut broadcast::Receiver<SseEvent>, event_type: &str) -> SseEvent {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let event = rx.recv().await.expect("broadcast event");
                if event.event_type == event_type {
                    return event;
                }
            }
        })
        .await
        .expect("timed out waiting for the event")
    }

    #[test]
    fn address_order_is_not_a_visible_agent_change() {
        let agent = synthetic_peer(1);
        let mut reordered = agent.clone();
        reordered.addresses.reverse();
        assert_ne!(agent.addresses, reordered.addresses);
        assert_eq!(
            AgentVisibleKey::from_agent(&agent),
            AgentVisibleKey::from_agent(&reordered)
        );
    }

    #[test]
    fn owner_sync_mutation_between_snapshot_and_loop_start_is_emitted() {
        run_with_large_stack(async {
            let (state, _dir, owner_kp) = build_test_state(60, true).await;
            let owner_kp = owner_kp.expect("owner keypair");
            let sync = Arc::clone(state.owner_sync.as_ref().expect("owner_sync configured"));
            let mut events = state.broadcast_tx.subscribe();

            let mutate = async {
                sync.store()
                    .mint(
                        SyncKind::OwnerProfile,
                        "owner",
                        &SyncValue::OwnerProfile {
                            human_name: Some("Alice".to_string()),
                        },
                        &owner_kp,
                        state.agent.machine_id(),
                    )
                    .await
                    .expect("mint profile");
            };
            let (gen_rx, baseline) = owner_sync_baseline(&sync, mutate).await;
            let _bridge = tokio::spawn(run_owner_sync_bridge(
                Arc::clone(&state),
                Arc::clone(&sync),
                gen_rx,
                baseline,
                state.shutdown_notify.subscribe(),
            ));
            let event = next_event(&mut events, OWNER_SYNCED_EVENT).await;
            assert_eq!(event.data["registers"], serde_json::json!(["profile"]));
            let _ = state.shutdown_notify.send(true);
        });
    }

    /// All writes land before the loop runs, so the coalesced frame does not
    /// depend on the length of the coalesce window.
    #[test]
    fn owner_sync_burst_coalesces_into_one_event_with_every_register() {
        run_with_large_stack(async {
            let (state, _dir, owner_kp) = build_test_state(60, true).await;
            let owner_kp = owner_kp.expect("owner keypair");
            let sync = Arc::clone(state.owner_sync.as_ref().expect("owner_sync configured"));
            let mut events = state.broadcast_tx.subscribe();
            let peer_machine = MachineKeypair::generate()
                .expect("peer machine")
                .machine_id();

            let burst =
                mint_local_register_burst(&state, &sync, &owner_kp, peer_machine, unix_now_ms());
            let (gen_rx, baseline) = owner_sync_baseline(&sync, burst).await;
            let final_generation = *sync.subscribe_generation().borrow();
            let _bridge = tokio::spawn(run_owner_sync_bridge(
                Arc::clone(&state),
                Arc::clone(&sync),
                gen_rx,
                baseline,
                state.shutdown_notify.subscribe(),
            ));

            let event = next_event(&mut events, OWNER_SYNCED_EVENT).await;
            assert_eq!(
                event.data,
                serde_json::json!({
                    "generation": final_generation,
                    "registers": ["devices", "harnesses", "profile"],
                })
            );
            let extra = tokio::time::timeout(OWNER_SYNC_COALESCE_WINDOW * 3, async {
                loop {
                    let event = events.recv().await.expect("broadcast event");
                    if event.event_type == OWNER_SYNCED_EVENT {
                        return event;
                    }
                }
            })
            .await;
            assert!(
                extra.is_err(),
                "the burst emitted a second event: {extra:?}"
            );
            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn events_sse_lag_resyncs_revocation_status() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;
            let ev_resp = events_sse(
                State(Arc::clone(&state)),
                Some(axum::extract::Extension(ActorContext::Owner {
                    durable: true,
                })),
                Query(EventsParams::default()),
            )
            .await
            .into_response();
            let mut ev_stream = ev_resp.into_body().into_data_stream();

            // No revocation bridge runs, so only the lag path can report the hold.
            state
                .agent
                .revocation_set()
                .write()
                .await
                .hold_carrier_until_reconciled(REVOCATION_CARRIER_V1);
            let overflow = || {
                for _ in 0..300 {
                    let _ = state.broadcast_tx.send(SseEvent {
                        event_type: "filler".to_string(),
                        data: serde_json::json!({}),
                    });
                }
            };
            overflow();
            let resynced = read_sse_until(
                &mut ev_stream,
                "\"revocation_resync_required\":true",
                Duration::from_secs(5),
            )
            .await;
            assert!(resynced.contains("event: resync"), "{resynced}");
            assert!(resynced.contains(REVOCATION_RESYNC_STATUS), "{resynced}");

            // An unchanged status is not repeated by a second lag.
            overflow();
            let second =
                read_sse_until(&mut ev_stream, "event: resync", Duration::from_secs(5)).await;
            assert!(!second.contains("system.revocation_status"), "{second}");
            assert_no_sse_match(
                &mut ev_stream,
                "system.revocation_status",
                Duration::from_millis(150),
            )
            .await;
            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn revocation_bridge_lag_resyncs_a_changed_message() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;
            state
                .agent
                .revocation_set()
                .write()
                .await
                .hold_carrier_until_reconciled(REVOCATION_CARRIER_V1);
            let mut events = state.broadcast_tx.subscribe();
            let (tx, rx) = broadcast::channel(1);
            for _ in 0..3 {
                let _ = tx.send(RevocationLocalEvent::StatusChanged {
                    revocation_resync_required: true,
                    message: Some("retained"),
                });
            }
            let _bridge = tokio::spawn(run_revocation_bridge(
                Arc::clone(&state),
                rx,
                revocation_status_event_data(true, Some("an older sentence")),
                state.shutdown_notify.subscribe(),
            ));
            let event = next_event(&mut events, SYSTEM_REVOCATION_STATUS_EVENT).await;
            assert_eq!(event.data["message"], REVOCATION_RESYNC_STATUS);
            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn presence_bridge_lag_reconciles_without_overflowing_the_event_channel() {
        run_with_large_stack(async {
            const PEERS: u8 = 60;
            let (state, _dir, _) = build_test_state(60, false).await;
            for seed in 1..=PEERS {
                state
                    .agent
                    .insert_discovered_agent_for_testing(synthetic_peer(seed))
                    .await;
            }
            let gone = synthetic_peer(200);
            let tracked = HashMap::from([(gone.agent_id, LiveAgentState::from_agent(&gone))]);

            let mut events = state.broadcast_tx.subscribe();
            let (tx, rx) = broadcast::channel(1);
            for _ in 0..3 {
                let _ = tx.send(DiscoveryCacheEvent::MachineRemoved {
                    machine_id: MachineId([0xEE; 32]),
                });
            }
            let _bridge = tokio::spawn(run_presence_discovery_bridge(
                Arc::clone(&state),
                rx,
                tracked,
                HashMap::new(),
                state.shutdown_notify.subscribe(),
            ));

            // The test channel holds 16 events; this pass emits over 180.
            let (mut online, mut machines, mut evicted) = (0, 0, 0);
            tokio::time::timeout(Duration::from_secs(20), async {
                while online < PEERS || machines < PEERS {
                    let event = events.recv().await.expect("the pass must not overflow");
                    match event.event_type.as_str() {
                        PRESENCE_ONLINE_EVENT => online += 1,
                        PRESENCE_MACHINE_DISCOVERED_EVENT => machines += 1,
                        PRESENCE_OFFLINE_EVENT => {
                            assert_eq!(event.data["reason"], "evicted");
                            evicted += 1;
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("reconcile finished");
            assert_eq!(evicted, 1);
            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn revoked_agent_pushes_presence_offline_with_revoked_reason() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;
            let mut events = state.broadcast_tx.subscribe();
            let _bridge = spawn_presence_discovery_bridge(
                Arc::clone(&state),
                state.shutdown_notify.subscribe(),
            )
            .await;
            let peer = synthetic_peer(7);
            let peer_id = peer.agent_id;
            state.agent.insert_discovered_agent_for_testing(peer).await;
            next_event(&mut events, PRESENCE_ONLINE_EVENT).await;
            state
                .agent
                .evict_revoked_subject(&RevokedSubject::Agent(peer_id))
                .await;
            let offline = next_event(&mut events, PRESENCE_OFFLINE_EVENT).await;
            assert_eq!(offline.data["agent_id"], hex::encode(peer_id.as_bytes()));
            assert_eq!(offline.data["reason"], "revoked");
            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn presence_events_reconnect_replays_the_online_snapshot() {
        run_with_large_stack(async {
            // The snapshot reads the cache only when a gossip runtime exists.
            let dir = tempfile::tempdir().expect("tempdir");
            let agent = crate::Agent::builder()
                .with_identity_dir(dir.path())
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key_path(dir.path().join("agent.key"))
                .with_contact_store_path(dir.path().join("contacts.json"))
                .with_peer_cache_disabled()
                .with_network_config(crate::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    network_id: Some(format!("presence-reconnect-{}", unix_now_ms())),
                    ..crate::network::NetworkConfig::default()
                })
                .build()
                .await
                .expect("loopback agent");
            let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
                dir.path(),
                Arc::new(agent),
            )
            .await
            .expect("test state");
            let peer = synthetic_peer(9);
            let peer_hex = hex::encode(peer.agent_id.as_bytes());
            state.agent.insert_discovered_agent_for_testing(peer).await;
            for _ in 0..2 {
                let mut stream = presence_events(State(Arc::clone(&state)))
                    .await
                    .into_response()
                    .into_body()
                    .into_data_stream();
                let snapshot = read_sse_until(&mut stream, &peer_hex, Duration::from_secs(2)).await;
                assert!(snapshot.contains("\"event\":\"online\""), "{snapshot}");
            }
        });
    }

    #[test]
    fn find_agent_without_a_gossip_runtime_returns_at_once() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;
            let started = std::time::Instant::now();
            assert!(state.agent.find_agent(AgentId([0x99; 32])).await.is_err());
            assert!(started.elapsed() < Duration::from_secs(2));
        });
    }
}
