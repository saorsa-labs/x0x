//! Reactive push bridges from daemon-internal state changes onto
//! `state.broadcast_tx` (`/events` SSE, `/ws`, and `[[notify.webhook]]`) and
//! `state.presence_sse_tx` (`/presence/events` SSE).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, watch};

use crate::identity::{AgentId, MachineId, UserId};
use crate::key_move::MoveActivated;
use crate::names::NamesChange;
use crate::owner_sync::OwnerSyncService;
use crate::revocation::{RevocationLocalEvent, RevokedSubject};
use crate::{DiscoveredAgent, DiscoveredMachine, DiscoveryCacheEvent};

use super::routes::discovery::{discovered_agent_entry, discovered_machine_entry};
use super::sse::SseEvent;
use super::state::AppState;

pub(in crate::server) const PRESENCE_ONLINE_EVENT: &str = "presence.online";
pub(in crate::server) const PRESENCE_OFFLINE_EVENT: &str = "presence.offline";
pub(in crate::server) const PRESENCE_AGENT_DISCOVERED_EVENT: &str = "presence.agent_discovered";
pub(in crate::server) const PRESENCE_MACHINE_DISCOVERED_EVENT: &str = "presence.machine_discovered";
pub(in crate::server) const PRESENCE_MACHINE_REMOVED_EVENT: &str = "presence.machine_removed";
pub(in crate::server) const SYSTEM_REVOCATION_STATUS_EVENT: &str = "system.revocation_status";
pub(in crate::server) const IDENTITY_REVOKED_EVENT: &str = "identity.revoked";
/// Broadcast marker that `identity.revoked` events were lost. Streams send it
/// to the client as a `resync` frame for [`IDENTITY_REVOKED_EVENT`].
pub(in crate::server) const IDENTITY_REVOKED_RESYNC_EVENT: &str = "identity.revoked.resync";
pub(in crate::server) const OWNER_SYNCED_EVENT: &str = "owner.synced";
pub(in crate::server) const GROUP_DISCOVERED_EVENT: &str = "group.discovered";
const NAMES_CHANGED_EVENT: &str = "names.changed";
const NAMES_SUGGESTION_RECEIVED_EVENT: &str = "names.suggestion_received";

pub(in crate::server) const PRESENCE_SSE_CAPACITY: usize = 512;
const OWNER_SYNC_COALESCE_WINDOW: Duration = Duration::from_millis(100);
/// Sub-second margin added to whole-second TTL deadlines so waking guarantees
/// `unix_now_secs() >= expires_at_secs` without an early-wake retry spin.
const EXPIRY_DEADLINE_MARGIN_MS: u64 = 25;
/// Capacity of `AppState::broadcast_tx`.
pub(in crate::server) const EVENT_CHANNEL_CAPACITY: usize = 256;
/// Discovery changes emitted between backlog checks. Each is at most two events.
const EMIT_BATCH: usize = 16;
/// Backlog above which a burst slows down. The rest of the channel stays free
/// for one more batch and for events from other producers.
const EMIT_BACKLOG_LIMIT: usize = EVENT_CHANNEL_CAPACITY / 2;
const EMIT_YIELD: Duration = Duration::from_millis(1);
const EMIT_DRAIN_CAP: Duration = Duration::from_millis(50);
const EMIT_STALL_COOLDOWN: Duration = Duration::from_secs(1);

/// Typed presence transition driving `GET /presence/events` SSE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::server) enum PresenceSseFrame {
    Online {
        agent_id: String,
        reachable: Option<bool>,
    },
    Offline {
        agent_id: String,
    },
    MachineRemoved {
        machine_id: String,
        reason: &'static str,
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
            Self::MachineRemoved { machine_id, reason } => serde_json::json!({
                "event": "machine_removed",
                "machine_id": machine_id,
                "reason": reason,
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
    since_check: usize,
    stalled_until: Option<tokio::time::Instant>,
}

impl EmitPacer {
    /// Call after each discovery change. Every [`EMIT_BATCH`] calls it waits for
    /// a backlog above [`EMIT_BACKLOG_LIMIT`] to drain.
    ///
    /// The backlog is that of the slowest subscriber, so one stalled client
    /// pins it at the channel capacity. After a wait that ends at
    /// [`EMIT_DRAIN_CAP`], the pacer only yields for [`EMIT_YIELD`] per batch
    /// until [`EMIT_STALL_COOLDOWN`] ends. Live subscribers can still read, and
    /// the stalled client cannot hold the bridge.
    async fn pace(&mut self, events: &broadcast::Sender<SseEvent>) {
        self.since_check += 1;
        if self.since_check < EMIT_BATCH {
            return;
        }
        self.since_check = 0;
        if events.len() <= EMIT_BACKLOG_LIMIT {
            return;
        }
        let now = tokio::time::Instant::now();
        if self.stalled_until.is_some_and(|until| now < until) {
            tokio::time::sleep(EMIT_YIELD).await;
            return;
        }
        let deadline = now + EMIT_DRAIN_CAP;
        while events.len() > EMIT_BACKLOG_LIMIT {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                self.stalled_until = Some(now + EMIT_STALL_COOLDOWN);
                return;
            }
            tokio::time::sleep(EMIT_YIELD).await;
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

#[derive(Debug, Clone)]
struct LiveMachineState {
    last_seen: u64,
    visible: MachineVisibleKey,
}

impl LiveMachineState {
    fn from_machine(machine: &DiscoveredMachine) -> Self {
        Self {
            last_seen: machine.last_seen,
            visible: MachineVisibleKey::from_machine(machine),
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

fn emit_machine_removed(state: &AppState, machine_id: MachineId, reason: &'static str) {
    let machine_hex = hex::encode(machine_id.as_bytes());
    let _ = state
        .presence_sse_tx
        .send(PresenceSseFrame::MachineRemoved {
            machine_id: machine_hex.clone(),
            reason,
        });
    let _ = state.broadcast_tx.send(SseEvent {
        event_type: PRESENCE_MACHINE_REMOVED_EVENT.to_string(),
        data: serde_json::json!({
            "machine_id": machine_hex,
            "reason": reason,
        }),
    });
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
    let mut known_machines: HashMap<MachineId, LiveMachineState> = HashMap::new();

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
                known_machines.insert(m.machine_id, LiveMachineState::from_machine(m));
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
    mut known_machines: HashMap<MachineId, LiveMachineState>,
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
            .map(|rec| rec.last_seen)
            .chain(known_machines.values().map(|rec| rec.last_seen))
            .min()
            .map(|last_seen| last_seen.saturating_add(ttl_secs).saturating_add(1));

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
                                    pacer.pace(&state.broadcast_tx).await;
                                }
                                Some(prev) => {
                                    let changed = prev.visible != new_state.visible;
                                    live_agents.insert(agent.agent_id, new_state);
                                    if changed {
                                        emit_agent_discovered_update(&state, *agent);
                                        pacer.pace(&state.broadcast_tx).await;
                                    }
                                }
                            }
                        } else if live_agents.remove(&agent.agent_id).is_some() {
                            emit_agent_offline(&state, agent.agent_id, "ttl_expired");
                            pacer.pace(&state.broadcast_tx).await;
                        }
                    }
                    Ok(DiscoveryCacheEvent::AgentRemoved { agent_id, reason }) => {
                        if live_agents.remove(&agent_id).is_some() {
                            emit_agent_offline(&state, agent_id, reason);
                            pacer.pace(&state.broadcast_tx).await;
                        }
                    }
                    Ok(DiscoveryCacheEvent::MachineUpserted(machine)) => {
                        let cutoff = unix_now_secs().saturating_sub(ttl_secs);
                        if crate::discovery_record_is_live(
                            machine.announced_at,
                            machine.last_seen,
                            cutoff,
                        ) {
                            let new_state = LiveMachineState::from_machine(&machine);
                            let changed = known_machines
                                .get(&machine.machine_id)
                                .is_none_or(|prev| prev.visible != new_state.visible);
                            known_machines.insert(machine.machine_id, new_state);
                            if changed {
                                emit_machine_discovered(&state, *machine);
                                pacer.pace(&state.broadcast_tx).await;
                            }
                        } else if known_machines.remove(&machine.machine_id).is_some() {
                            emit_machine_removed(&state, machine.machine_id, "ttl_expired");
                            pacer.pace(&state.broadcast_tx).await;
                        }
                    }
                    Ok(DiscoveryCacheEvent::MachineRemoved { machine_id, reason }) => {
                        if known_machines.remove(&machine_id).is_some() {
                            emit_machine_removed(&state, machine_id, reason);
                            pacer.pace(&state.broadcast_tx).await;
                        }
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
                    pacer.pace(&state.broadcast_tx).await;
                }
                let mut expired_machines = Vec::new();
                {
                    let m_cache = state.agent.machine_discovery_cache();
                    let guard = m_cache.read().await;
                    known_machines.retain(|machine_id, tracked| {
                        match guard.get(machine_id) {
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
                                expired_machines.push((*machine_id, tracked.clone()));
                                false
                            }
                        }
                    });
                }
                for (machine_id, tracked) in expired_machines {
                    let reason =
                        machine_departure_reason(&state, machine_id, &tracked, cutoff).await;
                    emit_machine_removed(&state, machine_id, reason);
                    pacer.pace(&state.broadcast_tx).await;
                }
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

/// Why a machine left the live set when no `MachineRemoved` event says so.
///
/// Revocation of an agent also evicts its machine. That is only the likely
/// cause while the machine is within its TTL, because a revoked agent can have
/// moved to another machine first.
async fn machine_departure_reason(
    state: &AppState,
    machine_id: MachineId,
    tracked: &LiveMachineState,
    cutoff: u64,
) -> &'static str {
    let (machine_revoked, agent_revoked) = {
        let set = state.agent.revocation_set();
        let guard = set.read().await;
        let agents = &tracked.visible.agent_ids;
        (
            guard.is_machine_revoked(&machine_id),
            agents.iter().any(|id| guard.is_agent_revoked(id)),
        )
    };
    if machine_revoked {
        "revoked"
    } else if tracked.last_seen < cutoff {
        "ttl_expired"
    } else if agent_revoked {
        "revoked"
    } else {
        "evicted"
    }
}

async fn reconcile_after_lag(
    state: &AppState,
    ttl_secs: u64,
    live_agents: &mut HashMap<AgentId, LiveAgentState>,
    known_machines: &mut HashMap<MachineId, LiveMachineState>,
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
            pacer.pace(&state.broadcast_tx).await;
        }
    }

    for (id, agent) in current_agents {
        let new_state = LiveAgentState::from_agent(&agent);
        match live_agents.get(&id) {
            None => {
                live_agents.insert(id, new_state);
                emit_agent_online(state, agent);
                pacer.pace(&state.broadcast_tx).await;
            }
            Some(prev) => {
                let changed = prev.visible != new_state.visible;
                live_agents.insert(id, new_state);
                if changed {
                    emit_agent_discovered_update(state, agent);
                    pacer.pace(&state.broadcast_tx).await;
                }
            }
        }
    }

    let current_machines: HashMap<MachineId, DiscoveredMachine> = {
        let m_cache = state.agent.machine_discovery_cache();
        let guard = m_cache.read().await;
        guard
            .values()
            .filter(|m| crate::discovery_record_is_live(m.announced_at, m.last_seen, cutoff))
            .map(|m| (m.machine_id, m.clone()))
            .collect()
    };
    let departed: Vec<MachineId> = known_machines
        .keys()
        .filter(|id| !current_machines.contains_key(id))
        .copied()
        .collect();
    for id in departed {
        if let Some(tracked) = known_machines.remove(&id) {
            let reason = machine_departure_reason(state, id, &tracked, cutoff).await;
            emit_machine_removed(state, id, reason);
            pacer.pace(&state.broadcast_tx).await;
        }
    }
    for (id, machine) in current_machines {
        let new_state = LiveMachineState::from_machine(&machine);
        let changed = known_machines
            .get(&id)
            .is_none_or(|prev| prev.visible != new_state.visible);
        known_machines.insert(id, new_state);
        if changed {
            emit_machine_discovered(state, machine);
            pacer.pace(&state.broadcast_tx).await;
        }
    }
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
                        if let RevokedSubject::ShareGrant(grant) = &record.subject {
                            super::routes::emit_grant_revoked(&state, grant, record.revoked_at);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            skipped,
                            "revocation bridge lagged; identity.revoked events may be lost"
                        );
                        let _ = state.broadcast_tx.send(SseEvent {
                            event_type: IDENTITY_REVOKED_RESYNC_EVENT.to_string(),
                            data: serde_json::json!({
                                "type": super::sse::RESYNC_EVENT,
                                "stream": IDENTITY_REVOKED_EVENT,
                            }),
                        });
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

/// Subscribes to name-store changes and key-move activations before returning,
/// as [`spawn_revocation_bridge`] does.
pub(in crate::server) async fn spawn_names_and_moves_bridge(
    state: Arc<AppState>,
    shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let names_rx = state.names.subscribe_changes();
    let moves_rx = state
        .agent
        .move_state()
        .write()
        .await
        .subscribe_activations();
    tokio::spawn(run_names_and_moves_bridge(
        state,
        names_rx,
        moves_rx,
        shutdown_rx,
    ))
}

async fn run_names_and_moves_bridge(
    state: Arc<AppState>,
    mut names_rx: broadcast::Receiver<NamesChange>,
    mut moves_rx: broadcast::Receiver<MoveActivated>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => return,
            res = names_rx.recv() => match res {
                Ok(change) => emit_names_change(&state, &change),
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(skipped, "name store bridge lagged; reporting every kind as changed");
                    emit_names_change(&state, &NamesChange {
                        kinds: NamesChange::ALL_KINDS.to_vec(),
                        suggested: Vec::new(),
                    });
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
            res = moves_rx.recv() => match res {
                Ok(activated) => super::routes::emit_move_activated(&state, &activated),
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(skipped, "key move bridge lagged; key_move.activated events lost");
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
        }
    }
}

fn emit_names_change(state: &AppState, change: &NamesChange) {
    for (label, suggestion) in &change.suggested {
        let machines: Vec<serde_json::Value> = suggestion
            .machines
            .iter()
            .map(|(id, name)| {
                serde_json::json!({
                    "machine_id": hex::encode(id.as_bytes()),
                    "machine_name": name,
                })
            })
            .collect();
        super::sse::emit_broadcast(
            state,
            NAMES_SUGGESTION_RECEIVED_EVENT,
            serde_json::json!({
                "label": label,
                "user_id": hex::encode(suggestion.user_id.as_bytes()),
                "owner_name": suggestion.owner_name,
                "machines": machines,
                "suggested_at": suggestion.suggested_at,
            }),
        );
    }
    if !change.kinds.is_empty() {
        super::sse::emit_broadcast(
            state,
            NAMES_CHANGED_EVENT,
            serde_json::json!({ "kinds": change.kinds }),
        );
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
pub(in crate::server) mod tests {
    use super::*;
    use axum::extract::{Path, Query, State};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::Json;
    use futures::StreamExt;
    use std::collections::BTreeSet;
    use std::net::SocketAddr;

    use crate::connectivity::ConnectOutcome;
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
    use crate::server::routes::direct::{
        connect_agent, connect_with_discovery_retry, wait_for_dial_target, ConnectAgentRequest,
    };
    use crate::server::routes::discovery::{discovered_agent, DiscoveredAgentQuery};
    use crate::server::routes::named_groups::{
        group_card_change_is_visible, handle_directory_message, publish_group_card_to_discovery,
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
                    ..NotifyConfig::default()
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
                creation_nonce: None,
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

    pub(in crate::server) fn synthetic_peer(seed: u8) -> DiscoveredAgent {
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
    fn events_sse_withholds_revocation_status_from_session_tokens() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;
            let open = |actor: Option<ActorContext>| {
                let state = Arc::clone(&state);
                async move {
                    events_sse(
                        State(state),
                        actor.map(axum::extract::Extension),
                        Query(EventsParams::default()),
                    )
                    .await
                    .into_response()
                    .into_body()
                    .into_data_stream()
                }
            };
            let send = |event_type: &str| {
                let _ = state.broadcast_tx.send(SseEvent {
                    event_type: event_type.to_string(),
                    data: serde_json::json!({}),
                });
            };
            let non_durable = [Some(ActorContext::Owner { durable: false }), None];

            let mut before_hold = Vec::new();
            for actor in non_durable.clone() {
                before_hold.push(open(actor).await);
            }
            state
                .agent
                .revocation_set()
                .write()
                .await
                .hold_carrier_until_reconciled(REVOCATION_CARRIER_V1);

            for _ in 0..300 {
                send("filler");
            }
            for stream in &mut before_hold {
                let lagged =
                    read_sse_until(stream, "group.lifecycle", Duration::from_secs(5)).await;
                assert!(lagged.contains("event: resync"), "{lagged}");
                assert!(!lagged.contains(SYSTEM_REVOCATION_STATUS_EVENT), "{lagged}");
                assert_no_sse_match(
                    stream,
                    SYSTEM_REVOCATION_STATUS_EVENT,
                    Duration::from_millis(150),
                )
                .await;
            }

            let mut owner = open(Some(ActorContext::Owner { durable: true })).await;
            read_sse_until(
                &mut owner,
                SYSTEM_REVOCATION_STATUS_EVENT,
                Duration::from_secs(5),
            )
            .await;
            for actor in non_durable {
                let mut stream = open(actor).await;
                send("status");
                let text =
                    read_sse_until(&mut stream, "event: status", Duration::from_secs(5)).await;
                assert!(!text.contains(SYSTEM_REVOCATION_STATUS_EVENT), "{text}");
            }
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
    fn revocation_bridge_lag_reports_lost_revocations() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;
            let mut events = state.broadcast_tx.subscribe();
            let (tx, rx) = broadcast::channel(1);
            for _ in 0..3 {
                let _ = tx.send(RevocationLocalEvent::StatusChanged {
                    revocation_resync_required: false,
                    message: None,
                });
            }
            let _bridge = tokio::spawn(run_revocation_bridge(
                Arc::clone(&state),
                rx,
                revocation_status_event_data(false, None),
                state.shutdown_notify.subscribe(),
            ));
            let event = next_event(&mut events, IDENTITY_REVOKED_RESYNC_EVENT).await;
            assert_eq!(event.data["stream"], IDENTITY_REVOKED_EVENT);
            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn name_store_changes_and_bridge_lag_reach_the_event_stream() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;
            let mut events = state.broadcast_tx.subscribe();
            let _bridge =
                spawn_names_and_moves_bridge(Arc::clone(&state), state.shutdown_notify.subscribe())
                    .await;
            let defaults = crate::names::GrantNameDefaults {
                owner: UserId([0x31; 32]),
                owner_name: Some("Bob Smith".to_string()),
                machines: vec![(MachineId([0x32; 32]), "Far Box".to_string())],
                verified_hosts: Default::default(),
            };
            state
                .names
                .apply_grant_names(&defaults, false, 7)
                .await
                .expect("suggestion");
            let event = next_event(&mut events, NAMES_SUGGESTION_RECEIVED_EVENT).await;
            assert_eq!(event.data["label"], "bob-smith");
            assert_eq!(event.data["user_id"], "31".repeat(32));
            assert_eq!(event.data["machines"][0]["machine_name"], "Far Box");
            let event = next_event(&mut events, NAMES_CHANGED_EVENT).await;
            assert_eq!(event.data["kinds"], serde_json::json!(["suggestions"]));

            state
                .names
                .apply_grant_names(&defaults, false, 8)
                .await
                .expect("same suggestion");
            state
                .names
                .dismiss_suggestion("bob-smith")
                .await
                .expect("dismiss");
            let event = events.recv().await.expect("event");
            assert_eq!(
                event.event_type, NAMES_CHANGED_EVENT,
                "a repeated grant and a dismissal send no new suggestion"
            );
            let _ = state.shutdown_notify.send(true);

            let (names_tx, names_rx) = broadcast::channel(1);
            let (_moves_tx, moves_rx) = broadcast::channel(1);
            for _ in 0..3 {
                let _ = names_tx.send(NamesChange {
                    kinds: vec!["pins"],
                    suggested: Vec::new(),
                });
            }
            let (_shutdown_tx, shutdown_rx) = watch::channel(false);
            let _lagged = tokio::spawn(run_names_and_moves_bridge(
                Arc::clone(&state),
                names_rx,
                moves_rx,
                shutdown_rx,
            ));
            let event = next_event(&mut events, NAMES_CHANGED_EVENT).await;
            assert_eq!(
                event.data["kinds"],
                serde_json::json!(NamesChange::ALL_KINDS)
            );
        });
    }

    #[test]
    fn presence_bridge_lag_reconciles_without_overflowing_the_event_channel() {
        run_with_large_stack(async {
            const PEERS: u8 = 180;
            let (state, _dir, _) = build_test_state(60, false).await;
            for seed in 1..=PEERS {
                state
                    .agent
                    .insert_discovered_agent_for_testing(synthetic_peer(seed))
                    .await;
            }
            let gone = synthetic_peer(200);
            let tracked = HashMap::from([(gone.agent_id, LiveAgentState::from_agent(&gone))]);
            let tracked_machines = HashMap::from([(
                gone.machine_id,
                LiveMachineState::from_machine(&DiscoveredMachine::from_discovered_agent(&gone)),
            )]);

            let mut events = state.broadcast_tx.subscribe();
            let (tx, rx) = broadcast::channel(1);
            for _ in 0..3 {
                let _ = tx.send(DiscoveryCacheEvent::MachineRemoved {
                    machine_id: MachineId([0xEE; 32]),
                    reason: "ttl_expired",
                });
            }
            let _bridge = tokio::spawn(run_presence_discovery_bridge(
                Arc::clone(&state),
                rx,
                tracked,
                tracked_machines,
                state.shutdown_notify.subscribe(),
            ));

            // The channel holds EVENT_CHANNEL_CAPACITY events; this pass emits over twice that.
            let (mut online, mut machines, mut evicted, mut machines_removed) = (0, 0, 0, 0);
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
                        PRESENCE_MACHINE_REMOVED_EVENT => {
                            assert_eq!(event.data["reason"], "evicted");
                            assert_eq!(
                                event.data["machine_id"],
                                hex::encode(gone.machine_id.as_bytes())
                            );
                            machines_removed += 1;
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("reconcile finished");
            assert_eq!((evicted, machines_removed), (1, 1));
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

    pub(in crate::server) async fn loopback_agent(
        dir: &std::path::Path,
        network_id: &str,
    ) -> crate::Agent {
        loopback_agent_builder(dir, network_id)
            .with_peer_cache_disabled()
            .build()
            .await
            .expect("loopback agent")
    }

    fn loopback_agent_builder(dir: &std::path::Path, network_id: &str) -> crate::AgentBuilder {
        crate::Agent::builder()
            .with_identity_dir(dir)
            .with_machine_key(dir.join("machine.key"))
            .with_agent_key_path(dir.join("agent.key"))
            .with_contact_store_path(dir.join("contacts.json"))
            .with_network_config(crate::network::NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                network_id: Some(format!("{network_id}-{}", std::process::id())),
                ..crate::network::NetworkConfig::default()
            })
    }

    async fn post_connect(
        state: Arc<AppState>,
        agent_id: AgentId,
        wait_secs: u64,
    ) -> serde_json::Value {
        let req: ConnectAgentRequest = serde_json::from_value(serde_json::json!({
            "agent_id": hex::encode(agent_id.as_bytes()),
            "wait_secs": wait_secs,
        }))
        .expect("connect request");
        let resp = connect_agent(State(state), Json(req)).await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
            .await
            .expect("connect body");
        serde_json::from_slice(&body).expect("connect json")
    }

    /// A cached entry that names no machine and no address, so a connect to it
    /// is `Unreachable`.
    fn undialable_peer(agent_id: AgentId) -> DiscoveredAgent {
        DiscoveredAgent {
            agent_id,
            machine_id: MachineId([0; 32]),
            addresses: Vec::new(),
            ..synthetic_peer(1)
        }
    }

    #[test]
    fn connect_wait_secs_retries_after_discovery_and_reaches_the_peer() {
        run_with_large_stack(async {
            let (dir_a, dir_b) = (
                tempfile::tempdir().expect("tempdir"),
                tempfile::tempdir().expect("tempdir"),
            );
            let peer = loopback_agent(dir_b.path(), "connect-retry").await;
            let peer_addr = SocketAddr::new(
                std::net::Ipv4Addr::LOCALHOST.into(),
                peer.network()
                    .expect("peer network")
                    .bound_addr()
                    .await
                    .expect("peer bound")
                    .port(),
            );
            let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
                dir_a.path(),
                Arc::new(loopback_agent(dir_a.path(), "connect-retry").await),
            )
            .await
            .expect("test state");
            let peer_id = peer.agent_id();
            let undialable = undialable_peer(peer_id);
            state
                .agent
                .insert_discovered_agent_for_testing(undialable.clone())
                .await;

            let started = std::time::Instant::now();
            let single = post_connect(Arc::clone(&state), peer_id, 0).await;
            assert_eq!(single["outcome"], "Unreachable", "{single}");
            let attempt = started.elapsed();

            let request = tokio::spawn(post_connect(Arc::clone(&state), peer_id, 30));
            tokio::time::sleep(attempt * 3 + Duration::from_millis(300)).await;
            assert!(!request.is_finished(), "a failed attempt must keep waiting");
            state
                .agent
                .insert_discovered_agent_for_testing(DiscoveredAgent {
                    machine_id: peer.machine_id(),
                    addresses: vec![peer_addr],
                    can_receive_direct: Some(true),
                    announced_at: undialable.announced_at + 1,
                    last_seen: undialable.last_seen + 1,
                    ..undialable
                })
                .await;
            let body = tokio::time::timeout(Duration::from_secs(25), request)
                .await
                .expect("the retry must finish before the budget")
                .expect("connect task");
            // The dial ladder chooses which of the two labels a loopback dial gets.
            let outcome = body["outcome"].as_str().expect("outcome");
            assert!(matches!(outcome, "Direct" | "Coordinated"), "{body}");
            assert_eq!(body["addr"], peer_addr.to_string());
            let network = state.agent.network().expect("network");
            assert!(
                network
                    .is_connected(&ant_quic::PeerId(peer.machine_id().0))
                    .await
            );
            state.agent.shutdown().await;
            peer.shutdown().await;
        });
    }

    /// The agent entry names the machine but never gets an address. The address
    /// arrives as machine announcement ingest delivers it: first in the
    /// bootstrap cache, then in the machine cache with its event.
    #[test]
    fn connect_wait_secs_reaches_a_peer_whose_address_only_its_machine_announced() {
        run_with_large_stack(async {
            let (dir_a, dir_b) = (
                tempfile::tempdir().expect("tempdir"),
                tempfile::tempdir().expect("tempdir"),
            );
            let peer = loopback_agent(dir_b.path(), "connect-machine-only").await;
            let peer_addr = SocketAddr::new(
                std::net::Ipv4Addr::LOCALHOST.into(),
                peer.network()
                    .expect("peer network")
                    .bound_addr()
                    .await
                    .expect("peer bound")
                    .port(),
            );
            let agent = loopback_agent_builder(dir_a.path(), "connect-machine-only")
                .with_peer_cache_dir(dir_a.path().join("peers"))
                .build()
                .await
                .expect("loopback agent");
            let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
                dir_a.path(),
                Arc::new(agent),
            )
            .await
            .expect("test state");
            let known = DiscoveredAgent {
                machine_id: peer.machine_id(),
                ..undialable_peer(peer.agent_id())
            };
            state
                .agent
                .insert_discovered_agent_for_testing(known.clone())
                .await;

            let started = std::time::Instant::now();
            let single = post_connect(Arc::clone(&state), known.agent_id, 0).await;
            assert_eq!(single["outcome"], "Unreachable", "{single}");
            let attempt = started.elapsed();

            let request = tokio::spawn(post_connect(Arc::clone(&state), known.agent_id, 60));
            tokio::time::sleep(attempt * 3 + Duration::from_millis(300)).await;
            assert!(!request.is_finished(), "a failed attempt must keep waiting");
            let bootstrap = state.agent.bootstrap_cache.as_ref().expect("peer cache");
            crate::network::merge_peer_addresses_in_cache(
                bootstrap,
                ant_quic::PeerId(known.machine_id.0),
                vec![peer_addr],
                ant_quic::PeerSource::Merge,
            )
            .await;
            crate::upsert_discovered_machine_notifying(
                &state.agent.machine_discovery_cache(),
                Some(&state.agent.discovery_event_tx),
                DiscoveredMachine {
                    addresses: vec![peer_addr],
                    announced_at: known.announced_at + 1,
                    ..DiscoveredMachine::from_discovered_agent(&known)
                },
            )
            .await;
            let body = tokio::time::timeout(Duration::from_secs(25), request)
                .await
                .expect("the retry must finish before the budget")
                .expect("connect task");
            assert_eq!(body["addr"], peer_addr.to_string(), "{body}");
            state.agent.shutdown().await;
            peer.shutdown().await;
        });
    }

    #[test]
    fn connect_wait_secs_ends_at_the_deadline_while_discovery_continues() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;
            let target = undialable_peer(AgentId([0x51; 32]));
            let pump_state = Arc::clone(&state);
            let pump_target = target.clone();
            let pump = tokio::spawn(async move {
                loop {
                    pump_state
                        .agent
                        .insert_discovered_agent_for_testing(pump_target.clone())
                        .await;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            let started = std::time::Instant::now();
            let body = tokio::time::timeout(
                Duration::from_secs(10),
                post_connect(Arc::clone(&state), target.agent_id, 1),
            )
            .await
            .expect("the request must end while discovery events keep arriving");
            let elapsed = started.elapsed();
            assert!(!pump.is_finished());
            pump.abort();
            assert_eq!(body["outcome"], "Unreachable", "{body}");
            assert!(elapsed >= Duration::from_millis(950), "{elapsed:?}");
        });
    }

    /// Runs the retry loop with a failing first attempt. `during_first` runs
    /// inside that attempt, after the loop has subscribed and read the route.
    async fn count_connect_attempts<F, Fut>(
        state: &AppState,
        agent_id: AgentId,
        budget: Duration,
        during_first: F,
    ) -> (usize, ConnectOutcome)
    where
        F: Fn(Arc<crate::Agent>) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let attempts = std::cell::Cell::new(0);
        let outcome = connect_with_discovery_retry(
            &state.agent,
            agent_id,
            Some(tokio::time::Instant::now() + budget),
            state.shutdown_notify.subscribe(),
            || {
                attempts.set(attempts.get() + 1);
                let first = (attempts.get() == 1).then(|| during_first(Arc::clone(&state.agent)));
                async move {
                    match first {
                        Some(change) => {
                            change.await;
                            Ok(ConnectOutcome::NotFound)
                        }
                        None => Ok(ConnectOutcome::AlreadyConnected),
                    }
                }
            },
        )
        .await
        .expect("no attempt timeout")
        .expect("connect outcome");
        (attempts.get(), outcome)
    }

    #[tokio::test]
    async fn connect_retry_wakes_only_for_a_route_change() {
        let (state, _dir, _) = build_test_state(60, false).await;
        let retried = (2, ConnectOutcome::AlreadyConnected);
        let silent = (1, ConnectOutcome::NotFound);
        let long = Duration::from_secs(30);
        let short = Duration::from_millis(200);
        let base = synthetic_peer(1);
        let id = base.agent_id;
        let fresher = DiscoveredAgent {
            announced_at: base.announced_at + 1,
            last_seen: base.last_seen + 1,
            ..base.clone()
        };
        let expired = DiscoveredAgent {
            announced_at: base.announced_at - 1_000,
            last_seen: base.last_seen - 1_000,
            ..base.clone()
        };
        let cases = [
            ("new entry", None, base.clone(), long, &retried),
            ("heartbeat", Some(&base), fresher.clone(), short, &silent),
            (
                "stale replay",
                Some(&base),
                DiscoveredAgent {
                    announced_at: base.announced_at - 1,
                    last_seen: base.last_seen + 1,
                    can_receive_direct: Some(true),
                    ..base.clone()
                },
                short,
                &silent,
            ),
            (
                "new address",
                Some(&base),
                DiscoveredAgent {
                    addresses: vec!["203.0.113.9:5483".parse().expect("addr")],
                    ..fresher.clone()
                },
                long,
                &retried,
            ),
            (
                "new machine",
                Some(&base),
                DiscoveredAgent {
                    machine_id: MachineId([0xAB; 32]),
                    ..fresher.clone()
                },
                long,
                &retried,
            ),
            (
                "expired entry",
                Some(&expired),
                base.clone(),
                long,
                &retried,
            ),
            (
                "other agent",
                Some(&base),
                synthetic_peer(2),
                short,
                &silent,
            ),
        ];
        for (name, cached, incoming, budget, expected) in cases {
            state.agent.identity_discovery_cache().write().await.clear();
            state.agent.machine_discovery_cache().write().await.clear();
            if let Some(cached) = cached {
                state
                    .agent
                    .insert_discovered_agent_for_testing(cached.clone())
                    .await;
            }
            let got = count_connect_attempts(&state, id, budget, |agent| {
                let incoming = incoming.clone();
                async move { agent.insert_discovered_agent_for_testing(incoming).await }
            })
            .await;
            assert_eq!(&got, expected, "{name}");
        }

        for (change, budget, expected) in [(true, long, &retried), (false, short, &silent)] {
            state.agent.identity_discovery_cache().write().await.clear();
            state
                .agent
                .insert_discovered_agent_for_testing(base.clone())
                .await;
            let got = count_connect_attempts(&state, id, budget, |agent| {
                let moved = DiscoveredAgent {
                    machine_id: MachineId([0xAB; 32]),
                    ..fresher.clone()
                };
                async move {
                    if change {
                        agent.insert_discovered_agent_for_testing(moved).await;
                    }
                    for _ in 0..2_000 {
                        let _ =
                            agent
                                .discovery_event_tx
                                .send(DiscoveryCacheEvent::MachineRemoved {
                                    machine_id: MachineId([0xEE; 32]),
                                    reason: "ttl_expired",
                                });
                    }
                }
            })
            .await;
            assert_eq!(&got, expected, "lag, route changed: {change}");
        }

        // `watch::Sender::send` stores nothing without a receiver.
        let _receiver = state.shutdown_notify.subscribe();
        state.shutdown_notify.send(true).expect("signal shutdown");
        let started = std::time::Instant::now();
        let got = count_connect_attempts(&state, id, long, |_| std::future::ready(())).await;
        assert_eq!(got, silent);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a shutdown that came first must end the wait"
        );
    }

    /// Only a `MachineUpserted` arrives in each case; the agent entry never
    /// changes.
    #[tokio::test]
    async fn connect_retry_wakes_for_a_machine_only_route_change() {
        let (state, _dir, _) = build_test_state(60, false).await;
        let retried = (2, ConnectOutcome::AlreadyConnected);
        let silent = (1, ConnectOutcome::NotFound);
        let long = Duration::from_secs(30);
        let short = Duration::from_millis(200);
        let coordinator = synthetic_peer(2);
        let base = DiscoveredAgent {
            reachable_via: vec![coordinator.machine_id],
            ..synthetic_peer(1)
        };
        let expired = DiscoveredAgent {
            announced_at: base.announced_at - 1_000,
            last_seen: base.last_seen - 1_000,
            ..base.clone()
        };
        let new_address = vec!["203.0.113.9:5483".parse().expect("addr")];
        let own = DiscoveredMachine {
            announced_at: base.announced_at + 1,
            last_seen: base.last_seen + 1,
            ..DiscoveredMachine::from_discovered_agent(&base)
        };
        let cases = [
            ("machine heartbeat", &base, own.clone(), short, &silent),
            (
                "machine NAT hints, which the dial does not read",
                &base,
                DiscoveredMachine {
                    can_receive_direct: Some(true),
                    nat_type: Some("Full Cone".to_string()),
                    ..own.clone()
                },
                short,
                &silent,
            ),
            (
                "new machine address",
                &base,
                DiscoveredMachine {
                    addresses: new_address.clone(),
                    ..own.clone()
                },
                long,
                &retried,
            ),
            ("expired machine is back", &expired, own, long, &retried),
            (
                "coordinator becomes known",
                &base,
                DiscoveredMachine::from_discovered_agent(&coordinator),
                long,
                &retried,
            ),
            (
                "unrelated machine",
                &base,
                DiscoveredMachine::from_discovered_agent(&synthetic_peer(3)),
                short,
                &silent,
            ),
        ];
        for (name, cached, incoming, budget, expected) in cases {
            state.agent.identity_discovery_cache().write().await.clear();
            state.agent.machine_discovery_cache().write().await.clear();
            state
                .agent
                .insert_discovered_agent_for_testing(cached.clone())
                .await;
            let got = count_connect_attempts(&state, base.agent_id, budget, |agent| {
                let incoming = incoming.clone();
                async move {
                    crate::upsert_discovered_machine_notifying(
                        &agent.machine_discovery_cache(),
                        Some(&agent.discovery_event_tx),
                        incoming,
                    )
                    .await;
                }
            })
            .await;
            assert_eq!(&got, expected, "{name}");
        }
    }

    #[tokio::test]
    async fn a_machine_evicted_with_its_revoked_agent_reports_revoked() {
        let (state, _dir, _) = build_test_state(60, false).await;
        let revoked = crate::identity::AgentKeypair::generate().expect("agent keypair");
        let record = RevocationRecord::sign(
            RevokedSubject::Agent(revoked.agent_id()),
            revoked.public_key(),
            revoked.secret_key(),
            unix_now_secs(),
            None,
        )
        .expect("sign agent revocation");
        assert!(state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(record, None)
            .expect("insert agent revocation"));

        let linked = DiscoveredAgent {
            agent_id: revoked.agent_id(),
            ..synthetic_peer(1)
        };
        for (peer, cutoff, expected) in [
            (&linked, linked.last_seen, "revoked"),
            (&linked, linked.last_seen + 1, "ttl_expired"),
            (&synthetic_peer(2), 0, "evicted"),
        ] {
            let tracked =
                LiveMachineState::from_machine(&DiscoveredMachine::from_discovered_agent(peer));
            let reason = machine_departure_reason(&state, peer.machine_id, &tracked, cutoff).await;
            assert_eq!(reason, expected);
        }
    }

    #[test]
    fn connect_wait_does_not_dial_after_the_deadline_or_a_shutdown() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;
            let absent = AgentId([0x61; 32]);
            let cached = synthetic_peer(0x62);
            let cached_id = cached.agent_id;
            state
                .agent
                .insert_discovered_agent_for_testing(cached)
                .await;
            let shutdown = state.shutdown_notify.subscribe();
            let now = tokio::time::Instant::now;
            let budget = Duration::from_millis(100);
            let long = Duration::from_secs(30);

            let wait = |id, budget: Duration, deadline| {
                wait_for_dial_target(&state.agent, id, budget, deadline, shutdown.clone())
            };
            assert_eq!(
                wait(absent, budget, now() + budget).await,
                Some(ConnectOutcome::NotFound)
            );
            assert_eq!(
                wait(cached_id, budget, now()).await,
                Some(ConnectOutcome::Unreachable),
                "found, but the deadline has passed"
            );
            assert_eq!(wait(cached_id, long, now() + long).await, None);

            let request = tokio::spawn(post_connect(Arc::clone(&state), absent, 30));
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!request.is_finished());
            state.shutdown_notify.send(true).expect("signal shutdown");
            let body = tokio::time::timeout(Duration::from_secs(5), request)
                .await
                .expect("a shutdown ends the wait")
                .expect("connect task");
            assert_eq!(body["outcome"], "NotFound", "{body}");
            assert_eq!(
                wait(cached_id, long, now() + long).await,
                Some(ConnectOutcome::Unreachable),
                "a stopping daemon starts no dial"
            );
        });
    }

    #[tokio::test]
    async fn a_stale_beat_is_announced_only_when_it_moves_the_entry() {
        let (state, _dir, _) = build_test_state(60, false).await;
        let peer = synthetic_peer(1);
        state
            .agent
            .insert_discovered_agent_for_testing(peer.clone())
            .await;
        let mut rx = state.agent.subscribe_discovery_events();
        let stale = DiscoveredAgent {
            announced_at: peer.announced_at - 1,
            self_name: Some("old".to_string()),
            ..peer.clone()
        };
        state
            .agent
            .insert_discovered_agent_for_testing(stale.clone())
            .await;
        assert!(rx.try_recv().is_err(), "an ignored replay must be silent");

        // Only the refreshed `last_seen` is new; the bridge needs it for an
        // entry that had expired.
        state
            .agent
            .insert_discovered_agent_for_testing(DiscoveredAgent {
                last_seen: peer.last_seen + 1,
                ..stale
            })
            .await;
        match (rx.try_recv(), rx.try_recv()) {
            (
                Ok(DiscoveryCacheEvent::MachineUpserted(machine)),
                Ok(DiscoveryCacheEvent::AgentUpserted(agent)),
            ) => {
                assert_eq!(machine.last_seen, peer.last_seen + 1);
                assert_eq!(agent.last_seen, peer.last_seen + 1);
                assert_eq!(agent.self_name, None);
            }
            other => panic!("expected both refreshes, got {other:?}"),
        }
    }

    #[test]
    fn machine_eviction_pushes_machine_removed_to_both_streams_once() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;
            let mut events = state.broadcast_tx.subscribe();
            let mut presence = presence_events(State(Arc::clone(&state)))
                .await
                .into_response()
                .into_body()
                .into_data_stream();
            let _bridge = spawn_presence_discovery_bridge(
                Arc::clone(&state),
                state.shutdown_notify.subscribe(),
            )
            .await;
            let peer = synthetic_peer(7);
            let machine_id = peer.machine_id;
            state.agent.insert_discovered_agent_for_testing(peer).await;
            next_event(&mut events, PRESENCE_ONLINE_EVENT).await;
            for _ in 0..2 {
                state
                    .agent
                    .evict_revoked_subject(&RevokedSubject::Machine(machine_id))
                    .await;
            }
            let removed = next_event(&mut events, PRESENCE_MACHINE_REMOVED_EVENT).await;
            let expected = serde_json::json!({
                "machine_id": hex::encode(machine_id.as_bytes()),
                "reason": "revoked",
            });
            assert_eq!(removed.data, expected);
            let frame =
                read_sse_until(&mut presence, "machine_removed", Duration::from_secs(2)).await;
            assert!(frame.contains("\"reason\":\"revoked\""), "{frame}");
            next_event(&mut events, PRESENCE_OFFLINE_EVENT).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            while let Ok(event) = events.try_recv() {
                assert_ne!(event.event_type, PRESENCE_MACHINE_REMOVED_EVENT);
            }
            let _ = state.shutdown_notify.send(true);
        });
    }

    /// No agent is tracked, so only the machine's own deadline can wake the
    /// bridge.
    #[test]
    fn a_machine_without_an_agent_expires_with_a_push() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(1, false).await;
            let mut events = state.broadcast_tx.subscribe();
            let _bridge = spawn_presence_discovery_bridge(
                Arc::clone(&state),
                state.shutdown_notify.subscribe(),
            )
            .await;
            let machine = DiscoveredMachine::from_discovered_agent(&synthetic_peer(8));
            let machine_hex = hex::encode(machine.machine_id.as_bytes());
            crate::upsert_discovered_machine_notifying(
                &state.agent.machine_discovery_cache(),
                Some(&state.agent.discovery_event_tx),
                machine,
            )
            .await;
            next_event(&mut events, PRESENCE_MACHINE_DISCOVERED_EVENT).await;
            let removed = next_event(&mut events, PRESENCE_MACHINE_REMOVED_EVENT).await;
            assert_eq!(
                removed.data,
                serde_json::json!({"machine_id": machine_hex, "reason": "ttl_expired"})
            );
            let _ = state.shutdown_notify.send(true);
        });
    }

    async fn post_owner_route(
        state: &Arc<AppState>,
        path: &str,
        body: serde_json::Value,
    ) -> serde_json::Value {
        use tower::ServiceExt as _;
        let app = axum::Router::new()
            .route(
                "/owner/agents/issue",
                axum::routing::post(crate::server::routes::owner_agents_issue),
            )
            .route(
                "/owner/riders",
                axum::routing::post(crate::server::routes::owner_riders_issue),
            )
            .layer(axum::Extension(ActorContext::Owner { durable: true }))
            .with_state(Arc::clone(state));
        let request = axum::http::Request::post(path)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .expect("owner request");
        let response = app.oneshot(request).await.expect("owner response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("owner body");
        let body = serde_json::from_slice(&bytes).expect("owner json");
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    /// Starts the production pass loop. It is subscribed to the generation on
    /// return, and its own tick is 60 seconds away, so only a kick runs a pass.
    async fn spawn_sync_passes(
        state: &AppState,
        sync: &Arc<OwnerSyncService>,
    ) -> tokio::task::JoinHandle<()> {
        let sync = Arc::clone(sync);
        let shutdown_rx = state.shutdown_notify.subscribe();
        let mut passes = Box::pin(async move { sync.spawn_periodic(shutdown_rx).await });
        assert!(futures::poll!(passes.as_mut()).is_pending());
        tokio::spawn(passes)
    }

    fn issue_rider_agent_body(agent: &AgentKeypair) -> serde_json::Value {
        serde_json::json!({
            "agent_public_key": hex::encode(agent.public_key().as_bytes()),
            "mode": "rider",
        })
    }

    #[test]
    fn owner_agents_issue_kicks_a_pass_that_pushes_owner_synced() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, true).await;
            let sync = Arc::clone(state.owner_sync.as_ref().expect("owner_sync configured"));
            let mut events = state.broadcast_tx.subscribe();
            let _bridge = spawn_owner_sync_bridge(
                Arc::clone(&state),
                Arc::clone(&sync),
                state.shutdown_notify.subscribe(),
            )
            .await;
            let _passes = spawn_sync_passes(&state, &sync).await;
            let agent = AgentKeypair::generate().expect("sub-agent");
            post_owner_route(
                &state,
                "/owner/agents/issue",
                issue_rider_agent_body(&agent),
            )
            .await;
            await_owner_synced(&mut events, "agents").await;
            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn owner_riders_issue_kicks_a_pass_that_pushes_owner_synced() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, true).await;
            let sync = Arc::clone(state.owner_sync.as_ref().expect("owner_sync configured"));
            let agent = AgentKeypair::generate().expect("sub-agent");
            // No pass runs yet, so the journal line stays unpublished until the
            // rider route kicks one.
            post_owner_route(
                &state,
                "/owner/agents/issue",
                issue_rider_agent_body(&agent),
            )
            .await;
            let mut events = state.broadcast_tx.subscribe();
            let _bridge = spawn_owner_sync_bridge(
                Arc::clone(&state),
                Arc::clone(&sync),
                state.shutdown_notify.subscribe(),
            )
            .await;
            let _passes = spawn_sync_passes(&state, &sync).await;
            tokio::time::sleep(OWNER_SYNC_COALESCE_WINDOW * 3).await;
            assert!(events.try_recv().is_err(), "nothing kicked a pass yet");

            let (payload_b64, signature) = crate::groups::public_message::sign_rider_delegation(
                &agent,
                &hex::encode(state.agent.agent_id().as_bytes()),
                &[],
                unix_now_secs() + 60,
            )
            .expect("sign delegation");
            post_owner_route(
                &state,
                "/owner/riders",
                serde_json::json!({
                    "sub_agent_id": hex::encode(agent.agent_id().as_bytes()),
                    "delegation": {"payload_b64": payload_b64, "signature": signature},
                }),
            )
            .await;
            await_owner_synced(&mut events, "agents").await;
            let _ = state.shutdown_notify.send(true);
        });
    }

    async fn await_owner_synced(events: &mut broadcast::Receiver<SseEvent>, register: &str) {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let event = events.recv().await.expect("broadcast event");
                if event.event_type == OWNER_SYNCED_EVENT
                    && event.data["registers"]
                        .as_array()
                        .expect("registers array")
                        .iter()
                        .any(|r| r == register)
                {
                    return;
                }
            }
        })
        .await
        .expect("timed out waiting for owner.synced");
    }

    /// The machine was never enrolled, so the tombstone is the only write.
    #[test]
    fn an_unenroll_tombstone_alone_pushes_owner_synced() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, true).await;
            let sync = Arc::clone(state.owner_sync.as_ref().expect("owner_sync configured"));
            let mut events = state.broadcast_tx.subscribe();
            let _bridge = spawn_owner_sync_bridge(
                Arc::clone(&state),
                Arc::clone(&sync),
                state.shutdown_notify.subscribe(),
            )
            .await;
            let removed = sync
                .store()
                .unenroll(&MachineId([0x71; 32]))
                .await
                .expect("unenroll");
            assert!(!removed, "no device row");
            let event = next_event(&mut events, OWNER_SYNCED_EVENT).await;
            assert_eq!(event.data["registers"], serde_json::json!(["devices"]));
            let _ = state.shutdown_notify.send(true);
        });
    }

    async fn subscribe_id_shard(state: &AppState, group_id: &str) {
        state
            .directory_subscriptions
            .write()
            .await
            .add(SubscriptionRecord {
                kind: ShardKind::Id,
                shard: shard_of(ShardKind::Id, group_id),
                key: Some(group_id.to_string()),
                subscribed_at: unix_now_ms(),
            });
    }

    #[test]
    fn publishing_a_local_card_pushes_group_discovered_only_for_a_subscribed_shard() {
        run_with_large_stack(async {
            let (state, _dir, _) = build_test_state(60, false).await;
            let mut events = state.broadcast_tx.subscribe();
            let mut groups = Vec::new();
            for tag in [b"push-a", b"push-b"] {
                groups.push(
                    crate::server::sse::tests::install_request_access_group(
                        &state, tag, "builders", false,
                    )
                    .await,
                );
            }
            let [unsubscribed, subscribed] = groups.as_slice() else {
                panic!("two groups");
            };
            assert_ne!(
                shard_of(ShardKind::Id, unsubscribed),
                shard_of(ShardKind::Id, subscribed)
            );
            subscribe_id_shard(&state, subscribed).await;

            publish_group_card_to_discovery(&state, unsubscribed).await;
            publish_group_card_to_discovery(&state, subscribed).await;
            publish_group_card_to_discovery(&state, subscribed).await;
            let mut seen = Vec::new();
            while let Ok(event) = events.try_recv() {
                if event.event_type == GROUP_DISCOVERED_EVENT {
                    seen.push((
                        event.data["group_id"]
                            .as_str()
                            .expect("group id")
                            .to_string(),
                        event.data["shard_kind"].as_str().expect("kind").to_string(),
                    ));
                }
            }
            assert_eq!(seen, [(subscribed.clone(), "id".to_string())]);
        });
    }

    #[test]
    fn webhook_selectors_deliver_their_own_push_events() {
        run_with_large_stack(async {
            let (state, dir, _) = build_test_state(60, true).await;
            let sync = Arc::clone(state.owner_sync.as_ref().expect("owner_sync configured"));
            let (tx, mut posts) = tokio::sync::mpsc::unbounded_channel::<WebhookPostBody>();
            let app = axum::Router::new().route(
                "/hook",
                axum::routing::post(move |Json(payload): Json<WebhookPostBody>| {
                    let tx = tx.clone();
                    async move {
                        let _ = tx.send(payload);
                        StatusCode::OK
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind webhook sink");
            let port = listener.local_addr().expect("hook addr").port();
            let _server = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            let webhook = ["identity", "presence", "owner", "group.discovered"]
                .into_iter()
                .map(|selector| WebhookConfig {
                    name: selector.to_string(),
                    url: format!("http://127.0.0.1:{port}/hook"),
                    events: vec![selector.to_string()],
                    fast_window_ms: 10,
                    batch_window_ms: 20,
                    max_per_hour: 100,
                    max_per_day: 1000,
                    body_mode: WebhookBodyMode::Full,
                    allow_insecure_loopback_for_test: true,
                    ..WebhookConfig::default()
                })
                .collect();
            let service = WebhookService::new(
                &NotifyConfig {
                    webhook,
                    ..NotifyConfig::default()
                },
                dir.path(),
            )
            .expect("webhooks");
            service.start(Arc::clone(&state)).await;
            let shutdown = || state.shutdown_notify.subscribe();
            let _presence = spawn_presence_discovery_bridge(Arc::clone(&state), shutdown()).await;
            let _revocation = spawn_revocation_bridge(Arc::clone(&state), shutdown()).await;
            let _owner =
                spawn_owner_sync_bridge(Arc::clone(&state), Arc::clone(&sync), shutdown()).await;

            let peer = synthetic_peer(7);
            let machine_id = peer.machine_id;
            state.agent.insert_discovered_agent_for_testing(peer).await;
            state
                .agent
                .evict_revoked_subject(&RevokedSubject::Machine(machine_id))
                .await;
            let revoked = AgentKeypair::generate().expect("revoked agent");
            let record = RevocationRecord::sign(
                RevokedSubject::Agent(revoked.agent_id()),
                revoked.public_key(),
                revoked.secret_key(),
                unix_now_secs(),
                None,
            )
            .expect("sign revocation");
            assert!(state
                .agent
                .revocation_set()
                .write()
                .await
                .verify_and_insert(record, None)
                .expect("insert revocation"));
            sync.store()
                .unenroll(&MachineId([0x71; 32]))
                .await
                .expect("tombstone");
            let group_id = crate::server::sse::tests::install_request_access_group(
                &state,
                b"hook-group",
                "builders",
                false,
            )
            .await;
            subscribe_id_shard(&state, &group_id).await;
            publish_group_card_to_discovery(&state, &group_id).await;

            let expected: BTreeSet<(String, String)> = [
                ("identity", IDENTITY_REVOKED_EVENT),
                ("presence", PRESENCE_AGENT_DISCOVERED_EVENT),
                ("presence", PRESENCE_MACHINE_DISCOVERED_EVENT),
                ("presence", PRESENCE_ONLINE_EVENT),
                ("presence", PRESENCE_OFFLINE_EVENT),
                ("presence", PRESENCE_MACHINE_REMOVED_EVENT),
                ("owner", OWNER_SYNCED_EVENT),
                ("group.discovered", GROUP_DISCOVERED_EVENT),
            ]
            .into_iter()
            .map(|(hook, kind)| (hook.to_string(), kind.to_string()))
            .collect();
            let mut seen = BTreeSet::new();
            let done = tokio::time::timeout(Duration::from_secs(20), async {
                while seen != expected {
                    let post = posts.recv().await.expect("webhook post");
                    for item in post.items {
                        let got = (post.webhook.clone(), item.kind);
                        assert!(expected.contains(&got), "unexpected delivery: {got:?}");
                        seen.insert(got);
                    }
                }
            })
            .await;
            assert!(done.is_ok(), "delivered only {seen:?}");
            service.shutdown_and_wait().await;
            let _ = state.shutdown_notify.send(true);
        });
    }

    #[tokio::test]
    async fn a_machine_rebind_after_a_dial_is_announced_once() {
        let (state, _dir, _) = build_test_state(60, false).await;
        let peer = synthetic_peer(1);
        let machine = MachineId([0xAB; 32]);
        state
            .agent
            .insert_discovered_agent_for_testing(peer.clone())
            .await;
        let mut rx = state.agent.subscribe_discovery_events();
        for _ in 0..2 {
            state
                .agent
                .rebind_discovered_machine(&peer.agent_id, machine)
                .await;
        }
        match rx.try_recv() {
            Ok(DiscoveryCacheEvent::AgentUpserted(entry)) => {
                assert_eq!((entry.agent_id, entry.machine_id), (peer.agent_id, machine));
            }
            other => panic!("expected an upsert, got {other:?}"),
        }
        assert!(rx.try_recv().is_err(), "an unchanged rebind must be silent");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_subscriber_costs_the_pacer_one_drain_wait() {
        let (tx, _stalled) = broadcast::channel::<SseEvent>(EVENT_CHANNEL_CAPACITY);
        let mut pacer = EmitPacer::default();
        let started = tokio::time::Instant::now();
        for _ in 0..1_000 {
            let _ = tx.send(SseEvent {
                event_type: "filler".to_string(),
                data: serde_json::Value::Null,
            });
            pacer.pace(&tx).await;
        }
        let elapsed = started.elapsed();
        assert!(elapsed >= EMIT_DRAIN_CAP, "{elapsed:?}");
        // One drain wait, then a short yield for each of the ~55 full batches.
        assert!(elapsed < EMIT_DRAIN_CAP * 5, "{elapsed:?}");
    }

    #[test]
    fn a_stalled_events_subscriber_does_not_delay_presence_offline() {
        run_with_large_stack(async {
            const PEERS: u8 = 180;
            let (state, _dir, _) = build_test_state(60, false).await;
            for seed in 1..=PEERS {
                state
                    .agent
                    .insert_discovered_agent_for_testing(synthetic_peer(seed))
                    .await;
            }
            let revoked = synthetic_peer(1).agent_id;
            let stalled = state.broadcast_tx.subscribe();
            let mut live = state.broadcast_tx.subscribe();
            let (tx, rx) = broadcast::channel(1);
            for _ in 0..3 {
                let _ = tx.send(DiscoveryCacheEvent::AgentRemoved {
                    agent_id: revoked,
                    reason: "revoked",
                });
            }
            let started = std::time::Instant::now();
            let _bridge = tokio::spawn(run_presence_discovery_bridge(
                Arc::clone(&state),
                rx,
                HashMap::new(),
                HashMap::new(),
                state.shutdown_notify.subscribe(),
            ));
            // `next_event` fails if the live subscriber lags.
            let offline = next_event(&mut live, PRESENCE_OFFLINE_EVENT).await;
            let elapsed = started.elapsed();
            assert_eq!(offline.data["reason"], "revoked");
            assert!(
                stalled.len() > EVENT_CHANNEL_CAPACITY,
                "the client never read"
            );
            assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
            let _ = state.shutdown_notify.send(true);
        });
    }

    #[test]
    fn presence_events_reconnect_replays_the_online_snapshot() {
        run_with_large_stack(async {
            // The snapshot reads the cache only when a gossip runtime exists.
            let dir = tempfile::tempdir().expect("tempdir");
            let agent = loopback_agent(dir.path(), "presence-reconnect").await;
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
