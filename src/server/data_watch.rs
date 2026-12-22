//! `ShareCap::Data` invalidation push, granted-agent side: which grantees are
//! told that a store changed, and what each of them is still owed.
//!
//! A watch ends only when its grant is revoked or expires, its grantee is
//! blocked or revoked, or the grantee stops asking for it. A notice that
//! cannot be delivered is parked: later changes only raise its revision, and it
//! is sent when the grantee is next seen (request, capability advert, binding,
//! connection or presence). A notice that could not be decided (`Busy`) or
//! whose revision could not be reserved on disk stays queued for the next
//! flush of its store, one minimum interval later.
//! Watches are kept on disk, so a restarted daemon still knows whom to tell.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::{error::RecvError, Receiver};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use super::data_read::now_ms;
use super::state::AppState;
use crate::identity::{AgentId, MachineId};
use crate::network::NetworkEvent;
use crate::owner_trust::NonblockingEval;
use crate::presence::PresenceEvent;
use crate::share_grant::data_read::{store_id_ok, DataChangedKind, DataChangedNotice};
use crate::share_grant::{Grantee, ShareCap};

const MAX_DATA_WATCHED_STORES: usize = 256;
const MAX_DATA_WATCHERS_PER_STORE: usize = 64;
const MAX_GRANTS_PER_NOTICE_FANOUT: usize = 2;
/// Most (grant, store) pairs one granted agent notifies one grantee about.
pub(super) const MAX_NOTICES_PER_GRANTEE: usize =
    MAX_DATA_WATCHED_STORES * MAX_GRANTS_PER_NOTICE_FANOUT;
/// Watchers sent to at once on this daemon. An unreachable grantee holds its
/// slot until the send times out.
const MAX_NOTICE_SENDS: usize = 16;
/// Slots open to grantees that may be offline. The rest stay free for
/// reachable ones.
const MAX_UNREACHABLE_SENDS: usize = 12;
const GRANT_READ_BUDGET: Duration = Duration::from_secs(1);

const FILE_NAME: &str = "data-watches.json";
const FORMAT_VERSION: u32 = 1;
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// How far ahead of use revisions are reserved on disk. A restart continues
/// above the reservation, so revisions never repeat even if the clock went
/// back.
const REVISION_RESERVE: u64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    /// Nothing is owed.
    Current,
    /// Owed; the next flush sends it.
    Queued,
    /// Owed, but the grants or bindings do not allow it now. Decided again at
    /// the next change, or when the grantee is seen.
    Held,
    /// Owed; the grantee is unreachable. Waits until it is seen again.
    Parked,
}

#[derive(Debug)]
struct Watcher {
    machine: MachineId,
    /// Which registration this is. A decision made without the registry lock
    /// applies only while it is unchanged.
    registration: u64,
    revision: u64,
    delivery: Delivery,
    /// The last sign of the grantee says it can be reached.
    reachable: bool,
    /// Seen since the send in flight started, so its failure is not proof that
    /// the grantee is still unreachable.
    seen_in_flight: bool,
}

impl Watcher {
    /// The grantee was seen. Returns whether a waiting notice is now queued.
    fn seen(&mut self) -> bool {
        self.reachable = true;
        self.requeue_waiting()
    }

    fn requeue_waiting(&mut self) -> bool {
        self.seen_in_flight = true;
        let waiting = matches!(self.delivery, Delivery::Held | Delivery::Parked);
        if waiting {
            self.delivery = Delivery::Queued;
        }
        waiting
    }
}

#[derive(Debug)]
struct WatchedStore {
    group: String,
    store: String,
    watchers: HashMap<AgentId, Watcher>,
}

#[derive(Debug, PartialEq, Eq)]
enum Registered {
    Known,
    Added,
    Full,
}

type OutboxKey = (String, AgentId);

/// Watchers waiting for one of the [`MAX_NOTICE_SENDS`] slots, oldest first,
/// reachable ones before the rest. Each has at most one notice waiting (the
/// newest revision) and one in flight.
#[derive(Debug)]
struct Outbox {
    reachable: VecDeque<OutboxKey>,
    unreachable: VecDeque<OutboxKey>,
    /// Revisions waiting. A key is in one of the queues, or in flight.
    revisions: HashMap<OutboxKey, u64>,
    in_flight: HashSet<OutboxKey>,
    slots: Arc<Semaphore>,
    unreachable_slots: Arc<Semaphore>,
}

impl Default for Outbox {
    fn default() -> Self {
        Self {
            reachable: VecDeque::new(),
            unreachable: VecDeque::new(),
            revisions: HashMap::new(),
            in_flight: HashSet::new(),
            slots: Arc::new(Semaphore::new(MAX_NOTICE_SENDS)),
            unreachable_slots: Arc::new(Semaphore::new(MAX_UNREACHABLE_SENDS)),
        }
    }
}

struct NoticeSend {
    key: OutboxKey,
    revision: u64,
    slots: (OwnedSemaphorePermit, Option<OwnedSemaphorePermit>),
}

impl Outbox {
    fn enqueue(&mut self, key: OutboxKey, reachable: bool) {
        if reachable {
            self.reachable.push_back(key);
        } else {
            self.unreachable.push_back(key);
        }
    }

    fn push(&mut self, key: OutboxKey, revision: u64, reachable: bool) {
        let waiting = self.revisions.insert(key.clone(), revision).is_some();
        if self.in_flight.contains(&key) {
            return;
        }
        if !waiting {
            self.enqueue(key, reachable);
        } else if reachable {
            self.promote(&key);
        }
    }

    fn promote(&mut self, key: &OutboxKey) {
        if let Some(at) = self.unreachable.iter().position(|waiting| waiting == key) {
            if let Some(key) = self.unreachable.remove(at) {
                self.reachable.push_back(key);
            }
        }
    }

    /// The next notice to send, when a slot is free for it.
    fn start(&mut self) -> Option<NoticeSend> {
        let slot = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        let (key, unreachable_slot) = match self.reachable.pop_front() {
            Some(key) => (key, None),
            None => {
                let slot = Arc::clone(&self.unreachable_slots)
                    .try_acquire_owned()
                    .ok()?;
                (self.unreachable.pop_front()?, Some(slot))
            }
        };
        let revision = self.revisions.remove(&key)?;
        self.in_flight.insert(key.clone());
        Some(NoticeSend {
            key,
            revision,
            slots: (slot, unreachable_slot),
        })
    }

    fn finish(&mut self, key: OutboxKey, reachable: bool) {
        self.in_flight.remove(&key);
        if self.revisions.contains_key(&key) {
            self.enqueue(key, reachable);
        }
    }
}

/// Opted-in `ShareCap::Data` watchers, by store topic.
#[derive(Debug, Default)]
pub(super) struct DataWatchRegistry {
    path: Option<PathBuf>,
    write_gate: Arc<tokio::sync::Mutex<()>>,
    restored: bool,
    last_revision: u64,
    reserved_revision: u64,
    last_registration: u64,
    /// The last write failed, so the file does not have every watch.
    unsaved: bool,
    outbox: Outbox,
    stores: HashMap<String, WatchedStore>,
    /// Topics with a notice queued outside a flush. `retry_wake` tells the
    /// forwarder.
    retry: HashSet<String>,
    retry_wake: Arc<Notify>,
}

#[derive(Debug, Serialize, Deserialize)]
struct WatchFile {
    version: u32,
    revision_floor: u64,
    watches: Vec<WatchEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct WatchEntry {
    group: String,
    store: String,
    agent_id: String,
    machine_id: String,
}

fn id_bytes(hex_id: &str) -> Option<[u8; 32]> {
    hex::decode(hex_id).ok()?.try_into().ok()
}

impl DataWatchRegistry {
    /// The registry kept in `data_dir`. An unreadable file is ignored:
    /// grantees register again on their next read.
    pub(super) async fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(FILE_NAME);
        let mut registry = Self {
            path: Some(path.clone()),
            ..Self::default()
        };
        match tokio::fs::metadata(&path).await {
            Ok(meta) if meta.len() > MAX_FILE_BYTES => {
                tracing::warn!(path = %path.display(), "data watch file is too large; ignored");
                return registry;
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return registry,
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "data watch file is unreadable");
                return registry;
            }
        }
        let file = match tokio::fs::read(&path).await {
            Ok(bytes) => serde_json::from_slice::<WatchFile>(&bytes)
                .ok()
                .filter(|file| file.version == FORMAT_VERSION),
            Err(_) => None,
        };
        let Some(file) = file else {
            tracing::warn!(path = %path.display(), "data watch file is not usable; ignored");
            return registry;
        };
        registry.last_revision = file.revision_floor;
        registry.reserved_revision = file.revision_floor;
        for entry in file.watches {
            if !store_id_ok(&entry.group) || !store_id_ok(&entry.store) {
                continue;
            }
            if let (Some(agent), Some(machine)) =
                (id_bytes(&entry.agent_id), id_bytes(&entry.machine_id))
            {
                registry.register(
                    &entry.group,
                    &entry.store,
                    AgentId(agent),
                    MachineId(machine),
                );
            }
        }
        for entry in registry.stores.values_mut() {
            for watcher in entry.watchers.values_mut() {
                watcher.reachable = false;
            }
        }
        registry.restored = !registry.stores.is_empty();
        registry
    }

    fn register(
        &mut self,
        group: &str,
        store: &str,
        agent: AgentId,
        machine: MachineId,
    ) -> Registered {
        let (_, topic) = crate::kv::encrypted::group_store_identity(group, store);
        if !self.stores.contains_key(&topic) && self.stores.len() >= MAX_DATA_WATCHED_STORES {
            return Registered::Full;
        }
        self.last_registration += 1;
        let registration = self.last_registration;
        let entry = self
            .stores
            .entry(topic.clone())
            .or_insert_with(|| WatchedStore {
                group: group.to_string(),
                store: store.to_string(),
                watchers: HashMap::new(),
            });
        if let Some(watcher) = entry.watchers.get_mut(&agent) {
            watcher.registration = registration;
            let moved = std::mem::replace(&mut watcher.machine, machine) != machine;
            let owed = watcher.seen();
            self.outbox.promote(&(topic.clone(), agent));
            if owed {
                self.request_retry(&topic);
            }
            return if moved {
                Registered::Added
            } else {
                Registered::Known
            };
        }
        if entry.watchers.len() >= MAX_DATA_WATCHERS_PER_STORE {
            return Registered::Full;
        }
        entry.watchers.insert(
            agent,
            Watcher {
                machine,
                registration,
                revision: 0,
                delivery: Delivery::Current,
                reachable: true,
                seen_in_flight: false,
            },
        );
        Registered::Added
    }

    fn request_retry(&mut self, topic: &str) {
        self.retry.insert(topic.to_string());
        self.retry_wake.notify_one();
    }

    fn watcher(&mut self, (topic, agent): &OutboxKey) -> Option<&mut Watcher> {
        self.stores.get_mut(topic)?.watchers.get_mut(agent)
    }

    fn watch_ref(&self, (topic, agent): &OutboxKey) -> Option<WatchRef> {
        let entry = self.stores.get(topic)?;
        let watcher = entry.watchers.get(agent)?;
        Some(WatchRef::new(topic, entry, *agent, watcher))
    }

    /// Decide the notice of `key` again at the next flush of its store.
    fn requeue(&mut self, key: &OutboxKey, revision: u64) {
        let Some(watcher) = self.watcher(key) else {
            return;
        };
        // A later change already queued or sent a newer notice.
        if watcher.revision == revision && watcher.delivery == Delivery::Current {
            watcher.delivery = Delivery::Queued;
            self.request_retry(&key.0);
        }
    }

    /// Whether the next revision can be sent without a disk write.
    fn has_reserve(&self) -> bool {
        self.reserved_revision > self.last_revision.max(now_ms())
    }

    fn remove(&mut self, topic: &str, agent: &AgentId) -> bool {
        let Some(entry) = self.stores.get_mut(topic) else {
            return false;
        };
        let removed = entry.watchers.remove(agent).is_some();
        if entry.watchers.is_empty() {
            self.stores.remove(topic);
        }
        removed
    }

    /// The watcher `watch` was taken from, unless it registered again since.
    fn current(&mut self, watch: &WatchRef) -> Option<&mut Watcher> {
        self.stores
            .get_mut(&watch.topic)?
            .watchers
            .get_mut(&watch.agent)
            .filter(|watcher| watcher.registration == watch.registration)
    }

    pub(super) fn is_topic_watched(&self, topic: &str) -> bool {
        self.stores.contains_key(topic)
    }

    pub(super) fn watched_topics(&self) -> Vec<String> {
        self.stores.keys().cloned().collect()
    }

    /// Whether watches were read from disk and their grantees not yet told.
    /// True once.
    pub(super) fn take_restored(&mut self) -> bool {
        std::mem::take(&mut self.restored)
    }

    fn queue_change(&mut self, topic: &str) {
        let Some(entry) = self.stores.get_mut(topic) else {
            return;
        };
        self.last_revision = self.last_revision.saturating_add(1).max(now_ms());
        for watcher in entry.watchers.values_mut() {
            watcher.revision = self.last_revision;
            if watcher.delivery != Delivery::Parked {
                watcher.delivery = Delivery::Queued;
            }
        }
    }

    fn watch_file(&self, revision_floor: u64) -> WatchFile {
        WatchFile {
            version: FORMAT_VERSION,
            revision_floor,
            watches: self
                .stores
                .values()
                .flat_map(|entry| {
                    entry.watchers.iter().map(|(agent, watcher)| WatchEntry {
                        group: entry.group.clone(),
                        store: entry.store.clone(),
                        agent_id: hex::encode(agent.as_bytes()),
                        machine_id: hex::encode(watcher.machine.as_bytes()),
                    })
                })
                .collect(),
        }
    }
}

fn registry(state: &AppState) -> MutexGuard<'_, DataWatchRegistry> {
    state
        .data_watch_registry
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Write the current watches. The gate orders writers, and each writes the
/// registry as it is when its turn comes. Returns whether the file is up to
/// date; after a failure the next flush writes it again.
async fn persist(state: &AppState) -> bool {
    let (path, gate) = {
        let registry = registry(state);
        let Some(path) = registry.path.clone() else {
            return true;
        };
        (path, Arc::clone(&registry.write_gate))
    };
    let _turn = gate.lock().await;
    let (floor, file) = {
        let registry = registry(state);
        let floor = registry
            .last_revision
            .max(now_ms())
            .saturating_add(REVISION_RESERVE);
        (floor, registry.watch_file(floor))
    };
    let written = match serde_json::to_vec(&file) {
        Ok(bytes) => crate::storage::write_private_bytes_durable(&path, bytes)
            .await
            .map_err(|error| error.to_string()),
        Err(error) => Err(error.to_string()),
    };
    let mut registry = registry(state);
    registry.unsaved = written.is_err();
    match written {
        Ok(()) => {
            registry.reserved_revision = floor;
            true
        }
        Err(error) => {
            tracing::error!(path = %path.display(), %error, "data watches were not saved");
            false
        }
    }
}

/// Apply the `watch` field of an admitted request. `Some(true)` when the
/// grantee is watching, `Some(false)` when this daemon has no room for it or
/// cannot save what its first notice needs, `None` when it did not ask. A request without `watch` ends the sender's
/// watch: it comes from a daemon that cannot read notices.
pub(super) async fn apply_watch_request(
    state: &AppState,
    group: &str,
    store: &str,
    agent: AgentId,
    machine: MachineId,
    watch: Option<bool>,
) -> Option<bool> {
    if watch != Some(true) {
        let (_, topic) = crate::kv::encrypted::group_store_identity(group, store);
        let removed = registry(state).remove(&topic, &agent);
        if removed {
            persist(state).await;
        }
        return None;
    }
    let mut outcome = registry(state).register(group, store, agent, machine);
    if outcome == Registered::Full {
        prune_ended(state).await;
        outcome = registry(state).register(group, store, agent, machine);
    }
    if outcome == Registered::Full {
        return Some(false);
    }
    let write = outcome == Registered::Added || registry(state).unsaved;
    let saved = !write || persist(state).await;
    Some(saved || registry(state).has_reserve())
}

/// What the held grants say about a watcher, without its live binding.
enum Standing {
    /// An active grant names this agent for the store.
    Covered(Vec<[u8; 32]>),
    /// Cannot be decided now, or the agent is now bound to another machine
    /// than the one that asked.
    Unknown,
    /// No active grant can cover it, or it is blocked or revoked.
    Ended,
}

#[derive(Debug, Clone)]
struct WatchRef {
    topic: String,
    group: String,
    store: String,
    agent: AgentId,
    machine: MachineId,
    registration: u64,
}

impl WatchRef {
    fn new(topic: &str, entry: &WatchedStore, agent: AgentId, watcher: &Watcher) -> Self {
        Self {
            topic: topic.to_string(),
            group: entry.group.clone(),
            store: entry.store.clone(),
            agent,
            machine: watcher.machine,
            registration: watcher.registration,
        }
    }
}

async fn standings(state: &AppState, watches: &[WatchRef]) -> Vec<Standing> {
    let unknown = || watches.iter().map(|_| Standing::Unknown).collect();
    let now_unix = state.agent.owner_trust().now_unix_secs();
    let Some(grants) = state.agent.share_grant_store() else {
        return unknown();
    };
    if now_unix == 0 || grants.load_error().is_some() || grants.poisoned_reason().is_some() {
        return unknown();
    }
    let Ok(candidates) = grants
        .candidates_for_agent_before(
            grants.local_agent(),
            now_unix,
            tokio::time::Instant::now() + GRANT_READ_BUDGET,
        )
        .await
    else {
        return unknown();
    };
    let barred: Vec<bool> = {
        let contacts = state.agent.contacts().read().await;
        let trust = crate::trust::TrustEvaluator::new(&contacts);
        watches
            .iter()
            .map(|watch| {
                contacts.is_revoked(&watch.agent)
                    || matches!(
                        trust.evaluate(&crate::trust::TrustContext {
                            agent_id: &watch.agent,
                            machine_id: &watch.machine,
                        }),
                        crate::trust::TrustDecision::RejectBlocked
                            | crate::trust::TrustDecision::RejectMachineMismatch
                    )
            })
            .collect()
    };
    let bindings = state.agent.authenticated_machine_bindings();
    let mut rebound = Vec::with_capacity(watches.len());
    for watch in watches {
        rebound.push(
            crate::dm_inbox::authenticated_machine_binding(&bindings, &watch.agent)
                .await
                .is_some_and(|bound| bound != watch.machine),
        );
    }
    let revocations = state.agent.revocation_set();
    let revoked = revocations.read().await;
    if revoked.revocation_resync_required() {
        return unknown();
    }
    if revoked.is_agent_revoked(&grants.local_agent()) {
        return watches.iter().map(|_| Standing::Ended).collect();
    }
    watches
        .iter()
        .zip(barred)
        .zip(rebound)
        .map(|((watch, barred), rebound)| {
            if barred
                || revoked.is_agent_revoked(&watch.agent)
                || revoked.is_machine_revoked(&watch.machine)
                || revoked.is_binding_revoked(&watch.agent, &watch.machine)
            {
                return Standing::Ended;
            }
            let mut ids = Vec::new();
            let mut user_grant = false;
            for grant in &candidates {
                let covers = grant.caps.iter().any(|cap| {
                    matches!(cap, ShareCap::Data { group, store, .. }
                        if *group == watch.group && *store == watch.store)
                });
                if !covers || revoked.is_share_grant_revoked(&grant.grant_id, &grant.owner) {
                    continue;
                }
                match grant.grantee {
                    Grantee::Agent(agent) if agent == watch.agent => ids.push(grant.grant_id),
                    Grantee::Agent(_) => {}
                    Grantee::User(_) => user_grant = true,
                }
            }
            if ids.is_empty() && !user_grant {
                Standing::Ended
            } else if ids.is_empty() || rebound {
                Standing::Unknown
            } else {
                ids.sort_unstable();
                Standing::Covered(ids)
            }
        })
        .collect()
}

async fn prune_ended(state: &AppState) {
    let watches: Vec<WatchRef> = registry(state)
        .stores
        .iter()
        .flat_map(|(topic, entry)| {
            entry
                .watchers
                .iter()
                .map(|(agent, watcher)| WatchRef::new(topic, entry, *agent, watcher))
        })
        .collect();
    let standings = standings(state, &watches).await;
    let mut removed = false;
    {
        let mut registry = registry(state);
        for (watch, standing) in watches.iter().zip(standings) {
            if matches!(standing, Standing::Ended) && registry.current(watch).is_some() {
                removed |= registry.remove(&watch.topic, &watch.agent);
            }
        }
    }
    if removed {
        persist(state).await;
    }
}

/// The store on `topic` changed: tell every watcher. Returns whether a
/// watcher could not be evaluated yet and [`deliver_queued`] must run again.
pub(super) async fn flush_store_change(state: &Arc<AppState>, topic: &str) -> bool {
    registry(state).queue_change(topic);
    deliver_queued(state, topic).await
}

/// Send each queued notice on `topic`. Returns whether a watcher stayed
/// queued: its grant evaluation was `Busy`, it registered again meanwhile, or
/// the revision reservation could not be saved.
pub(super) async fn deliver_queued(state: &Arc<AppState>, topic: &str) -> bool {
    let (queued, over_reserve, unsaved) = {
        let registry = registry(state);
        let Some(entry) = registry.stores.get(topic) else {
            return false;
        };
        let queued: Vec<(WatchRef, u64)> = entry
            .watchers
            .iter()
            .filter(|(_, watcher)| watcher.delivery == Delivery::Queued)
            .map(|(agent, watcher)| {
                (
                    WatchRef::new(topic, entry, *agent, watcher),
                    watcher.revision,
                )
            })
            .collect();
        (
            queued,
            registry.last_revision > registry.reserved_revision,
            registry.unsaved,
        )
    };
    if queued.is_empty() {
        return false;
    }
    // Grantees ignore a revision that is not new, and one above the saved
    // reservation could be used again after a restart.
    if over_reserve || unsaved {
        let saved = persist(state).await;
        if over_reserve && !saved {
            return true;
        }
    }

    let mut decided: Vec<(WatchRef, u64, Standing)> = Vec::new();
    let mut undecided = Vec::new();
    let mut undecided_revisions = Vec::new();
    for (watch, revision) in queued {
        match evaluate(state, &watch).await {
            NonblockingEval::Busy => {}
            NonblockingEval::Done(ids) if !ids.is_empty() => {
                decided.push((watch, revision, Standing::Covered(ids)));
            }
            NonblockingEval::Done(_) => {
                undecided.push(watch);
                undecided_revisions.push(revision);
            }
        }
    }
    if !undecided.is_empty() {
        let standings = standings(state, &undecided).await;
        decided.extend(
            undecided
                .into_iter()
                .zip(undecided_revisions)
                .zip(standings)
                .map(|((watch, revision), standing)| (watch, revision, standing)),
        );
    }
    let (ended, still_queued) = settle(state, topic, decided);
    if ended {
        persist(state).await;
    }
    send_owed(state);
    still_queued
}

/// Apply what was decided without the lock to the watchers that are unchanged
/// since. Returns whether a watch ended, and whether a watcher is still queued.
fn settle(state: &AppState, topic: &str, decided: Vec<(WatchRef, u64, Standing)>) -> (bool, bool) {
    let mut registry = registry(state);
    let mut ended = false;
    for (watch, revision, standing) in decided {
        let Some(watcher) = registry
            .current(&watch)
            .filter(|watcher| watcher.revision == revision && watcher.delivery == Delivery::Queued)
        else {
            continue;
        };
        match standing {
            Standing::Covered(_) => {
                watcher.delivery = Delivery::Current;
                let reachable = watcher.reachable;
                registry
                    .outbox
                    .push((watch.topic, watch.agent), revision, reachable);
            }
            Standing::Unknown => watcher.delivery = Delivery::Held,
            Standing::Ended => ended |= registry.remove(topic, &watch.agent),
        }
    }
    let still_queued = registry.stores.get(topic).is_some_and(|entry| {
        entry
            .watchers
            .values()
            .any(|watcher| watcher.delivery == Delivery::Queued)
    });
    (ended, still_queued)
}

async fn evaluate(state: &AppState, watch: &WatchRef) -> NonblockingEval<Vec<[u8; 32]>> {
    #[cfg(test)]
    if super::data_read::test_seam::is_busy(state, &watch.agent) {
        return NonblockingEval::Busy;
    }
    match state
        .agent
        .share_grant_access_nonblocking(&watch.agent, &watch.machine)
        .await
    {
        NonblockingEval::Busy => NonblockingEval::Busy,
        NonblockingEval::Done(eval) => NonblockingEval::Done(
            eval.data_grant_ids
                .get(&(watch.group.clone(), watch.store.clone()))
                .map(|ids| ids.iter().copied().collect())
                .unwrap_or_default(),
        ),
    }
}

/// Everything known about one watcher now: the grant evaluator first, because
/// only it can match a grant to a user, then [`standings`].
async fn decide(state: &AppState, watch: &WatchRef) -> NonblockingEval<Standing> {
    match evaluate(state, watch).await {
        NonblockingEval::Busy => NonblockingEval::Busy,
        NonblockingEval::Done(ids) if !ids.is_empty() => {
            NonblockingEval::Done(Standing::Covered(ids))
        }
        NonblockingEval::Done(_) => NonblockingEval::Done(
            standings(state, std::slice::from_ref(watch))
                .await
                .pop()
                .unwrap_or(Standing::Unknown),
        ),
    }
}

/// Start a task for each notice in the outbox that has a free slot.
fn send_owed(state: &Arc<AppState>) {
    loop {
        let next = registry(state).outbox.start();
        let Some(NoticeSend {
            key,
            revision,
            slots,
        }) = next
        else {
            return;
        };
        let task_state = Arc::clone(state);
        let admitted = state.spawn_detached(async move {
            send_notices(&task_state, &key, revision).await;
            drop(slots);
            {
                let mut registry = registry(&task_state);
                let reachable = registry.watcher(&key).is_some_and(|w| w.reachable);
                registry.outbox.finish(key, reachable);
            }
            send_owed(&task_state);
        });
        if !admitted {
            return;
        }
    }
}

/// Send the notice of `key`. It may have waited for a slot, so everything is
/// decided again, for the registration that holds now.
async fn send_notices(state: &AppState, key: &OutboxKey, revision: u64) {
    #[cfg(test)]
    super::data_read::test_seam::wait_hold(state).await;
    let watch = {
        let mut registry = registry(state);
        let Some(watcher) = registry
            .watcher(key)
            .filter(|watcher| watcher.revision == revision)
        else {
            return;
        };
        watcher.seen_in_flight = false;
        registry.watch_ref(key)
    };
    let Some(watch) = watch else { return };
    let decision = decide(state, &watch).await;
    let grant_ids = {
        let mut registry = registry(state);
        let Some(watcher) = registry
            .current(&watch)
            .filter(|watcher| watcher.revision == revision)
        else {
            registry.requeue(key, revision);
            return;
        };
        match decision {
            NonblockingEval::Done(Standing::Covered(ids)) => Some(ids),
            NonblockingEval::Done(Standing::Unknown) => {
                watcher.delivery = Delivery::Held;
                return;
            }
            NonblockingEval::Done(Standing::Ended) => {
                registry.remove(&watch.topic, &watch.agent);
                None
            }
            NonblockingEval::Busy => {
                registry.requeue(key, revision);
                return;
            }
        }
    };
    let Some(grant_ids) = grant_ids else {
        persist(state).await;
        return;
    };
    let mut delivered = true;
    for grant_id in grant_ids.into_iter().take(MAX_GRANTS_PER_NOTICE_FANOUT) {
        let notice = DataChangedNotice {
            kind: DataChangedKind::DataChanged,
            grant_id: hex::encode(grant_id),
            group_id: watch.group.clone(),
            store_id: watch.store.clone(),
            revision,
        };
        if let Some(payload) = notice.encode() {
            delivered = super::data_read::send_frame(state, watch.agent, payload).await;
            if !delivered {
                break;
            }
        }
    }
    let mut registry = registry(state);
    let Some(watcher) = registry.watcher(key) else {
        return;
    };
    if delivered {
        watcher.reachable = true;
    } else if watcher.seen_in_flight {
        registry.requeue(key, revision);
    } else {
        // Later changes too: they would only wait for the same grantee.
        watcher.reachable = false;
        watcher.delivery = Delivery::Parked;
        registry.outbox.revisions.remove(key);
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum GranteeId {
    Agent(AgentId),
    Machine(MachineId),
}

#[derive(Debug, Clone, Copy)]
pub(super) enum GranteeSignal {
    /// The grantee may be reachable again.
    Seen(GranteeId),
    /// The grantee went offline.
    Lost(GranteeId),
    /// Signals were lost: any grantee may be back.
    Missed,
    /// A notice was queued outside a flush.
    Retry,
}

/// Apply `signal` to the watchers. Returns the topics that now need
/// [`deliver_queued`].
pub(super) fn apply_signal(state: &AppState, signal: GranteeSignal) -> HashSet<String> {
    let mut guard = registry(state);
    let registry = &mut *guard;
    let mut topics = std::mem::take(&mut registry.retry);
    let who = match signal {
        GranteeSignal::Retry => return topics,
        GranteeSignal::Missed => None,
        GranteeSignal::Seen(who) | GranteeSignal::Lost(who) => Some(who),
    };
    for (topic, entry) in &mut registry.stores {
        for (agent, watcher) in &mut entry.watchers {
            let matches = match who {
                Some(GranteeId::Agent(id)) => id == *agent,
                Some(GranteeId::Machine(id)) => id == watcher.machine,
                None => true,
            };
            if !matches {
                continue;
            }
            let queued = match signal {
                GranteeSignal::Lost(_) => {
                    watcher.reachable = false;
                    false
                }
                GranteeSignal::Seen(_) => {
                    registry.outbox.promote(&(topic.clone(), *agent));
                    watcher.seen()
                }
                GranteeSignal::Missed | GranteeSignal::Retry => watcher.requeue_waiting(),
            };
            if queued {
                topics.insert(topic.clone());
            }
        }
    }
    topics
}

/// The signals that say whether a grantee is reachable, merged.
pub(super) struct GranteeSignals {
    adverts: Option<Receiver<AgentId>>,
    bindings: Option<Receiver<(AgentId, MachineId)>>,
    peers: Option<Receiver<NetworkEvent>>,
    presence: Option<Receiver<PresenceEvent>>,
    retry: Arc<Notify>,
}

/// The next event, `None` when some were lost. Never returns once the
/// channel is closed or was never there.
async fn next_event<T: Clone>(rx: &mut Option<Receiver<T>>) -> Option<T> {
    if let Some(open) = rx {
        match open.recv().await {
            Ok(event) => return Some(event),
            Err(RecvError::Lagged(_)) => return None,
            Err(RecvError::Closed) => *rx = None,
        }
    }
    std::future::pending().await
}

impl GranteeSignals {
    pub(super) async fn subscribe(state: &AppState) -> Self {
        Self {
            adverts: Some(state.agent.capability_store().subscribe_durable_adverts()),
            bindings: Some(state.agent.subscribe_authenticated_bindings()),
            peers: state.agent.network().map(|network| network.subscribe()),
            presence: state.agent.subscribe_presence().await.ok(),
            retry: Arc::clone(&registry(state).retry_wake),
        }
    }

    pub(super) async fn next(&mut self) -> GranteeSignal {
        use GranteeSignal::{Lost, Missed, Seen};
        loop {
            tokio::select! {
                () = self.retry.notified() => return GranteeSignal::Retry,
                advert = next_event(&mut self.adverts) => {
                    return advert.map_or(Missed, |agent| Seen(GranteeId::Agent(agent)));
                }
                binding = next_event(&mut self.bindings) => {
                    return binding.map_or(Missed, |(agent, _)| Seen(GranteeId::Agent(agent)));
                }
                peer = next_event(&mut self.peers) => match peer {
                    Some(NetworkEvent::PeerConnected { peer_id, .. }) => {
                        return Seen(GranteeId::Machine(MachineId(peer_id)));
                    }
                    Some(NetworkEvent::PeerDisconnected { peer_id, .. }) => {
                        return Lost(GranteeId::Machine(MachineId(peer_id)));
                    }
                    Some(_) => {}
                    None => return Missed,
                },
                presence = next_event(&mut self.presence) => {
                    return match presence {
                        Some(PresenceEvent::AgentOnline { agent_id, .. }) => {
                            Seen(GranteeId::Agent(agent_id))
                        }
                        Some(PresenceEvent::AgentOffline { agent_id, .. }) => {
                            Lost(GranteeId::Agent(agent_id))
                        }
                        None => Missed,
                    };
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "data_watch_tests.rs"]
mod tests;
