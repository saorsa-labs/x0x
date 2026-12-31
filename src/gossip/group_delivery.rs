//! Roster-only delivery of group store topics (#2872).
//!
//! `GroupDeliveryPolicy` holds one table keyed by [`TopicId`]. In `roster`
//! mode saorsa-gossip's per-topic peer filter and the Leaf Filter paths read it
//! to decide who may exchange a topic. Lookups never await and never call back
//! into saorsa-gossip, because the filter runs under its topic lock.

use crate::identity::AgentId;
use saorsa_gossip_types::{PeerId, TopicId};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Topics that peers named in frames, as opposed to topics this node opened.
const OBSERVED_TOPIC_CAP: usize = 4_096;

tokio::task_local! {
    /// The topic and sender of the frame in [`GroupDeliveryPolicy::as_foreign`].
    static FOREIGN_FRAME: (TopicId, PeerId);
}

/// Who may receive the store topics of a non-public group.
///
/// TOML: `[gossip] group_delivery`. Read at start only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupDelivery {
    /// Any connected peer. No accounting.
    Open,
    /// Any connected peer. Counts what [`Self::Roster`] would refuse.
    #[default]
    Observe,
    /// Verified machines of active group members only.
    Roster,
}

impl GroupDelivery {
    /// The TOML / diagnostics spelling of this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Observe => "observe",
            Self::Roster => "roster",
        }
    }

    /// Parse the TOML spelling. `None` for a value this build does not know.
    #[must_use]
    pub fn from_config_value(value: &str) -> Option<Self> {
        [Self::Open, Self::Observe, Self::Roster]
            .into_iter()
            .find(|mode| mode.as_str() == value)
    }

    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Open,
            2 => Self::Roster,
            _ => Self::Observe,
        }
    }
}

/// An unknown string falls back to the default, so a downgrade from a release
/// with a further mode still starts. The daemon's config check reports it.
impl<'de> Deserialize<'de> for GroupDelivery {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(Self::from_config_value(&value).unwrap_or_default())
    }
}

/// One committed group roster and whether its store topics are restricted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupGossipRoster {
    /// Stable group id, as it appears in `x0x/group/<gid>/kv/<store>`.
    pub stable_group_id: String,
    /// The group's metadata topic name.
    pub metadata_topic: String,
    pub active_agents: Vec<AgentId>,
    /// Whether store topics may reach roster machines only.
    pub restricted: bool,
}

/// `GET /diagnostics/gossip` → `group_delivery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[non_exhaustive]
pub struct GroupDeliveryStats {
    pub mode: GroupDelivery,
    /// Known store topics of restricted groups.
    pub restricted_topics: u64,
    /// Known store topics whose group is not on the roster feed.
    pub pending_topics: u64,
    /// Inbound frames and control operations refused from other peers.
    pub refused_inbound: u64,
    /// Outbound sends to other peers blocked, when planned or just before the
    /// transport.
    pub blocked_outbound: u64,
    /// PRUNEs sent to peers whose EAGER frame was refused.
    pub prunes_sent: u64,
    /// `observe` only: ordinary frames that `roster` would refuse.
    pub would_refuse_frames: u64,
    /// Topic ids left out of the last Leaf Filter subscription plan.
    pub leaf_ids_withheld: u64,
    /// Leaf Filter pushes and wire v4 items refused from non-members.
    pub leaf_push_refused: u64,
    /// LightPush requests refused from non-members.
    pub lightpush_refused: u64,
    /// Distinct members of restricted groups with no verified machine.
    pub members_without_binding: u64,
}

/// `GET /diagnostics/state-sync` → `stores.<topic>.delivery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct GroupStoreDelivery {
    /// `open`, `restricted` or `pending`.
    pub state: &'static str,
    /// `direct`, `no_path` or `not_applicable`.
    pub path: &'static str,
    /// Active members other than this agent.
    pub roster_members: u32,
    /// Connected peers that the roster admits.
    pub admitted_connected: u32,
    /// Members with no verified machine.
    pub without_binding: u32,
}

impl GroupStoreDelivery {
    const OPEN: Self = Self {
        state: "open",
        path: "not_applicable",
        roster_members: 0,
        admitted_connected: 0,
        without_binding: 0,
    };
}

/// The group id in `x0x/group/<gid>/kv/<store>`, with or without `/state-sync`.
pub(crate) fn store_topic_group_id(name: &str) -> Option<&str> {
    let (id, store) = name.strip_prefix("x0x/group/")?.split_once("/kv/")?;
    (!id.is_empty() && !store.is_empty()).then_some(id)
}

fn frame_group_id(name: &[u8]) -> Option<&str> {
    std::str::from_utf8(name)
        .ok()
        .and_then(store_topic_group_id)
}

fn foreign_frame() -> Option<(TopicId, PeerId)> {
    FOREIGN_FRAME.try_with(|frame| *frame).ok()
}

/// The resolved roster of one group.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GroupAdmission {
    pub(crate) restricted: bool,
    pub(crate) agents: HashSet<AgentId>,
    pub(crate) machines: HashSet<PeerId>,
    pub(crate) without_binding: HashSet<AgentId>,
}

struct TopicEntry {
    group_id: String,
    opened: bool,
    /// Looked up since the last sweep. saorsa-gossip looks a topic up before it
    /// creates state for it, so an unused entry has no state on the way.
    used: AtomicBool,
}

impl TopicEntry {
    fn new(group_id: &str, opened: bool) -> Self {
        Self {
            group_id: group_id.to_string(),
            opened,
            used: AtomicBool::new(true),
        }
    }
}

#[derive(Default)]
struct Table {
    topics: HashMap<TopicId, TopicEntry>,
    observed: usize,
    groups: HashMap<String, GroupAdmission>,
}

enum Rule<'a> {
    Open,
    Pending,
    Restricted(&'a GroupAdmission),
}

impl Table {
    fn rule(&self, topic: &TopicId) -> Rule<'_> {
        match self.topics.get(topic) {
            None => Rule::Open,
            Some(entry) => self.group_rule(&entry.group_id),
        }
    }

    fn group_rule(&self, group_id: &str) -> Rule<'_> {
        match self.groups.get(group_id) {
            None => Rule::Pending,
            Some(group) if group.restricted => Rule::Restricted(group),
            Some(_) => Rule::Open,
        }
    }

    fn restricted(&self, group_id: &str) -> Option<&GroupAdmission> {
        self.groups.get(group_id).filter(|group| group.restricted)
    }

    /// Whether the table holds `topic`. Keeps the entry through the next sweep.
    fn touch(&self, topic: &TopicId) -> bool {
        let entry = self.topics.get(topic);
        if let Some(entry) = entry {
            entry.used.store(true, Ordering::Relaxed);
        }
        entry.is_some()
    }

    fn admits(&self, topic: &TopicId, peer: &PeerId) -> bool {
        self.touch(topic);
        match self.rule(topic) {
            Rule::Open => true,
            Rule::Pending => false,
            Rule::Restricted(group) => group.machines.contains(peer),
        }
    }

    fn admits_agent(&self, topic: &TopicId, agent: &AgentId) -> bool {
        self.touch(topic);
        match self.rule(topic) {
            Rule::Open => true,
            Rule::Pending => false,
            Rule::Restricted(group) => group.agents.contains(agent),
        }
    }
}

/// What naming a topic did to the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Classified {
    Unchanged,
    /// The topic is restricted or pending from now on. Peers that joined it
    /// earlier must be evicted.
    NewlyLimited,
    /// `roster` mode only: a restricted topic that did not fit in the table.
    TableFull,
}

type ReapplyHook = Box<dyn Fn(TopicId) + Send + Sync>;

#[derive(Default)]
pub(crate) struct GroupDeliveryPolicy {
    mode: AtomicU8,
    table: RwLock<Table>,
    reapply: OnceLock<ReapplyHook>,
    would_refuse_frames: AtomicU64,
    leaf_ids_withheld: AtomicU64,
    leaf_push_refused: AtomicU64,
    lightpush_refused: AtomicU64,
}

impl GroupDeliveryPolicy {
    pub(crate) fn new(mode: GroupDelivery) -> Arc<Self> {
        let policy = Self::default();
        policy.set_mode(mode);
        Arc::new(policy)
    }

    pub(crate) fn set_mode(&self, mode: GroupDelivery) {
        self.mode.store(mode as u8, Ordering::Release);
        if !self.tracks() {
            *self.write() = Table::default();
        }
    }

    pub(crate) fn mode(&self) -> GroupDelivery {
        GroupDelivery::from_u8(self.mode.load(Ordering::Acquire))
    }

    pub(crate) fn tracks(&self) -> bool {
        self.mode() != GroupDelivery::Open
    }

    pub(crate) fn enforces(&self) -> bool {
        self.mode() == GroupDelivery::Roster
    }

    /// `hook` evicts refused peers from a topic. It runs under saorsa-gossip's
    /// topic lock, so it must hand the work to another task.
    pub(crate) fn set_reapply_hook(&self, hook: impl Fn(TopicId) + Send + Sync + 'static) {
        let _ = self.reapply.set(Box::new(hook));
    }

    fn read(&self) -> RwLockReadGuard<'_, Table> {
        self.table.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Table> {
        self.table.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// A local subscribe or publish on `name`. The entry stays for the life of
    /// the process, so leaving a group never opens its topics again.
    pub(crate) fn note_opened(&self, name: &str, topic: TopicId) -> Classified {
        let Some(group_id) = store_topic_group_id(name) else {
            return Classified::Unchanged;
        };
        if !self.tracks() || self.read().topics.get(&topic).is_some_and(|e| e.opened) {
            return Classified::Unchanged;
        }
        let mut table = self.write();
        let known = table.topics.insert(topic, TopicEntry::new(group_id, true));
        if known.as_ref().is_some_and(|entry| !entry.opened) {
            table.observed -= 1;
        }
        if known.is_none() && !matches!(table.group_rule(group_id), Rule::Open) {
            Classified::NewlyLimited
        } else {
            Classified::Unchanged
        }
    }

    /// A peer named `name` in a frame for `topic`. Only a group that the
    /// roster feed marks restricted gets an entry: a relay outside the group
    /// must keep treating the topic as any other.
    pub(crate) fn note_observed(&self, name: &[u8], topic: TopicId) -> Classified {
        if !self.tracks() {
            return Classified::Unchanged;
        }
        let Some(group_id) = frame_group_id(name) else {
            return Classified::Unchanged;
        };
        {
            let table = self.read();
            if table.touch(&topic) || table.restricted(group_id).is_none() {
                return Classified::Unchanged;
            }
        }
        if TopicId::from_entity(name) != topic {
            return Classified::Unchanged;
        }
        self.record_observed(group_id, topic)
    }

    /// Checks the group again: the roster feed may have changed since the
    /// caller's read lock.
    fn record_observed(&self, group_id: &str, topic: TopicId) -> Classified {
        let mut table = self.write();
        if table.touch(&topic) || table.restricted(group_id).is_none() {
            return Classified::Unchanged;
        }
        if table.observed >= OBSERVED_TOPIC_CAP {
            return if self.enforces() {
                Classified::TableFull
            } else {
                Classified::Unchanged
            };
        }
        table.observed += 1;
        table.topics.insert(topic, TopicEntry::new(group_id, false));
        Classified::NewlyLimited
    }

    /// [`Self::note_observed`] for a validator, which cannot await. `false`
    /// means the frame must be dropped. A foreign frame records nothing.
    pub(crate) fn observe_frame(&self, name: &[u8], topic: TopicId) -> bool {
        if foreign_frame().is_some_and(|(foreign, _)| foreign == topic) {
            return true;
        }
        match self.note_observed(name, topic) {
            Classified::Unchanged => true,
            Classified::TableFull => false,
            Classified::NewlyLimited => {
                if self.enforces() {
                    if let Some(reapply) = self.reapply.get() {
                        reapply(topic);
                    }
                }
                true
            }
        }
    }

    /// Whether an EAGER frame for `topic` could be foreign, so that the caller
    /// parses the topic name only when it matters.
    pub(crate) fn may_be_foreign(&self, topic: &TopicId) -> bool {
        if !self.tracks() {
            return false;
        }
        let table = self.read();
        !table.topics.contains_key(topic) && table.groups.values().any(|g| g.restricted)
    }

    /// Whether `peer` sent a frame for a store topic of a restricted group
    /// that it is not in, and the table does not hold the topic. Non-members
    /// must not get entries: they could fill the table with invented stores.
    pub(crate) fn is_foreign(&self, name: &[u8], topic: &TopicId, peer: &PeerId) -> bool {
        let Some(group_id) = frame_group_id(name) else {
            return false;
        };
        let from_non_member = {
            let table = self.read();
            !table.topics.contains_key(topic)
                && table
                    .restricted(group_id)
                    .is_some_and(|group| !group.machines.contains(peer))
        };
        from_non_member && TopicId::from_entity(name) == *topic
    }

    /// Dispatch a foreign frame. In `roster` mode [`Self::admits`] refuses it
    /// inside `dispatch`, so saorsa-gossip answers with a PRUNE and creates no
    /// topic state.
    pub(crate) async fn as_foreign<F: Future>(
        &self,
        topic: TopicId,
        peer: PeerId,
        dispatch: F,
    ) -> F::Output {
        if !self.enforces() {
            self.would_refuse_frames.fetch_add(1, Ordering::Relaxed);
        }
        FOREIGN_FRAME.scope((topic, peer), dispatch).await
    }

    /// Observed topics not looked up since the previous call, once observed
    /// topics fill half their share of the table.
    pub(crate) fn observed_topics_to_sweep(&self) -> Vec<TopicId> {
        let table = self.read();
        if table.observed < OBSERVED_TOPIC_CAP / 2 {
            return Vec::new();
        }
        table
            .topics
            .iter()
            .filter(|(_, entry)| !entry.opened && !entry.used.swap(false, Ordering::Relaxed))
            .map(|(topic, _)| *topic)
            .collect()
    }

    /// Forget those of `topics` that nothing looked up in the meantime.
    pub(crate) fn forget_observed(&self, topics: impl IntoIterator<Item = TopicId>) {
        let unused = |entry: &TopicEntry| !entry.opened && !entry.used.load(Ordering::Relaxed);
        let mut table = self.write();
        for topic in topics {
            if table.topics.get(&topic).is_some_and(unused) {
                table.topics.remove(&topic);
                table.observed -= 1;
            }
        }
    }

    /// Whether `peer` may exchange `topic`. This is saorsa-gossip's filter.
    pub(crate) fn admits(&self, topic: &TopicId, peer: &PeerId) -> bool {
        if !self.enforces() {
            return true;
        }
        foreign_frame() != Some((*topic, *peer)) && self.read().admits(topic, peer)
    }

    /// [`Self::admits`] for one inbound frame, counted in `observe` mode.
    pub(crate) fn admits_inbound(&self, topic: &TopicId, peer: &PeerId) -> bool {
        if self.mode() == GroupDelivery::Observe && !self.read().admits(topic, peer) {
            self.would_refuse_frames.fetch_add(1, Ordering::Relaxed);
        }
        self.admits(topic, peer)
    }

    /// Whether the Leaf Filter protocol must not carry `topic`.
    pub(crate) fn withholds_from_leaf_filter(&self, topic: &TopicId) -> bool {
        self.enforces() && !matches!(self.read().rule(topic), Rule::Open)
    }

    pub(crate) fn without_withheld(&self, topics: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
        let before = topics.len();
        let kept: Vec<_> = topics
            .into_iter()
            .filter(|id| !self.withholds_from_leaf_filter(&TopicId::new(*id)))
            .collect();
        self.leaf_ids_withheld
            .store((before - kept.len()) as u64, Ordering::Relaxed);
        kept
    }

    pub(crate) fn admits_leaf_push(&self, topic: &TopicId, sender: &AgentId) -> bool {
        let admitted = !self.enforces() || self.read().admits_agent(topic, sender);
        if !admitted {
            self.leaf_push_refused.fetch_add(1, Ordering::Relaxed);
        }
        admitted
    }

    /// `topic` is the id of `name`. A topic that the table does not hold gets
    /// its group's rule and no entry.
    pub(crate) fn admits_lightpush(&self, name: &str, topic: &TopicId, sender: &AgentId) -> bool {
        let admitted = !self.enforces() || {
            let table = self.read();
            if table.topics.contains_key(topic) {
                table.admits_agent(topic, sender)
            } else {
                store_topic_group_id(name)
                    .and_then(|group_id| table.restricted(group_id))
                    .is_none_or(|group| group.agents.contains(sender))
            }
        };
        if !admitted {
            self.lightpush_refused.fetch_add(1, Ordering::Relaxed);
        }
        admitted
    }

    /// Install the resolved rosters. Returns the known topics whose rule changed.
    pub(crate) fn replace_groups(&self, next: HashMap<String, GroupAdmission>) -> Vec<TopicId> {
        if !self.tracks() {
            return Vec::new();
        }
        let mut table = self.write();
        let previous = std::mem::replace(&mut table.groups, next);
        table
            .topics
            .iter()
            .filter(|(_, entry)| previous.get(&entry.group_id) != table.groups.get(&entry.group_id))
            .map(|(topic, _)| *topic)
            .collect()
    }

    /// saorsa-gossip owns the `refused_inbound`, `blocked_outbound` and
    /// `prunes_sent` counters; the caller fills them in.
    pub(crate) fn stats(&self) -> GroupDeliveryStats {
        let table = self.read();
        let mut stats = GroupDeliveryStats {
            mode: self.mode(),
            would_refuse_frames: self.would_refuse_frames.load(Ordering::Relaxed),
            leaf_ids_withheld: self.leaf_ids_withheld.load(Ordering::Relaxed),
            leaf_push_refused: self.leaf_push_refused.load(Ordering::Relaxed),
            lightpush_refused: self.lightpush_refused.load(Ordering::Relaxed),
            members_without_binding: table
                .groups
                .values()
                .filter(|group| group.restricted)
                .flat_map(|group| &group.without_binding)
                .collect::<HashSet<_>>()
                .len() as u64,
            ..GroupDeliveryStats::default()
        };
        for topic in table.topics.keys() {
            match table.rule(topic) {
                Rule::Open => {}
                Rule::Pending => stats.pending_topics += 1,
                Rule::Restricted(_) => stats.restricted_topics += 1,
            }
        }
        stats
    }

    pub(crate) fn store_delivery(
        &self,
        topic: &TopicId,
        connected: &[PeerId],
        local: &AgentId,
    ) -> GroupStoreDelivery {
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let table = self.read();
        match table.rule(topic) {
            Rule::Open => GroupStoreDelivery::OPEN,
            Rule::Pending => GroupStoreDelivery {
                state: "pending",
                ..GroupStoreDelivery::OPEN
            },
            Rule::Restricted(group) => {
                let members = group.agents.iter().filter(|agent| *agent != local).count();
                let admitted = connected
                    .iter()
                    .filter(|peer| group.machines.contains(peer))
                    .count();
                GroupStoreDelivery {
                    state: "restricted",
                    path: match (admitted, members) {
                        (0, 0) => "not_applicable",
                        (0, _) => "no_path",
                        _ => "direct",
                    },
                    roster_members: count(members),
                    admitted_connected: count(admitted),
                    without_binding: count(group.without_binding.len()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: &str = "abababab";

    fn peer(n: u8) -> PeerId {
        PeerId::new([n; 32])
    }

    fn topic(name: &str) -> TopicId {
        TopicId::from_entity(name.as_bytes())
    }

    fn groups(restricted: bool, machines: &[u8]) -> HashMap<String, GroupAdmission> {
        HashMap::from([(
            GROUP.to_string(),
            GroupAdmission {
                restricted,
                agents: machines.iter().map(|n| AgentId([*n; 32])).collect(),
                machines: machines.iter().map(|n| peer(*n)).collect(),
                without_binding: HashSet::new(),
            },
        )])
    }

    #[test]
    fn store_names_parse_with_and_without_the_side_topic() {
        for name in [
            "x0x/group/abababab/kv/01",
            "x0x/group/abababab/kv/01/state-sync",
        ] {
            assert_eq!(store_topic_group_id(name), Some(GROUP), "{name}");
        }
        for name in [
            "x0x/group//kv/01",
            "x0x/group/abababab/kv/",
            "x0x/group/abababab/metadata",
            "x0x.group.abababab.meta",
            "abababab/kv/01",
        ] {
            assert_eq!(store_topic_group_id(name), None, "{name}");
        }
    }

    #[test]
    fn an_opened_topic_is_pending_until_the_feed_names_its_group_and_after_it_leaves() {
        let policy = GroupDeliveryPolicy::new(GroupDelivery::Roster);
        let name = "x0x/group/abababab/kv/01";
        let id = topic(name);
        assert!(policy.admits(&id, &peer(9)), "no entry admits everyone");
        assert_eq!(policy.note_opened(name, id), Classified::NewlyLimited);
        assert!(!policy.admits(&id, &peer(1)));
        assert!(policy.withholds_from_leaf_filter(&id));
        assert_eq!(policy.stats().pending_topics, 1);

        assert_eq!(policy.replace_groups(groups(true, &[1])), vec![id]);
        assert!(policy.admits(&id, &peer(1)) && !policy.admits(&id, &peer(9)));
        assert_eq!(policy.stats().restricted_topics, 1);
        assert!(policy.replace_groups(groups(true, &[1])).is_empty());

        policy.replace_groups(groups(false, &[1]));
        assert!(policy.admits(&id, &peer(9)) && !policy.withholds_from_leaf_filter(&id));

        policy.replace_groups(HashMap::new());
        assert!(!policy.admits(&id, &peer(1)), "leaving never reopens");
    }

    #[test]
    fn an_observed_topic_is_recorded_only_for_a_restricted_group_and_its_own_id() {
        let policy = GroupDeliveryPolicy::new(GroupDelivery::Roster);
        let name = "x0x/group/abababab/kv/01";
        let id = topic(name);
        let observe = |id| policy.note_observed(name.as_bytes(), id);
        assert_eq!(observe(id), Classified::Unchanged, "unknown group");
        policy.replace_groups(groups(false, &[1]));
        assert_eq!(observe(id), Classified::Unchanged, "public group");
        assert!(policy.admits(&id, &peer(9)));

        policy.replace_groups(groups(true, &[1]));
        let victim = topic("some/other/topic");
        assert_eq!(observe(victim), Classified::Unchanged, "spoofed name");
        assert!(policy.admits(&victim, &peer(9)));
        assert_eq!(observe(id), Classified::NewlyLimited);
        assert_eq!(observe(id), Classified::Unchanged);
        assert!(!policy.admits(&id, &peer(9)));
    }

    #[test]
    fn a_topic_is_not_recorded_when_its_group_stops_being_restricted_meanwhile() {
        let policy = GroupDeliveryPolicy::new(GroupDelivery::Roster);
        let id = topic("x0x/group/abababab/kv/01");
        for feed in [groups(false, &[1]), HashMap::new()] {
            policy.replace_groups(feed);
            assert_eq!(policy.record_observed(GROUP, id), Classified::Unchanged);
            assert!(policy.admits(&id, &peer(9)));
        }
    }

    #[test]
    fn a_full_table_drops_new_observed_topics_and_a_sweep_makes_room() {
        let policy = GroupDeliveryPolicy::new(GroupDelivery::Roster);
        policy.replace_groups(groups(true, &[1]));
        let name = |n: usize| format!("x0x/group/abababab/kv/{n}");
        assert!(policy.observed_topics_to_sweep().is_empty());
        for n in 0..OBSERVED_TOPIC_CAP {
            assert!(policy.observe_frame(name(n).as_bytes(), topic(&name(n))));
        }
        let extra = name(OBSERVED_TOPIC_CAP);
        assert!(!policy.observe_frame(extra.as_bytes(), topic(&extra)));
        assert_eq!(
            policy.note_opened(&extra, topic(&extra)),
            Classified::NewlyLimited,
            "the cap does not limit topics this node opens"
        );
        let opened = name(0);
        policy.note_opened(&opened, topic(&opened));
        assert!(
            policy.observed_topics_to_sweep().is_empty(),
            "every entry is new"
        );
        let (raced, raced_after) = (name(1), name(2));
        assert!(!policy.admits(&topic(&raced), &peer(9)));
        let sweep = policy.observed_topics_to_sweep();
        assert_eq!(sweep.len(), OBSERVED_TOPIC_CAP - 2);
        assert!(!policy.admits(&topic(&raced_after), &peer(9)));
        policy.forget_observed(sweep.into_iter().chain([topic(&opened)]));
        for kept in [&opened, &raced, &raced_after] {
            assert!(!policy.admits(&topic(kept), &peer(9)), "{kept} stays");
        }
        assert!(policy.admits(&topic(&name(3)), &peer(9)), "swept");
        let next = name(OBSERVED_TOPIC_CAP + 1);
        assert!(policy.observe_frame(next.as_bytes(), topic(&next)));
    }

    #[test]
    fn observe_counts_without_refusing_and_open_records_nothing() {
        let name = "x0x/group/abababab/kv/01";
        let id = topic(name);
        for (mode, counted) in [(GroupDelivery::Observe, 1), (GroupDelivery::Open, 0)] {
            let policy = GroupDeliveryPolicy::new(mode);
            policy.note_opened(name, id);
            let mut groups = groups(true, &[1]);
            for group in groups.values_mut() {
                group.without_binding.insert(AgentId([2; 32]));
            }
            policy.replace_groups(groups);
            assert!(policy.admits_inbound(&id, &peer(1)));
            assert!(policy.admits_inbound(&id, &peer(9)));
            assert!(policy.admits_leaf_push(&id, &AgentId([9; 32])));
            assert!(policy.admits_lightpush(name, &id, &AgentId([9; 32])));
            assert!(!policy.withholds_from_leaf_filter(&id));
            let stats = policy.stats();
            assert_eq!(stats.would_refuse_frames, counted, "{mode:?}");
            assert_eq!(stats.restricted_topics, counted, "{mode:?}");
            assert_eq!(stats.members_without_binding, counted, "{mode:?}");
            assert_eq!((stats.leaf_push_refused, stats.lightpush_refused), (0, 0));
        }
    }

    #[test]
    fn switching_to_open_clears_the_table() {
        let policy = GroupDeliveryPolicy::new(GroupDelivery::Observe);
        let name = "x0x/group/abababab/kv/01";
        policy.note_opened(name, topic(name));
        assert_eq!(policy.stats().pending_topics, 1);
        policy.set_mode(GroupDelivery::Open);
        assert_eq!(policy.stats().pending_topics, 0);
    }

    #[test]
    fn store_delivery_reports_the_path() {
        let policy = GroupDeliveryPolicy::new(GroupDelivery::Roster);
        let name = "x0x/group/abababab/kv/01";
        let id = topic(name);
        let me = AgentId([1; 32]);
        let delivery = |peers: &[PeerId]| policy.store_delivery(&id, peers, &me);
        assert_eq!(delivery(&[peer(2)]), GroupStoreDelivery::OPEN);
        policy.note_opened(name, id);
        assert_eq!(delivery(&[peer(2)]).state, "pending");
        policy.replace_groups(groups(true, &[1]));
        assert_eq!(delivery(&[peer(9)]).path, "not_applicable", "sole member");
        policy.replace_groups(groups(true, &[1, 2, 3]));
        let direct = delivery(&[peer(2), peer(9)]);
        assert_eq!((direct.state, direct.path), ("restricted", "direct"));
        assert_eq!((direct.roster_members, direct.admitted_connected), (2, 1));
        assert_eq!(delivery(&[peer(9)]).path, "no_path");
    }

    #[test]
    fn an_unknown_mode_falls_back_to_the_default() {
        for (text, expected) in [
            ("open", GroupDelivery::Open),
            ("observe", GroupDelivery::Observe),
            ("roster", GroupDelivery::Roster),
            ("sealed", GroupDelivery::Observe),
        ] {
            let parsed: GroupDelivery = serde_json::from_value(text.into()).expect("mode");
            assert_eq!(parsed, expected, "{text}");
            assert_eq!(GroupDelivery::from_u8(expected as u8), expected);
        }
    }
}
