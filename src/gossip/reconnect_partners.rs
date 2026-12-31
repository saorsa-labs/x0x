//! In-memory partner index for proactive reconnect classification (#2595).

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::time::Instant;

use crate::identity::AgentId;

/// Maximum time a restored plain topic that has heard no partner keeps the
/// reconnect gate from classifying peers as `Other`. Measured on the monotonic
/// clock (`tokio::time::Instant`), which pauses during macOS sleep.
pub(crate) const RECONNECT_UNSETTLED_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

const TOPIC_PARTNER_CAP: usize = 256;
const WOULD_SKIP_AGENT_CAP: usize = 256;

pub(crate) type RegistrationId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PartnerUnsureReason {
    Lock,
    NotReady,
    RostersUnpublished,
    UnsettledTopic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PartnerMatch {
    Group,
    Crdt,
    NotPartner,
    Unsure(PartnerUnsureReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct UnsettledStats {
    pub(crate) count: usize,
    pub(crate) youngest_age_secs: Option<u64>,
}

#[derive(Debug)]
struct BoundedLruSet<K> {
    cap: usize,
    order: VecDeque<K>,
    members: HashSet<K>,
}

impl<K: Eq + Hash + Copy> BoundedLruSet<K> {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            order: VecDeque::new(),
            members: HashSet::new(),
        }
    }

    fn insert(&mut self, key: K) {
        if self.members.contains(&key) {
            if let Some(pos) = self.order.iter().position(|k| *k == key) {
                self.order.remove(pos);
            }
            self.order.push_back(key);
            return;
        }
        if self.order.len() >= self.cap {
            if let Some(evicted) = self.order.pop_front() {
                self.members.remove(&evicted);
            }
        }
        self.order.push_back(key);
        self.members.insert(key);
    }

    fn remove(&mut self, key: &K) -> bool {
        if !self.members.remove(key) {
            return false;
        }
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        true
    }

    fn contains(&self, key: &K) -> bool {
        self.members.contains(key)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.members.len()
    }
}

#[derive(Debug)]
struct TopicPartners {
    agents: BoundedLruSet<AgentId>,
    heard: bool,
    restored_at: Option<Instant>,
}

impl TopicPartners {
    fn new(restored_at: Option<Instant>) -> Self {
        Self {
            agents: BoundedLruSet::new(TOPIC_PARTNER_CAP),
            heard: false,
            restored_at,
        }
    }

    fn unsettled_age(&self, now: Instant) -> Option<Duration> {
        if self.heard {
            return None;
        }
        let restored_at = self.restored_at?;
        let age = now.saturating_duration_since(restored_at);
        (age < RECONNECT_UNSETTLED_WINDOW).then_some(age)
    }
}

#[derive(Debug)]
pub(crate) struct ReconnectPartners {
    local_agent: AgentId,
    topics: RwLock<HashMap<RegistrationId, TopicPartners>>,
    next_id: AtomicU64,
    ready: AtomicBool,
    rosters_published: AtomicBool,
    would_skip_agents: Mutex<BoundedLruSet<AgentId>>,
}

/// Drops the registered plain-topic entry when the last sync loop exits.
#[derive(Debug)]
pub(crate) struct RegistrationGuard {
    partners: Arc<ReconnectPartners>,
    id: RegistrationId,
}

impl RegistrationGuard {
    pub(crate) fn id(&self) -> RegistrationId {
        self.id
    }

    pub(crate) fn seed(&self, agents: impl IntoIterator<Item = AgentId>) {
        self.partners.seed(self.id, agents);
    }

    pub(crate) fn record(&self, agent: AgentId) {
        self.partners.record(self.id, agent);
    }
}

impl Drop for RegistrationGuard {
    fn drop(&mut self) {
        self.partners.unregister(self.id);
    }
}

/// Marks startup CRDT rehydration in progress; dropping it restores `ready = true`
/// on completion, early return, or panic.
#[derive(Debug)]
pub(crate) struct RehydrateReadyGuard {
    partners: Arc<ReconnectPartners>,
}

impl Drop for RehydrateReadyGuard {
    fn drop(&mut self) {
        self.partners.ready.store(true, Ordering::Release);
    }
}

impl ReconnectPartners {
    pub(crate) fn new(local_agent: AgentId) -> Self {
        Self {
            local_agent,
            topics: RwLock::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            ready: AtomicBool::new(true),
            rosters_published: AtomicBool::new(false),
            would_skip_agents: Mutex::new(BoundedLruSet::new(WOULD_SKIP_AGENT_CAP)),
        }
    }

    pub(crate) fn begin_rehydrate(self: &Arc<Self>) -> RehydrateReadyGuard {
        self.ready.store(false, Ordering::Release);
        RehydrateReadyGuard {
            partners: Arc::clone(self),
        }
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub(crate) fn set_rosters_published(&self, published: bool) {
        self.rosters_published.store(published, Ordering::Release);
    }

    pub(crate) fn rosters_published(&self) -> bool {
        self.rosters_published.load(Ordering::Acquire)
    }

    /// Register a plain CRDT topic. A topic is treated as restored if
    /// rehydration is still in progress (`!ready`) or if it starts with
    /// pre-loaded content (`had_content`).
    pub(crate) fn register(self: &Arc<Self>, had_content: bool) -> Arc<RegistrationGuard> {
        let restored = !self.ready.load(Ordering::Acquire) || had_content;
        let restored_at = restored.then(Instant::now);
        let mut id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            id = self.next_id.fetch_add(1, Ordering::Relaxed);
        }
        let mut topics = self
            .topics
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        topics.insert(id, TopicPartners::new(restored_at));
        Arc::new(RegistrationGuard {
            partners: Arc::clone(self),
            id,
        })
    }

    fn unregister(&self, id: RegistrationId) {
        if id == 0 {
            return;
        }
        let mut topics = self
            .topics
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        topics.remove(&id);
    }

    pub(crate) fn seed(&self, id: RegistrationId, agents: impl IntoIterator<Item = AgentId>) {
        if id == 0 {
            return;
        }
        let mut topics = self
            .topics
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = topics.get_mut(&id) else {
            return;
        };
        for agent in agents {
            if agent != self.local_agent {
                entry.agents.insert(agent);
            }
        }
    }

    pub(crate) fn record(&self, id: RegistrationId, agent: AgentId) {
        if id == 0 || agent == self.local_agent {
            return;
        }
        let recorded = {
            let mut topics = self
                .topics
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = topics.get_mut(&id) {
                entry.agents.insert(agent);
                entry.heard = true;
                true
            } else {
                false
            }
        };
        if recorded {
            let was_would_skip = self
                .would_skip_agents
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&agent);
            if was_would_skip {
                tracing::info!(
                    target: "x0x::connect",
                    agent_id_prefix = %crate::network::hex_prefix(agent.as_bytes(), 4),
                    "late_partner_after_would_skip",
                );
            }
        }
    }

    pub(crate) fn note_would_skip_agents(&self, agents: &[AgentId]) {
        if agents.is_empty() {
            return;
        }
        let mut set = self
            .would_skip_agents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for &agent in agents {
            if agent != self.local_agent {
                set.insert(agent);
            }
        }
    }

    pub(crate) fn try_crdt_partner(
        &self,
        agents: &[AgentId],
        now: Instant,
    ) -> Result<(bool, bool), ()> {
        let topics = self.topics.try_read().map_err(|_| ())?;
        let mut matched = false;
        let mut any_unsettled = false;
        for entry in topics.values() {
            if !matched && agents.iter().any(|a| entry.agents.contains(a)) {
                matched = true;
            }
            if !any_unsettled && entry.unsettled_age(now).is_some() {
                any_unsettled = true;
            }
            if matched && any_unsettled {
                break;
            }
        }
        Ok((matched, any_unsettled))
    }

    pub(crate) fn unsettled_stats(&self, now: Instant) -> Option<UnsettledStats> {
        let topics = self.topics.try_read().ok()?;
        let mut count = 0usize;
        let mut youngest: Option<Duration> = None;
        for entry in topics.values() {
            if let Some(age) = entry.unsettled_age(now) {
                count += 1;
                youngest = Some(match youngest {
                    Some(prev) => prev.min(age),
                    None => age,
                });
            }
        }
        Some(UnsettledStats {
            count,
            youngest_age_secs: youngest.map(|d| d.as_secs()),
        })
    }

    #[allow(dead_code)]
    pub(crate) fn unsettled_stats_now(&self) -> Option<UnsettledStats> {
        self.unsettled_stats(Instant::now())
    }

    #[allow(dead_code)]
    pub(crate) fn try_crdt_partner_now(&self, agents: &[AgentId]) -> Result<(bool, bool), ()> {
        self.try_crdt_partner(agents, Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn write_lock_topics_for_test(&self) -> TopicsWriteGuard<'_> {
        TopicsWriteGuard(
            self.topics
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    #[cfg(test)]
    pub(crate) fn topic_count_for_test(&self) -> usize {
        self.topics
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[cfg(test)]
    pub(crate) fn topic_partner_count_for_test(&self, id: RegistrationId) -> Option<usize> {
        self.topics
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&id)
            .map(|t| t.agents.len())
    }

    #[cfg(test)]
    pub(crate) fn has_would_skip_agent_for_test(&self, agent: &AgentId) -> bool {
        self.would_skip_agents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(agent)
    }
}

#[cfg(test)]
pub(crate) struct TopicsWriteGuard<'a>(
    #[allow(dead_code)] std::sync::RwLockWriteGuard<'a, HashMap<RegistrationId, TopicPartners>>,
);

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(b: u8) -> AgentId {
        AgentId([b; 32])
    }

    fn agent_u16(n: u16) -> AgentId {
        let mut bytes = [0u8; 32];
        bytes[..2].copy_from_slice(&n.to_le_bytes());
        AgentId(bytes)
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn lifecycle_self_filter_reopen_race_lru_cap_and_late_partner() {
        let me = agent(0x01);
        let p = Arc::new(ReconnectPartners::new(me));

        // Fresh topic when ready=true is not unsettled.
        let g1 = p.register(false);
        assert_eq!(p.topic_count_for_test(), 1);
        assert_eq!(p.try_crdt_partner_now(&[agent(0x02)]), Ok((false, false)));

        // Self is ignored on both seed and record.
        g1.seed([me]);
        g1.record(me);
        assert_eq!(p.topic_partner_count_for_test(g1.id()), Some(0));

        // Reopen race: two registrations get distinct IDs; dropping g1 keeps g2.
        let g2 = p.register(true);
        assert_ne!(g1.id(), g2.id());
        assert_eq!(p.topic_count_for_test(), 2);
        drop(g1);
        assert_eq!(p.topic_count_for_test(), 1);

        // Seed adds a partner without settling the restored topic.
        let seeded = agent(0x03);
        g2.seed([seeded]);
        assert_eq!(p.try_crdt_partner_now(&[seeded]), Ok((true, true)));
        assert_eq!(p.try_crdt_partner_now(&[agent(0x99)]), Ok((false, true)));

        // Late-partner tracking after would_skip=true.
        let late = agent(0x04);
        p.note_would_skip_agents(&[late, me]);
        assert!(p.has_would_skip_agent_for_test(&late));
        assert!(!p.has_would_skip_agent_for_test(&me));
        g2.record(late);
        assert!(!p.has_would_skip_agent_for_test(&late));
        // Recording a partner settles the restored topic immediately.
        assert_eq!(p.try_crdt_partner_now(&[agent(0x99)]), Ok((false, false)));

        // LRU cap 256: fill 256 distinct agents, refresh the oldest, add one more.
        let g3 = p.register(false);
        for i in 1u16..=256 {
            g3.record(agent_u16(i));
        }
        assert_eq!(p.topic_partner_count_for_test(g3.id()), Some(256));
        g3.record(agent_u16(1)); // refresh oldest
        g3.record(agent_u16(257)); // evicts agent_u16(2)
        assert_eq!(p.topic_partner_count_for_test(g3.id()), Some(256));
        assert_eq!(p.try_crdt_partner_now(&[agent_u16(1)]), Ok((true, false)));
        assert_eq!(p.try_crdt_partner_now(&[agent_u16(2)]), Ok((false, false)));
        assert_eq!(p.try_crdt_partner_now(&[agent_u16(257)]), Ok((true, false)));

        drop(g2);
        drop(g3);
        assert_eq!(p.topic_count_for_test(), 0);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn rehydrate_guard_restores_ready_on_panic_and_unsettled_expires_at_24h() {
        let p = Arc::new(ReconnectPartners::new(agent(0x01)));
        assert!(p.is_ready());

        let guard = p.begin_rehydrate();
        assert!(!p.is_ready());
        // Topic registered while not ready is marked restored.
        let topic = p.register(false);
        let join = tokio::spawn(async move {
            let _g = guard;
            panic!("simulated rehydrate panic");
        })
        .await;
        assert!(join.is_err());
        assert!(p.is_ready());

        // Still unsettled just before 24 h.
        tokio::time::advance(RECONNECT_UNSETTLED_WINDOW - Duration::from_secs(1)).await;
        let stats = p.unsettled_stats_now().expect("unsettled stats readable");
        assert_eq!(stats.count, 1);
        assert_eq!(stats.youngest_age_secs, Some(24 * 60 * 60 - 1));

        // Expires at exactly 24 h.
        tokio::time::advance(Duration::from_secs(1)).await;
        let stats = p.unsettled_stats_now().expect("unsettled stats readable");
        assert_eq!(stats.count, 0);
        assert_eq!(stats.youngest_age_secs, None);
        drop(topic);
    }
}
