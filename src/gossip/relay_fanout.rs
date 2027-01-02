use super::group_delivery::GroupDeliveryPolicy;
use crate::leaf_protocol::{LeafPushSkippedByReasonSnapshot, LeafPushSkippedCounters};
use saorsa_gossip_pubsub::{TopicValidator, ValidationAction};
use saorsa_gossip_types::TopicId;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TOKEN_UNITS_PER_MSG: u128 = 1_000_000_000;
const TOKEN_UNITS_PER_BYTE: u128 = 1_000_000_000;

/// Upper bound on the configurable budget; guards against operator typos.
/// 100k/s per topic is far above any measured fleet rate (busiest observed: ~19/s).
pub const MAX_BUDGET_MSGS_PER_SEC: u64 = 100_000;

/// Upper bound on the configurable per-topic byte budget (128 MiB/s).
pub const MAX_BUDGET_BYTES_PER_SEC: u64 = 128 * 1024 * 1024;

/// #697: nothing reclaimed idle relay topics — measured ~7/hour, linear, no
/// plateau over 6 h on the bootstraps (tag shards alone allow 65,536).
pub(crate) const RELAY_TOPIC_IDLE_SECS: u64 = 3600;

pub(crate) const RELAY_TOPIC_EVICT_POLL_SECS: u64 = 600;

/// Topics are registered before the frame's signature is verified, so any peer
/// can name new ones. Past this many entries a new topic replaces the
/// longest-idle one that is neither subscribed nor base. A new topic is never
/// refused: without a composite, saorsa-gossip forwards it unbudgeted.
pub(crate) const RELAY_TOPIC_CAP: usize = 16_384;

/// #2456: most pass-through DM inbox topics one relay raises to Critical.
/// sg's priority registry has no removal, so evicting a topic here would free
/// no memory there. The set is therefore bounded for the process lifetime;
/// past the cap a new inbox topic keeps the Normal class.
pub(crate) const RELAYED_INBOX_PRIORITY_TOPIC_CAP: usize = 16_384;

/// Most of those topics that one author's signature can raise, so no single
/// key can use up the cap.
const RELAYED_INBOX_TOPICS_PER_SENDER: u16 = 128;

/// Inner-signature checks per second for new inbox topics. sg holds its
/// validator lock during each check. A topic refused here stays Normal and is
/// checked again on a later frame.
const RELAYED_INBOX_VERIFIES_PER_SEC: u32 = 32;
const RELAYED_INBOX_VERIFIES_PER_SENDER_PER_SEC: u32 = 8;

const DM_INBOX_TOPIC_NAME_PREFIX: &[u8] = b"x0x/dm/v1/inbox/";

type RelayedInboxPriorityHook = Box<dyn Fn(TopicId) + Send + Sync>;

#[derive(Default)]
struct RelayedInboxTopics {
    raised: HashSet<TopicId>,
    /// Topics raised per verified author. Never more entries than `raised`.
    per_sender: HashMap<[u8; 32], u16>,
}

impl RelayedInboxTopics {
    fn is_full(&self) -> bool {
        self.raised.len() >= RELAYED_INBOX_PRIORITY_TOPIC_CAP
    }

    fn sender_is_full(&self, sender: &[u8; 32]) -> bool {
        self.per_sender
            .get(sender)
            .is_some_and(|count| *count >= RELAYED_INBOX_TOPICS_PER_SENDER)
    }
}

/// Signature checks spent in the current one-second window. The sender is only
/// claimed until the check passes, so `total` is the bound that holds against
/// forged frames; it also bounds `per_sender`.
struct VerifyBudget {
    window_start: Instant,
    total: u32,
    per_sender: HashMap<[u8; 32], u32>,
}

impl VerifyBudget {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            total: 0,
            per_sender: HashMap::new(),
        }
    }

    fn try_take(&mut self, sender: &[u8; 32], now: Instant) -> bool {
        if now.saturating_duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.total = 0;
            self.per_sender.clear();
        }
        if self.total >= RELAYED_INBOX_VERIFIES_PER_SEC {
            return false;
        }
        let spent = self.per_sender.entry(*sender).or_default();
        if *spent >= RELAYED_INBOX_VERIFIES_PER_SENDER_PER_SEC {
            return false;
        }
        *spent += 1;
        self.total += 1;
        true
    }
}

/// The author a signed V2/V3 inner envelope claims.
fn claimed_sender(payload: &[u8]) -> Option<[u8; 32]> {
    payload.get(1..33)?.try_into().ok()
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) trait ValidatorRegistry {
    fn install_topic_validator(&self, topic: TopicId, validator: TopicValidator);
    fn clear_topic_validator(&self, topic: TopicId);
}

impl<T> ValidatorRegistry for saorsa_gossip_pubsub::PlumtreePubSub<T>
where
    T: saorsa_gossip_transport::GossipTransport + Send + Sync + 'static,
{
    fn install_topic_validator(&self, topic: TopicId, validator: TopicValidator) {
        self.set_topic_validator(topic, validator);
    }

    fn clear_topic_validator(&self, topic: TopicId) {
        saorsa_gossip_pubsub::PlumtreePubSub::clear_topic_validator(self, topic);
    }
}

#[derive(Debug)]
struct TokenBucket {
    tokens: u128,
    last_refill: Instant,
}

impl TokenBucket {
    fn full() -> Self {
        Self {
            tokens: u128::MAX,
            last_refill: Instant::now(),
        }
    }

    fn refill_and_has_token(&mut self, rate_per_sec: u64, now: Instant) -> bool {
        let capacity = u128::from(rate_per_sec) * TOKEN_UNITS_PER_MSG;
        let elapsed_ns = now.saturating_duration_since(self.last_refill).as_nanos();
        self.tokens = self
            .tokens
            .saturating_add(refill_units(elapsed_ns, rate_per_sec))
            .min(capacity);
        self.last_refill = now;
        self.tokens >= TOKEN_UNITS_PER_MSG
    }

    fn deduct_one(&mut self) {
        self.tokens = self.tokens.saturating_sub(TOKEN_UNITS_PER_MSG);
    }

    #[cfg(test)]
    fn try_acquire(&mut self, rate_per_sec: u64, now: Instant) -> bool {
        if self.refill_and_has_token(rate_per_sec, now) {
            self.deduct_one();
            true
        } else {
            false
        }
    }
}

fn refill_units(elapsed_ns: u128, rate_per_sec: u64) -> u128 {
    elapsed_ns.saturating_mul(u128::from(rate_per_sec))
}

#[derive(Debug)]
struct ByteTokenBucket {
    tokens: u128,
    last_refill: Instant,
}

impl ByteTokenBucket {
    fn full() -> Self {
        Self {
            tokens: u128::MAX,
            last_refill: Instant::now(),
        }
    }

    fn try_acquire(&mut self, bytes: usize, rate_bytes_per_sec: u64, now: Instant) -> bool {
        let capacity = u128::from(rate_bytes_per_sec).saturating_mul(TOKEN_UNITS_PER_BYTE);
        let cost = u128::try_from(bytes.max(1))
            .unwrap_or(u128::MAX)
            .saturating_mul(TOKEN_UNITS_PER_BYTE);
        let elapsed_ns = now.saturating_duration_since(self.last_refill).as_nanos();
        self.tokens = self
            .tokens
            .saturating_add(refill_units(elapsed_ns, rate_bytes_per_sec))
            .min(capacity);
        self.last_refill = now;
        if cost <= self.tokens {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

/// Position in [`RegisteredTopics::idle_order`]: last use in unix seconds, then
/// insertion order.
type IdleKey = (u64, u64);

struct RegisteredTopic {
    last_use: AtomicU64,
    /// `None` while the topic is held out of `idle_order`.
    idle_key: Option<IdleKey>,
}

/// The registered topics with an index from longest to most recently idle.
///
/// A use only stores `last_use`, because it runs under the read lock, so an
/// index key can lag. `pop_longest_idle` re-files a lagging entry under its
/// real last use before it considers it. Each re-file is paid for by an
/// earlier use, so the amortised cost per frame is O(log n).
#[derive(Default)]
struct RegisteredTopics {
    topics: HashMap<TopicId, RegisteredTopic>,
    idle_order: BTreeMap<IdleKey, TopicId>,
    next_seq: u64,
}

impl RegisteredTopics {
    fn next_key(&mut self, last_use: u64) -> IdleKey {
        let key = (last_use, self.next_seq);
        self.next_seq = self.next_seq.wrapping_add(1);
        key
    }

    fn touch(&self, topic: &TopicId, now_secs: u64) -> bool {
        self.topics.get(topic).is_some_and(|entry| {
            entry.last_use.store(now_secs, Ordering::Relaxed);
            true
        })
    }

    fn insert(&mut self, topic: TopicId, last_use: u64) {
        let key = self.next_key(last_use);
        self.idle_order.insert(key, topic);
        let replaced = self.topics.insert(
            topic,
            RegisteredTopic {
                last_use: AtomicU64::new(last_use),
                idle_key: Some(key),
            },
        );
        if let Some(old_key) = replaced.and_then(|entry| entry.idle_key) {
            self.idle_order.remove(&old_key);
        }
    }

    /// Remove and return the longest-idle unprotected topic.
    ///
    /// Protected topics that come up are held out of the index, so later calls
    /// do not walk over them again. One that loses its protection can be
    /// evicted only after the next `remove_idle` puts it back.
    fn pop_longest_idle(&mut self, is_protected: impl Fn(&TopicId) -> bool) -> Option<TopicId> {
        while let Some((key, topic)) = self.idle_order.pop_first() {
            let Some(last_use) = self
                .topics
                .get(&topic)
                .map(|entry| entry.last_use.load(Ordering::Relaxed))
            else {
                continue;
            };
            let new_key = if is_protected(&topic) {
                None
            } else if last_use != key.0 {
                let key = self.next_key(last_use);
                self.idle_order.insert(key, topic);
                Some(key)
            } else {
                self.topics.remove(&topic);
                return Some(topic);
            };
            if let Some(entry) = self.topics.get_mut(&topic) {
                entry.idle_key = new_key;
            }
        }
        None
    }

    /// Remove every unprotected topic idle for `idle_secs`, and put held-out
    /// topics that are no longer protected back in the index.
    fn remove_idle(
        &mut self,
        now_secs: u64,
        idle_secs: u64,
        is_protected: impl Fn(&TopicId) -> bool,
    ) -> Vec<TopicId> {
        let mut removed = Vec::new();
        let mut released = Vec::new();
        let idle_order = &mut self.idle_order;
        self.topics.retain(|topic, entry| {
            if is_protected(topic) {
                return true;
            }
            let last_use = entry.last_use.load(Ordering::Relaxed);
            if now_secs.saturating_sub(last_use) < idle_secs {
                if entry.idle_key.is_none() {
                    released.push((*topic, last_use));
                }
                return true;
            }
            if let Some(key) = entry.idle_key {
                idle_order.remove(&key);
            }
            removed.push(*topic);
            false
        });
        for (topic, last_use) in released {
            let key = self.next_key(last_use);
            self.idle_order.insert(key, topic);
            if let Some(entry) = self.topics.get_mut(&topic) {
                entry.idle_key = Some(key);
            }
        }
        removed
    }
}

/// Traffic class for pass-through (unsubscribed) frames relayed via [`RelayFanout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayPassthroughClass {
    DmInbox,
    DmBus,
    GroupStore,
    GroupCard,
    GroupMeta,
    GroupChat,
    IdentityMachine,
    Caps,
    Revocation,
    KvCrdt,
    Rendezvous,
    KeyMove,
    Presence,
    Release,
    Other,
}

#[derive(Debug, Default)]
struct RelayPassthroughBytesCounters {
    dm_inbox: AtomicU64,
    dm_bus: AtomicU64,
    group_store: AtomicU64,
    group_card: AtomicU64,
    group_meta: AtomicU64,
    group_chat: AtomicU64,
    identity_machine: AtomicU64,
    caps: AtomicU64,
    revocation: AtomicU64,
    kv_crdt: AtomicU64,
    rendezvous: AtomicU64,
    key_move: AtomicU64,
    presence: AtomicU64,
    release: AtomicU64,
    other: AtomicU64,
}

impl RelayPassthroughBytesCounters {
    fn record(&self, class: RelayPassthroughClass, bytes: u64) {
        let counter = match class {
            RelayPassthroughClass::DmInbox => &self.dm_inbox,
            RelayPassthroughClass::DmBus => &self.dm_bus,
            RelayPassthroughClass::GroupStore => &self.group_store,
            RelayPassthroughClass::GroupCard => &self.group_card,
            RelayPassthroughClass::GroupMeta => &self.group_meta,
            RelayPassthroughClass::GroupChat => &self.group_chat,
            RelayPassthroughClass::IdentityMachine => &self.identity_machine,
            RelayPassthroughClass::Caps => &self.caps,
            RelayPassthroughClass::Revocation => &self.revocation,
            RelayPassthroughClass::KvCrdt => &self.kv_crdt,
            RelayPassthroughClass::Rendezvous => &self.rendezvous,
            RelayPassthroughClass::KeyMove => &self.key_move,
            RelayPassthroughClass::Presence => &self.presence,
            RelayPassthroughClass::Release => &self.release,
            RelayPassthroughClass::Other => &self.other,
        };
        counter.fetch_add(bytes, Ordering::Relaxed);
    }

    fn snapshot(&self) -> RelayPassthroughBytesByClassSnapshot {
        RelayPassthroughBytesByClassSnapshot {
            dm_inbox: self.dm_inbox.load(Ordering::Relaxed),
            dm_bus: self.dm_bus.load(Ordering::Relaxed),
            group_store: self.group_store.load(Ordering::Relaxed),
            group_card: self.group_card.load(Ordering::Relaxed),
            group_meta: self.group_meta.load(Ordering::Relaxed),
            group_chat: self.group_chat.load(Ordering::Relaxed),
            identity_machine: self.identity_machine.load(Ordering::Relaxed),
            caps: self.caps.load(Ordering::Relaxed),
            revocation: self.revocation.load(Ordering::Relaxed),
            kv_crdt: self.kv_crdt.load(Ordering::Relaxed),
            rendezvous: self.rendezvous.load(Ordering::Relaxed),
            key_move: self.key_move.load(Ordering::Relaxed),
            presence: self.presence.load(Ordering::Relaxed),
            release: self.release.load(Ordering::Relaxed),
            other: self.other.load(Ordering::Relaxed),
        }
    }
}

/// Serialisable pass-through payload byte totals per traffic class (counted once
/// per received unsubscribed inner payload at `RelayFanout::verdict`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct RelayPassthroughBytesByClassSnapshot {
    pub(crate) dm_inbox: u64,
    pub(crate) dm_bus: u64,
    pub(crate) group_store: u64,
    pub(crate) group_card: u64,
    pub(crate) group_meta: u64,
    pub(crate) group_chat: u64,
    pub(crate) identity_machine: u64,
    pub(crate) caps: u64,
    pub(crate) revocation: u64,
    pub(crate) kv_crdt: u64,
    pub(crate) rendezvous: u64,
    pub(crate) key_move: u64,
    pub(crate) presence: u64,
    pub(crate) release: u64,
    pub(crate) other: u64,
}

fn classify_passthrough_topic(
    topic: &TopicId,
    dm_bus_topic: &TopicId,
    payload: &[u8],
) -> RelayPassthroughClass {
    if *topic == *dm_bus_topic {
        return RelayPassthroughClass::DmBus;
    }
    let Some(name) = versioned_topic_name(payload) else {
        return RelayPassthroughClass::Other;
    };
    if name.starts_with(DM_INBOX_TOPIC_NAME_PREFIX) {
        RelayPassthroughClass::DmInbox
    } else if name == crate::dm_inbox::DM_BUS_TOPIC.as_bytes() {
        RelayPassthroughClass::DmBus
    } else if name.starts_with(b"x0x/group/") {
        RelayPassthroughClass::GroupStore
    } else if name.starts_with(b"x0x.discovery.groups")
        || name.starts_with(b"x0x.directory.")
        || name.starts_with(b"x0x.group.cards.")
        || (name.starts_with(b"x0x.group.") && name.ends_with(b".card"))
    {
        RelayPassthroughClass::GroupCard
    } else if name.starts_with(b"x0x.group.") && name.ends_with(b".meta") {
        RelayPassthroughClass::GroupMeta
    } else if name.starts_with(b"x0x.kv.")
        || name.starts_with(b"x0x/kv/")
        || name.starts_with(b"x0x.crdt.")
        || name.starts_with(b"x0x/crdt/")
        || name.starts_with(b"x0x.tasks.")
        || name.starts_with(b"x0x/tasks/")
        || name.starts_with(b"x0x.store.")
        || name.starts_with(b"x0x/store/")
        || (name.starts_with(b"x0x.group.")
            && name
                .windows(b".symphony.".len())
                .any(|w| w == b".symphony."))
        || name.ends_with(b"/state-sync")
    {
        RelayPassthroughClass::KvCrdt
    } else if name.starts_with(b"x0x.group.") || name.starts_with(b"x0x.groups.") {
        RelayPassthroughClass::GroupChat
    } else if name.starts_with(b"x0x.identity.")
        || name.starts_with(b"x0x.machine.")
        || name.starts_with(b"x0x.user.")
        || name.starts_with(b"x0x/announce/")
    {
        RelayPassthroughClass::IdentityMachine
    } else if name.starts_with(b"x0x/caps/") {
        RelayPassthroughClass::Caps
    } else if name.starts_with(b"x0x.revocation.") {
        RelayPassthroughClass::Revocation
    } else if name.starts_with(b"x0x.rendezvous.") {
        RelayPassthroughClass::Rendezvous
    } else if name.starts_with(b"x0x.move.") {
        RelayPassthroughClass::KeyMove
    } else if name.starts_with(b"x0x.presence.") {
        RelayPassthroughClass::Presence
    } else if name == b"x0x/release"
        || name.starts_with(b"x0x/release/")
        || name.starts_with(b"x0x.release.")
    {
        RelayPassthroughClass::Release
    } else {
        RelayPassthroughClass::Other
    }
}

pub(crate) struct RelayFanout {
    base: RwLock<HashMap<TopicId, TopicValidator>>,
    /// sg keeps validators in a separate map from topic state, so they
    /// survive sg `unsubscribe`.
    registered: RwLock<RegisteredTopics>,
    buckets: RwLock<HashMap<TopicId, TokenBucket>>,
    byte_buckets: RwLock<HashMap<TopicId, ByteTokenBucket>>,
    budget: RwLock<u64>,
    byte_budget: RwLock<u64>,
    subscribed_topic_ids: Arc<RwLock<HashSet<TopicId>>>,
    upload_cap: Arc<crate::network::upload_cap::UploadCap>,
    /// `ForwardAndDeliver` verdicts returned by composites. sg meters only
    /// non-default verdicts (`validator.lazy_forward` / `dropped` /
    /// `deliver_only`), so the eager side of the split lives here.
    forward_msgs: AtomicU64,
    byte_budget_lazy_msgs: AtomicU64,
    unsigned_inner_v1_dropped: AtomicU64,
    dm_bus_topic: TopicId,
    skip_legacy_dm_bus: std::sync::atomic::AtomicBool,
    legacy_dm_bus_dropped: AtomicU64,
    relayed_inbox_topics: RwLock<RelayedInboxTopics>,
    relayed_inbox_verify_budget: std::sync::Mutex<VerifyBudget>,
    #[cfg(test)]
    relayed_inbox_verifies: AtomicU64,
    relayed_inbox_priority_hook: std::sync::OnceLock<RelayedInboxPriorityHook>,
    /// Frames for a new inbox topic seen at the cap, before any signature check.
    relayed_inbox_priority_saturated: AtomicU64,
    #[allow(clippy::type_complexity)]
    leaf_push_tap: std::sync::Mutex<
        Option<(
            tokio::sync::mpsc::Sender<([u8; 32], bytes::Bytes, Option<crate::identity::AgentId>)>,
            Arc<AtomicU64>,
            Arc<AtomicBool>,
        )>,
    >,
    leaf_push_has_subscribers: std::sync::OnceLock<Arc<AtomicBool>>,
    leaf_push_tap_replaced: AtomicBool,
    leaf_push_skipped: LeafPushSkippedCounters,
    passthrough_bytes_by_class: RelayPassthroughBytesCounters,
    group_delivery: std::sync::OnceLock<Arc<GroupDeliveryPolicy>>,
}

fn is_unsigned_inner_v1(payload: &[u8]) -> bool {
    let [high @ (0 | 1), low, rest @ ..] = payload else {
        return false;
    };
    let topic_len = usize::from(u16::from_be_bytes([*high, *low]));
    rest.get(..topic_len)
        .is_some_and(|topic| std::str::from_utf8(topic).is_ok())
}

/// The topic name inside a signed V2/V3 inner envelope
/// (`version, agent_id[32], lp(pubkey), lp(sig), lp(topic), payload`).
fn signed_inner_topic_name(payload: &[u8]) -> Option<&[u8]> {
    let mut rest = payload.get(33..)?;
    let mut take = || {
        let (len, tail) = rest.split_first_chunk::<2>()?;
        let len = usize::from(u16::from_be_bytes(*len));
        let field = tail.get(..len)?;
        rest = tail.get(len..)?;
        Some(field)
    };
    take()?;
    take()?;
    take()
}

/// The topic name of a signed (V2 or V3) inner payload.
fn versioned_topic_name(payload: &[u8]) -> Option<&[u8]> {
    matches!(payload.first(), Some(0x02 | 0x03))
        .then(|| signed_inner_topic_name(payload))
        .flatten()
}

/// The topic name in the signed payload of an EAGER frame that nobody has
/// verified yet. Legacy and key-cache v3 frames both start with the header and
/// the optional payload.
pub(super) fn eager_frame_topic_name(frame: &[u8]) -> Option<&[u8]> {
    use crate::network::upload_cap::{strip_pubsub_priority_hint, SG_KEY_CACHE_V3_MARKER};
    let frame = strip_pubsub_priority_hint(frame)?;
    let body = frame.strip_prefix(SG_KEY_CACHE_V3_MARKER).unwrap_or(frame);
    let (_, rest) = postcard::take_from_bytes::<saorsa_gossip_types::MessageHeader>(body).ok()?;
    let (payload, _) = postcard::take_from_bytes::<Option<&[u8]>>(rest).ok()?;
    versioned_topic_name(payload?)
}

/// #2487: the DM bus and DM inbox topics never feed `leaf_push_tap`. A
/// push wrapping a DM frame is itself sent as a DM, so tapping DM topics
/// re-wraps frames and floods the bus.
fn is_dm_topic_frame(payload: &[u8]) -> bool {
    signed_inner_topic_name(payload).is_some_and(|name| {
        name == crate::dm_inbox::DM_BUS_TOPIC.as_bytes() || name.starts_with(b"x0x/dm/v1/inbox/")
    })
}

/// #2456: `payload` names the per-recipient DM inbox whose id is `topic`.
/// The name carries the topic id (`DmInboxService::inbox_topic_name`), so a
/// frame cannot claim the inbox class for any other topic.
fn is_canonical_dm_inbox_frame(topic: &TopicId, payload: &[u8]) -> bool {
    signed_inner_topic_name(payload)
        .and_then(|name| name.strip_prefix(DM_INBOX_TOPIC_NAME_PREFIX))
        .is_some_and(|id| id == hex::encode(topic.as_bytes()).as_bytes())
}

fn read_unpoisoned<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn write_unpoisoned<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

impl RelayFanout {
    #[cfg(test)]
    pub(crate) fn new(subscribed_topic_ids: Arc<RwLock<HashSet<TopicId>>>) -> Arc<Self> {
        Self::new_with_upload_cap(
            subscribed_topic_ids,
            crate::network::upload_cap::UploadCap::measure_only(),
        )
    }

    pub(crate) fn new_with_upload_cap(
        subscribed_topic_ids: Arc<RwLock<HashSet<TopicId>>>,
        upload_cap: Arc<crate::network::upload_cap::UploadCap>,
    ) -> Arc<Self> {
        Arc::new(Self {
            base: RwLock::new(HashMap::new()),
            registered: RwLock::new(RegisteredTopics::default()),
            buckets: RwLock::new(HashMap::new()),
            byte_buckets: RwLock::new(HashMap::new()),
            budget: RwLock::new(super::config::default_relay_fanout_budget()),
            byte_budget: RwLock::new(super::config::default_relay_fanout_byte_budget()),
            subscribed_topic_ids,
            upload_cap,
            forward_msgs: AtomicU64::new(0),
            byte_budget_lazy_msgs: AtomicU64::new(0),
            unsigned_inner_v1_dropped: AtomicU64::new(0),
            dm_bus_topic: TopicId::from_entity(crate::dm_inbox::DM_BUS_TOPIC.as_bytes()),
            skip_legacy_dm_bus: std::sync::atomic::AtomicBool::new(false),
            legacy_dm_bus_dropped: AtomicU64::new(0),
            relayed_inbox_topics: RwLock::new(RelayedInboxTopics::default()),
            relayed_inbox_verify_budget: std::sync::Mutex::new(VerifyBudget::new()),
            #[cfg(test)]
            relayed_inbox_verifies: AtomicU64::new(0),
            relayed_inbox_priority_hook: std::sync::OnceLock::new(),
            relayed_inbox_priority_saturated: AtomicU64::new(0),
            leaf_push_tap: std::sync::Mutex::new(None),
            leaf_push_has_subscribers: std::sync::OnceLock::new(),
            leaf_push_tap_replaced: AtomicBool::new(false),
            leaf_push_skipped: LeafPushSkippedCounters::default(),
            passthrough_bytes_by_class: RelayPassthroughBytesCounters::default(),
            group_delivery: std::sync::OnceLock::new(),
        })
    }

    pub(crate) fn set_budget(&self, msgs_per_sec: u64) {
        *write_unpoisoned(&self.budget) = msgs_per_sec.min(MAX_BUDGET_MSGS_PER_SEC);
    }

    pub(crate) fn effective_budget(&self) -> u64 {
        *read_unpoisoned(&self.budget)
    }

    pub(crate) fn set_byte_budget(&self, bytes_per_sec: u64) {
        *write_unpoisoned(&self.byte_budget) = bytes_per_sec.min(MAX_BUDGET_BYTES_PER_SEC);
    }

    pub(crate) fn effective_byte_budget(&self) -> u64 {
        *read_unpoisoned(&self.byte_budget)
    }

    pub(crate) fn byte_budget_lazy_msgs(&self) -> u64 {
        self.byte_budget_lazy_msgs.load(Ordering::Relaxed)
    }

    pub(crate) fn set_skip_legacy_dm_bus(&self, skip: bool) {
        self.skip_legacy_dm_bus.store(skip, Ordering::Release);
    }

    pub(crate) fn skip_legacy_dm_bus(&self) -> bool {
        self.skip_legacy_dm_bus.load(Ordering::Acquire)
    }

    pub(crate) fn legacy_dm_bus_dropped(&self) -> u64 {
        self.legacy_dm_bus_dropped.load(Ordering::Relaxed)
    }

    /// #2456: `hook` raises a pass-through DM inbox topic to Critical. A
    /// relay sees only the topic id of another agent's inbox, so without the
    /// hook sg treats it as Normal: IHAVE goes to a sample of the lazy peers
    /// on the coalesce tick, and the frame can be shed under pressure.
    pub(crate) fn set_relayed_inbox_priority_hook(
        &self,
        hook: impl Fn(TopicId) + Send + Sync + 'static,
    ) {
        let _ = self.relayed_inbox_priority_hook.set(Box::new(hook));
    }

    pub(crate) fn relayed_inbox_priority_topics(&self) -> usize {
        read_unpoisoned(&self.relayed_inbox_topics).raised.len()
    }

    pub(crate) fn relayed_inbox_priority_saturated(&self) -> u64 {
        self.relayed_inbox_priority_saturated
            .load(Ordering::Relaxed)
    }

    fn note_relayed_dm_inbox_topic(&self, topic: &TopicId, payload: &[u8]) {
        let Some(hook) = self.relayed_inbox_priority_hook.get() else {
            return;
        };
        if read_unpoisoned(&self.relayed_inbox_topics)
            .raised
            .contains(topic)
            || !is_canonical_dm_inbox_frame(topic, payload)
        {
            return;
        }
        let Some(sender) = claimed_sender(payload) else {
            return;
        };
        // sg holds its validator lock here, so everything cheap that can refuse
        // the topic comes before the signature check.
        {
            let topics = read_unpoisoned(&self.relayed_inbox_topics);
            if topics.is_full() {
                self.relayed_inbox_priority_saturated
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            if topics.sender_is_full(&sender) {
                return;
            }
        }
        if !self
            .relayed_inbox_verify_budget
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .try_take(&sender, Instant::now())
        {
            return;
        }
        #[cfg(test)]
        self.relayed_inbox_verifies.fetch_add(1, Ordering::Relaxed);
        // The inner name and sender are attacker-chosen until the author's
        // ML-DSA signature is checked.
        if crate::gossip::pubsub::decode_verified_signed_envelope(payload).is_err() {
            return;
        }
        {
            let mut topics = write_unpoisoned(&self.relayed_inbox_topics);
            // Another worker may have changed the set during the check.
            if topics.raised.contains(topic) || topics.is_full() || topics.sender_is_full(&sender) {
                return;
            }
            topics.raised.insert(*topic);
            *topics.per_sender.entry(sender).or_default() += 1;
        }
        hook(*topic);
    }

    pub(crate) fn set_group_delivery(&self, policy: Arc<GroupDeliveryPolicy>) {
        let _ = self.group_delivery.set(policy);
    }

    pub(crate) fn install_leaf_push_tap(
        &self,
        tx: tokio::sync::mpsc::Sender<([u8; 32], bytes::Bytes, Option<crate::identity::AgentId>)>,
        dropped_counter: Arc<AtomicU64>,
        has_subscribers: Arc<AtomicBool>,
    ) {
        if self
            .leaf_push_has_subscribers
            .set(Arc::clone(&has_subscribers))
            .is_err()
        {
            self.leaf_push_tap_replaced.store(true, Ordering::Release);
        }
        *self
            .leaf_push_tap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((tx, dropped_counter, has_subscribers));
    }

    fn has_leaf_subscribers(&self) -> bool {
        if !self.leaf_push_tap_replaced.load(Ordering::Acquire) {
            return self
                .leaf_push_has_subscribers
                .get()
                .is_some_and(|flag| flag.load(Ordering::Relaxed));
        }
        self.leaf_push_tap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|(_, _, has_subs)| has_subs.load(Ordering::Relaxed))
    }

    pub(crate) fn leaf_push_skipped_by_reason(&self) -> LeafPushSkippedByReasonSnapshot {
        self.leaf_push_skipped.snapshot()
    }

    pub(crate) fn passthrough_bytes_by_class(&self) -> RelayPassthroughBytesByClassSnapshot {
        self.passthrough_bytes_by_class.snapshot()
    }

    pub(crate) fn register_base(&self, topic: TopicId, validator: TopicValidator) {
        write_unpoisoned(&self.base).insert(topic, validator);
    }

    /// The registry install runs under the `registered` write lock, so map
    /// membership and the validator's presence on the registry cannot disagree.
    ///
    /// The composite is installed for every new topic, also at
    /// [`RELAY_TOPIC_CAP`]. When `pop_longest_idle` finds no topic to evict,
    /// the map grows past the cap instead.
    pub(crate) fn ensure_registered<R: ValidatorRegistry + ?Sized>(
        self: &Arc<Self>,
        registry: &R,
        topic: TopicId,
    ) {
        self.ensure_registered_with_cap(registry, topic, RELAY_TOPIC_CAP);
    }

    fn ensure_registered_with_cap<R: ValidatorRegistry + ?Sized>(
        self: &Arc<Self>,
        registry: &R,
        topic: TopicId,
        cap: usize,
    ) {
        if self.note_topic_use(&topic) {
            return;
        }
        let mut registered = write_unpoisoned(&self.registered);
        let now_secs = unix_now_secs();
        if registered.touch(&topic, now_secs) {
            return;
        }
        let evicted = self.evict_to_below_cap(&mut registered, cap, registry);
        let fanout = Arc::clone(self);
        let validator: TopicValidator =
            Arc::new(move |topic, payload| fanout.verdict(topic, payload));
        registry.install_topic_validator(topic, validator);
        registered.insert(topic, now_secs);
        drop(registered);
        self.drop_buckets(&evicted);
    }

    /// Takes the contents of the `registered` write guard, so the registry
    /// clear cannot interleave with a concurrent install.
    fn evict_to_below_cap<R: ValidatorRegistry + ?Sized>(
        &self,
        registered: &mut RegisteredTopics,
        cap: usize,
        registry: &R,
    ) -> Vec<TopicId> {
        let mut evicted = Vec::new();
        if registered.topics.len() < cap {
            return evicted;
        }
        {
            let subscribed = read_unpoisoned(&self.subscribed_topic_ids);
            let base = read_unpoisoned(&self.base);
            while registered.topics.len() >= cap {
                let Some(victim) = registered.pop_longest_idle(|topic| {
                    subscribed.contains(topic) || base.contains_key(topic)
                }) else {
                    break;
                };
                evicted.push(victim);
            }
        }
        // The guards above are released first: saorsa-gossip runs `verdict`,
        // which reads both, while it holds its own validator lock.
        for topic in &evicted {
            registry.clear_topic_validator(*topic);
        }
        evicted
    }

    fn note_topic_use(&self, topic: &TopicId) -> bool {
        read_unpoisoned(&self.registered).touch(topic, unix_now_secs())
    }

    fn drop_buckets(&self, topics: &[TopicId]) {
        if topics.is_empty() {
            return;
        }
        let mut buckets = write_unpoisoned(&self.buckets);
        for topic in topics {
            buckets.remove(topic);
        }
        drop(buckets);
        let mut byte_buckets = write_unpoisoned(&self.byte_buckets);
        for topic in topics {
            byte_buckets.remove(topic);
        }
    }

    fn evict_idle<R: ValidatorRegistry + ?Sized>(
        &self,
        now_secs: u64,
        idle_secs: u64,
        registry: &R,
    ) -> Vec<TopicId> {
        let mut registered = write_unpoisoned(&self.registered);
        let evicted = {
            let subscribed = read_unpoisoned(&self.subscribed_topic_ids);
            let base = read_unpoisoned(&self.base);
            registered.remove_idle(now_secs, idle_secs, |topic| {
                subscribed.contains(topic) || base.contains_key(topic)
            })
        };
        // Still under the `registered` write lock: the registry clear must not
        // interleave with a concurrent install.
        for topic in &evicted {
            registry.clear_topic_validator(*topic);
        }
        drop(registered);
        self.drop_buckets(&evicted);
        evicted
    }

    pub(crate) fn evict_idle_topics<R: ValidatorRegistry + ?Sized>(&self, registry: &R) {
        self.evict_idle(unix_now_secs(), RELAY_TOPIC_IDLE_SECS, registry);
    }

    #[cfg(test)]
    fn registered_write_locked_for_test(&self) -> bool {
        self.registered.try_write().is_err()
    }

    #[cfg(test)]
    pub(crate) fn verdict_for_test(&self, topic: &TopicId, payload: &[u8]) -> ValidationAction {
        self.verdict(topic, payload)
    }

    pub(crate) fn registered_topics(&self) -> usize {
        read_unpoisoned(&self.registered).topics.len()
    }

    pub(crate) fn forward_msgs(&self) -> u64 {
        self.forward_msgs.load(Ordering::Relaxed)
    }

    pub(crate) fn unsigned_inner_v1_dropped(&self) -> u64 {
        self.unsigned_inner_v1_dropped.load(Ordering::Relaxed)
    }

    fn verdict(&self, topic: &TopicId, payload: &[u8]) -> ValidationAction {
        let is_signed_v2_or_v3 = matches!(payload.first(), Some(0x02 | 0x03));
        // #2487: a node that opted out of the legacy bus neither delivers nor
        // forwards it, whatever its participation mode.
        if *topic == self.dm_bus_topic && self.skip_legacy_dm_bus() {
            self.legacy_dm_bus_dropped.fetch_add(1, Ordering::Relaxed);
            if is_signed_v2_or_v3 && self.has_leaf_subscribers() {
                self.leaf_push_skipped
                    .dm_excluded
                    .fetch_add(1, Ordering::Relaxed);
            }
            return ValidationAction::Drop;
        }
        // #1226: the machine's valid outer signature cannot authorize an
        // unsigned author payload. SG applies this composite after outer
        // verification, including key-cache replay, and marks Drop entries
        // never-serveable before any delivery, IHAVE or EAGER forwarding.
        if is_unsigned_inner_v1(payload) {
            self.unsigned_inner_v1_dropped
                .fetch_add(1, Ordering::Relaxed);
            return ValidationAction::Drop;
        }
        let base = read_unpoisoned(&self.base).get(topic).cloned();
        if let Some(validator) = base {
            let action = validator(topic, payload);
            if action != ValidationAction::ForwardAndDeliver {
                if is_signed_v2_or_v3 && self.has_leaf_subscribers() {
                    if *topic == self.dm_bus_topic || is_dm_topic_frame(payload) {
                        self.leaf_push_skipped
                            .dm_excluded
                            .fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.leaf_push_skipped
                            .guard_drop_or_deliver_only
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                return action;
            }
        }
        let group_delivery = self.group_delivery.get();
        if let Some(policy) = group_delivery {
            if versioned_topic_name(payload).is_some_and(|name| !policy.observe_frame(name, *topic))
            {
                if is_signed_v2_or_v3 && self.has_leaf_subscribers() {
                    self.leaf_push_skipped
                        .withheld_by_roster
                        .fetch_add(1, Ordering::Relaxed);
                }
                return ValidationAction::Drop;
            }
        }
        if is_signed_v2_or_v3 {
            if *topic == self.dm_bus_topic || is_dm_topic_frame(payload) {
                if self.has_leaf_subscribers() {
                    self.leaf_push_skipped
                        .dm_excluded
                        .fetch_add(1, Ordering::Relaxed);
                }
            } else if group_delivery.is_some_and(|policy| policy.withholds_from_leaf_filter(topic))
            {
                if self.has_leaf_subscribers() {
                    self.leaf_push_skipped
                        .withheld_by_roster
                        .fetch_add(1, Ordering::Relaxed);
                }
            } else if let Some((tap, dropped, has_subscribers)) = self
                .leaf_push_tap
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
            {
                if has_subscribers.load(Ordering::Relaxed)
                    && tap
                        .try_send((
                            *topic.as_bytes(),
                            bytes::Bytes::copy_from_slice(payload),
                            None,
                        ))
                        .is_err()
                {
                    dropped.fetch_add(1, Ordering::Relaxed);
                    self.leaf_push_skipped
                        .queue_full
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        if !read_unpoisoned(&self.subscribed_topic_ids).contains(topic) {
            let class = classify_passthrough_topic(topic, &self.dm_bus_topic, payload);
            self.passthrough_bytes_by_class
                .record(class, payload.len() as u64);
            self.note_relayed_dm_inbox_topic(topic, payload);
            return ValidationAction::LazyForward;
        }
        let is_protected = self.upload_cap.is_never_wait_topic(topic);
        if !is_protected && self.upload_cap.should_degrade_forwarded_gossip() {
            self.upload_cap.record_forwarded_gossip_degraded();
            return ValidationAction::LazyForward;
        }
        if !self.spend_budgets(topic, payload.len(), is_protected) {
            return ValidationAction::LazyForward;
        }
        self.forward_msgs.fetch_add(1, Ordering::Relaxed);
        ValidationAction::ForwardAndDeliver
    }

    fn spend_budgets(&self, topic: &TopicId, payload_bytes: usize, is_protected: bool) -> bool {
        let now = Instant::now();
        let msg_rate = *read_unpoisoned(&self.budget);
        let byte_rate = if is_protected {
            0
        } else {
            *read_unpoisoned(&self.byte_budget)
        };

        if msg_rate == 0 && byte_rate == 0 {
            return true;
        }

        let mut msg_buckets = write_unpoisoned(&self.buckets);
        let mut byte_buckets = write_unpoisoned(&self.byte_buckets);

        if msg_rate != 0
            && !msg_buckets
                .entry(*topic)
                .or_insert_with(TokenBucket::full)
                .refill_and_has_token(msg_rate, now)
        {
            return false;
        }

        if byte_rate != 0
            && !byte_buckets
                .entry(*topic)
                .or_insert_with(ByteTokenBucket::full)
                .try_acquire(payload_bytes, byte_rate, now)
        {
            self.byte_budget_lazy_msgs.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        if msg_rate != 0 {
            if let Some(bucket) = msg_buckets.get_mut(topic) {
                bucket.deduct_one();
            }
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::PoisonError;

    fn subscriber_set() -> Arc<RwLock<HashSet<TopicId>>> {
        Arc::new(RwLock::new(HashSet::new()))
    }

    struct NoopRegistry;
    impl ValidatorRegistry for NoopRegistry {
        fn install_topic_validator(&self, _topic: TopicId, _validator: TopicValidator) {}
        fn clear_topic_validator(&self, _topic: TopicId) {}
    }

    struct LockProbingRegistry {
        fanout: Arc<RelayFanout>,
        ops: Mutex<Vec<(&'static str, TopicId)>>,
    }

    impl ValidatorRegistry for LockProbingRegistry {
        fn install_topic_validator(&self, topic: TopicId, _validator: TopicValidator) {
            assert!(
                self.fanout.registered_write_locked_for_test(),
                "install must run under the registered lifecycle lock (P1)"
            );
            self.ops
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(("install", topic));
        }

        fn clear_topic_validator(&self, topic: TopicId) {
            assert!(
                self.fanout.registered_write_locked_for_test(),
                "clear must run under the registered lifecycle lock (P1)"
            );
            self.ops
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(("clear", topic));
        }
    }

    #[test]
    fn issue1226_unsigned_inner_v1_drops_before_base_and_fanout() {
        let subscribed = subscriber_set();
        let fanout = RelayFanout::new(Arc::clone(&subscribed));
        let topic = TopicId::new([26; 32]);
        let base_calls = Arc::new(AtomicU64::new(0));
        let calls = Arc::clone(&base_calls);
        fanout.register_base(
            topic,
            Arc::new(move |_, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                ValidationAction::ForwardAndDeliver
            }),
        );
        for consumed in [false, true] {
            if consumed {
                write_unpoisoned(&subscribed).insert(topic);
            }
            assert_eq!(
                fanout.verdict(&topic, b"\0\x01tdata"),
                ValidationAction::Drop
            );
            assert_eq!(fanout.verdict(&topic, b"\0\0"), ValidationAction::Drop);
        }
        assert_eq!(fanout.unsigned_inner_v1_dropped(), 4);
        assert_eq!(base_calls.load(Ordering::Relaxed), 0);
        assert_eq!(fanout.forward_msgs(), 0);
        assert!(read_unpoisoned(&fanout.buckets).is_empty());
        for signed_prefix in [2, 3] {
            assert_eq!(
                fanout.verdict(&topic, &[signed_prefix, 0]),
                ValidationAction::ForwardAndDeliver
            );
        }
        assert_eq!(fanout.unsigned_inner_v1_dropped(), 4);
    }

    #[test]
    fn issue1226_unsigned_classifier_keeps_version_and_shape_boundaries() {
        assert!(is_unsigned_inner_v1(b"\0\x02\xc3\xa9payload"));
        let mut longest = vec![1, 255];
        longest.extend(vec![b'x'; 511]);
        assert!(is_unsigned_inner_v1(&longest));
        for malformed in [&b""[..], &b"\0"[..], &b"\0\x02t"[..], &b"\0\x01\xff"[..]] {
            assert!(!is_unsigned_inner_v1(malformed));
        }
        for prefix in 2..=255 {
            let mut bytes = vec![prefix, 0];
            bytes.extend(vec![b'x'; usize::from(prefix) * 256]);
            assert!(!is_unsigned_inner_v1(&bytes));
        }
    }

    #[test]
    fn c2_unconsumed_topic_is_always_lazy_even_with_budget() {
        let subscribed = subscriber_set();
        let fanout = RelayFanout::new(Arc::clone(&subscribed));
        fanout.set_budget(100);
        let topic = TopicId::new([7; 32]);
        for _ in 0..10 {
            assert_eq!(
                fanout.verdict(&topic, b"payload"),
                ValidationAction::LazyForward
            );
        }
        write_unpoisoned(&subscribed).insert(topic);
        assert_eq!(
            fanout.verdict(&topic, b"payload"),
            ValidationAction::ForwardAndDeliver
        );
        write_unpoisoned(&subscribed).remove(&topic);
        assert_eq!(
            fanout.verdict(&topic, b"payload"),
            ValidationAction::LazyForward
        );
    }

    #[test]
    fn c3_budget_exhausts_then_refills() {
        let subscribed = subscriber_set();
        let fanout = RelayFanout::new(Arc::clone(&subscribed));
        fanout.set_budget(2);
        let topic = TopicId::new([9; 32]);
        write_unpoisoned(&subscribed).insert(topic);
        assert_eq!(
            fanout.verdict(&topic, b"p1"),
            ValidationAction::ForwardAndDeliver
        );
        assert_eq!(
            fanout.verdict(&topic, b"p2"),
            ValidationAction::ForwardAndDeliver
        );
        assert_eq!(
            fanout.verdict(&topic, b"p3"),
            ValidationAction::LazyForward,
            "burst capacity exhausted — storm degrades to lazy"
        );
        let mut bucket = TokenBucket::full();
        let t0 = Instant::now();
        assert!(bucket.try_acquire(2, t0), "first token");
        assert!(bucket.try_acquire(2, t0), "second token");
        assert!(
            !bucket.try_acquire(2, t0),
            "burst capacity (1s of rate) exhausted"
        );
        assert!(
            !bucket.try_acquire(2, t0 + std::time::Duration::from_millis(400)),
            "0.4s refills only 0.8 tokens"
        );
        assert!(
            bucket.try_acquire(2, t0 + std::time::Duration::from_millis(600)),
            "1s total refills one full token"
        );
        let mut t = t0 + std::time::Duration::from_secs(10);
        for _ in 0..100 {
            assert!(bucket.try_acquire(2, t), "at-rate acquire must hold");
            t += std::time::Duration::from_millis(500);
        }
    }

    #[test]
    fn c3_zero_budget_disables_the_gate() {
        let subscribed = subscriber_set();
        let fanout = RelayFanout::new(Arc::clone(&subscribed));
        fanout.set_budget(0);
        let topic = TopicId::new([3; 32]);
        write_unpoisoned(&subscribed).insert(topic);
        for _ in 0..1000 {
            assert_eq!(
                fanout.verdict(&topic, b"payload"),
                ValidationAction::ForwardAndDeliver
            );
        }
    }

    #[test]
    fn effective_budget_reports_the_enforced_clamp() {
        let fanout = RelayFanout::new(subscriber_set());
        assert_eq!(fanout.effective_budget(), 50, "construction default");
        fanout.set_budget(1_000_000);
        assert_eq!(fanout.effective_budget(), MAX_BUDGET_MSGS_PER_SEC);
        fanout.set_budget(0);
        assert_eq!(fanout.effective_budget(), 0);
    }

    #[test]
    fn base_suppression_wins_over_fanout_policy() {
        let subscribed = subscriber_set();
        let fanout = RelayFanout::new(subscribed);
        fanout.set_budget(100);
        let topic = TopicId::new([5; 32]);
        let verdicts = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&verdicts);
        fanout.register_base(
            topic,
            Arc::new(move |_topic, _payload| {
                counter.fetch_add(1, Ordering::Relaxed);
                ValidationAction::Drop
            }),
        );
        assert_eq!(fanout.verdict(&topic, b"payload"), ValidationAction::Drop);
        assert_eq!(verdicts.load(Ordering::Relaxed), 1, "base ran exactly once");

        fanout.register_base(topic, Arc::new(|_t, _p| ValidationAction::DeliverOnly));
        assert_eq!(
            fanout.verdict(&topic, b"payload"),
            ValidationAction::DeliverOnly
        );

        fanout.register_base(
            topic,
            Arc::new(|_t, _p| ValidationAction::ForwardAndDeliver),
        );

        assert_eq!(
            fanout.verdict(&topic, b"payload"),
            ValidationAction::LazyForward
        );
    }
    #[test]
    fn idle_relay_topics_are_evicted_active_subscribed_and_base_survive() {
        let subscribed = subscriber_set();
        let fanout = RelayFanout::new(Arc::clone(&subscribed));

        let idle_unsub = TopicId::new([11; 32]);
        let active_unsub = TopicId::new([12; 32]);
        let idle_sub = TopicId::new([13; 32]);
        let idle_base = TopicId::new([14; 32]);
        let now = 10_000u64;
        let stale = now - 2 * RELAY_TOPIC_IDLE_SECS;
        {
            let mut registered = write_unpoisoned(&fanout.registered);
            for (topic, stamp) in [
                (idle_unsub, stale),
                (active_unsub, now),
                (idle_sub, stale),
                (idle_base, stale),
            ] {
                registered.insert(topic, stamp);
            }
        }
        write_unpoisoned(&subscribed).insert(idle_sub);
        fanout.register_base(
            idle_base,
            Arc::new(|_t, _p| ValidationAction::ForwardAndDeliver),
        );
        {
            let mut buckets = write_unpoisoned(&fanout.buckets);
            buckets.insert(idle_unsub, TokenBucket::full());
            buckets.insert(idle_sub, TokenBucket::full());
        }

        let evicted = fanout.evict_idle(now, RELAY_TOPIC_IDLE_SECS, &NoopRegistry);

        assert_eq!(
            evicted,
            vec![idle_unsub],
            "only the idle+unsubscribed+baseless topic is evicted"
        );
        assert_eq!(
            fanout.registered_topics(),
            3,
            "active, subscribed and base topics survive"
        );
        assert!(
            !read_unpoisoned(&fanout.buckets).contains_key(&idle_unsub),
            "the evicted topic's bucket is reclaimed too"
        );
        assert!(
            read_unpoisoned(&fanout.buckets).contains_key(&idle_sub),
            "a surviving topic keeps its bucket"
        );
    }

    #[test]
    fn relay_topic_state_is_bounded_under_topic_churn() {
        let fanout = RelayFanout::new(subscriber_set());
        let now = 10_000u64;
        let stale = now - 2 * RELAY_TOPIC_IDLE_SECS;
        {
            let mut registered = write_unpoisoned(&fanout.registered);
            let mut buckets = write_unpoisoned(&fanout.buckets);
            for i in 0..1_000u32 {
                let mut bytes = [0u8; 32];
                bytes[..4].copy_from_slice(&i.to_be_bytes());
                let topic = TopicId::new(bytes);
                registered.insert(topic, stale);
                buckets.insert(topic, TokenBucket::full());
            }
        }
        assert_eq!(fanout.registered_topics(), 1_000);

        let evicted = fanout.evict_idle(now, RELAY_TOPIC_IDLE_SECS, &NoopRegistry);

        assert_eq!(evicted.len(), 1_000);
        assert_eq!(
            fanout.registered_topics(),
            0,
            "nothing survives a fully idle universe"
        );
        assert!(
            read_unpoisoned(&fanout.buckets).is_empty(),
            "every evicted topic's bucket is reclaimed"
        );
    }

    #[test]
    fn inbound_sight_refreshes_last_use_against_eviction() {
        let fanout = RelayFanout::new(subscriber_set());
        let topic = TopicId::new([15; 32]);
        write_unpoisoned(&fanout.registered).insert(topic, 0);

        fanout.note_topic_use(&topic);

        let evicted = fanout.evict_idle(unix_now_secs(), RELAY_TOPIC_IDLE_SECS, &NoopRegistry);
        assert!(evicted.is_empty(), "a freshly sighted topic is not idle");
        assert_eq!(fanout.registered_topics(), 1);
    }

    #[test]
    fn install_and_clear_are_serialized_under_the_lifecycle_lock() {
        let fanout = RelayFanout::new(subscriber_set());
        let registry = LockProbingRegistry {
            fanout: Arc::clone(&fanout),
            ops: Mutex::new(Vec::new()),
        };
        let topic = TopicId::new([21; 32]);
        let now = 10_000u64;

        fanout.ensure_registered(&registry, topic);
        assert_eq!(fanout.registered_topics(), 1);

        write_unpoisoned(&fanout.registered).insert(topic, now - 2 * RELAY_TOPIC_IDLE_SECS);
        let evicted = fanout.evict_idle(now, RELAY_TOPIC_IDLE_SECS, &registry);
        assert_eq!(evicted, vec![topic]);
        assert_eq!(fanout.registered_topics(), 0);

        fanout.ensure_registered(&registry, topic);
        assert_eq!(fanout.registered_topics(), 1);

        let ops = registry.ops.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            *ops,
            vec![("install", topic), ("clear", topic), ("install", topic)],
            "exactly one coherent install/clear/install lifecycle"
        );
    }

    /// Holds the validators as saorsa-gossip does, so a test can see which
    /// topics would run a composite.
    struct ValidatorMapRegistry {
        fanout: Arc<RelayFanout>,
        validators: Mutex<HashMap<TopicId, TopicValidator>>,
        cleared: Mutex<Vec<TopicId>>,
    }

    impl ValidatorMapRegistry {
        fn new(fanout: &Arc<RelayFanout>) -> Self {
            Self {
                fanout: Arc::clone(fanout),
                validators: Mutex::new(HashMap::new()),
                cleared: Mutex::new(Vec::new()),
            }
        }

        fn action(&self, topic: &TopicId, payload: &[u8]) -> Option<ValidationAction> {
            let validator = self.validators.lock().unwrap().get(topic).cloned()?;
            Some(validator(topic, payload))
        }

        fn has(&self, topic: &TopicId) -> bool {
            self.validators.lock().unwrap().contains_key(topic)
        }

        fn take_cleared(&self) -> Vec<TopicId> {
            std::mem::take(&mut *self.cleared.lock().unwrap())
        }
    }

    impl ValidatorRegistry for ValidatorMapRegistry {
        fn install_topic_validator(&self, topic: TopicId, validator: TopicValidator) {
            assert!(self.fanout.registered_write_locked_for_test());
            self.validators.lock().unwrap().insert(topic, validator);
        }

        fn clear_topic_validator(&self, topic: TopicId) {
            assert!(self.fanout.registered_write_locked_for_test());
            self.validators.lock().unwrap().remove(&topic);
            self.cleared.lock().unwrap().push(topic);
        }
    }

    fn numbered_topic(i: usize) -> TopicId {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
        TopicId::new(bytes)
    }

    fn assert_index_consistent(fanout: &RelayFanout) {
        let registered = read_unpoisoned(&fanout.registered);
        let indexed = registered
            .topics
            .iter()
            .filter_map(|(topic, entry)| entry.idle_key.map(|key| (key, *topic)))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(registered.idle_order, indexed);
    }

    #[test]
    fn cap_holds_under_a_topic_flood_and_every_new_topic_gets_a_composite() {
        let fanout = RelayFanout::new(subscriber_set());
        let registry = ValidatorMapRegistry::new(&fanout);
        let flood = RELAY_TOPIC_CAP + 500;
        for i in 0..flood {
            let topic = numbered_topic(i);
            fanout.ensure_registered(&registry, topic);
            assert!(fanout.registered_topics() <= RELAY_TOPIC_CAP);
            assert_eq!(
                registry.action(&topic, b"payload"),
                Some(ValidationAction::LazyForward),
                "a new topic must never be left on the fail-open default"
            );
        }
        assert_eq!(fanout.registered_topics(), RELAY_TOPIC_CAP);
        assert_eq!(registry.validators.lock().unwrap().len(), RELAY_TOPIC_CAP);
        let cleared = registry.take_cleared();
        assert_eq!(cleared.len(), 500);
        assert!(cleared.iter().all(|topic| !registry.has(topic)));
        assert_index_consistent(&fanout);
    }

    #[test]
    fn cap_evicts_the_longest_idle_topic_and_its_buckets() {
        let fanout = RelayFanout::new(subscriber_set());
        let registry = ValidatorMapRegistry::new(&fanout);
        let now = unix_now_secs();
        let [refreshed, oldest, newer, incoming] = [1, 2, 3, 4].map(numbered_topic);
        for (topic, idle) in [(newer, 100), (refreshed, 300), (oldest, 200)] {
            fanout.ensure_registered(&registry, topic);
            write_unpoisoned(&fanout.registered).insert(topic, now - idle);
            write_unpoisoned(&fanout.buckets).insert(topic, TokenBucket::full());
            write_unpoisoned(&fanout.byte_buckets).insert(topic, ByteTokenBucket::full());
        }
        assert!(fanout.note_topic_use(&refreshed));

        fanout.ensure_registered_with_cap(&registry, incoming, 3);

        assert_eq!(registry.take_cleared(), vec![oldest]);
        assert_eq!(fanout.registered_topics(), 3);
        assert!(!registry.has(&oldest));
        for topic in [refreshed, newer, incoming] {
            assert!(registry.has(&topic));
        }
        let buckets = read_unpoisoned(&fanout.buckets);
        let byte_buckets = read_unpoisoned(&fanout.byte_buckets);
        assert!(!buckets.contains_key(&oldest) && !byte_buckets.contains_key(&oldest));
        assert!(buckets.contains_key(&newer) && byte_buckets.contains_key(&newer));
        assert_index_consistent(&fanout);
    }

    #[test]
    fn cap_never_evicts_subscribed_or_base_topics() {
        let subscribed = subscriber_set();
        let fanout = RelayFanout::new(Arc::clone(&subscribed));
        let registry = ValidatorMapRegistry::new(&fanout);
        let stale = unix_now_secs() - 2 * RELAY_TOPIC_IDLE_SECS;
        let [own, base] = [1, 2].map(numbered_topic);
        write_unpoisoned(&subscribed).insert(own);
        fanout.register_base(base, Arc::new(|_, _| ValidationAction::ForwardAndDeliver));
        for topic in [own, base] {
            fanout.ensure_registered(&registry, topic);
            write_unpoisoned(&fanout.registered).insert(topic, stale);
        }
        for i in 100..200 {
            fanout.ensure_registered_with_cap(&registry, numbered_topic(i), 4);
            assert!(fanout.registered_topics() <= 4);
        }
        assert!(registry.has(&own) && registry.has(&base));
        let cleared = registry.take_cleared();
        assert!(!cleared.contains(&own) && !cleared.contains(&base));
        assert_index_consistent(&fanout);
    }

    #[test]
    fn own_subscription_at_the_cap_is_registered_with_its_composite() {
        let subscribed = subscriber_set();
        let fanout = RelayFanout::new(Arc::clone(&subscribed));
        let registry = ValidatorMapRegistry::new(&fanout);
        for i in 0..4 {
            fanout.ensure_registered_with_cap(&registry, numbered_topic(i), 4);
        }
        let own = numbered_topic(50);
        write_unpoisoned(&subscribed).insert(own);
        fanout.ensure_registered_with_cap(&registry, own, 4);
        assert_eq!(fanout.registered_topics(), 4);
        assert_eq!(
            registry.action(&own, b"payload"),
            Some(ValidationAction::ForwardAndDeliver)
        );
        assert_eq!(
            registry.action(&own, b"\0\x01tdata"),
            Some(ValidationAction::Drop),
            "the composite's unsigned-inner drop applies"
        );
    }

    #[test]
    fn without_an_eligible_victim_the_map_grows_and_later_shrinks_to_the_cap() {
        let subscribed = subscriber_set();
        let fanout = RelayFanout::new(Arc::clone(&subscribed));
        let registry = ValidatorMapRegistry::new(&fanout);
        let own = [0, 1, 2, 3, 4].map(numbered_topic);
        write_unpoisoned(&subscribed).extend(own);
        for topic in own {
            fanout.ensure_registered_with_cap(&registry, topic, 3);
            assert!(registry.has(&topic));
        }
        assert_eq!(fanout.registered_topics(), own.len());

        for i in 100..110 {
            let relay = numbered_topic(i);
            fanout.ensure_registered_with_cap(&registry, relay, 3);
            assert!(registry.has(&relay));
            assert_eq!(
                fanout.registered_topics(),
                own.len() + 1,
                "one relay topic replaces the last"
            );
        }
        assert!(own.iter().all(|topic| registry.has(topic)));

        write_unpoisoned(&subscribed).clear();
        assert!(fanout
            .evict_idle(unix_now_secs(), RELAY_TOPIC_IDLE_SECS, &registry)
            .is_empty());
        assert_index_consistent(&fanout);
        fanout.ensure_registered_with_cap(&registry, numbered_topic(200), 3);
        assert_eq!(fanout.registered_topics(), 3);
        assert_index_consistent(&fanout);
    }

    #[test]
    fn idle_sweep_keeps_the_index_consistent() {
        let fanout = RelayFanout::new(subscriber_set());
        let registry = ValidatorMapRegistry::new(&fanout);
        let now = unix_now_secs();
        let [idle, live] = [1, 2].map(numbered_topic);
        fanout.ensure_registered(&registry, live);
        fanout.ensure_registered(&registry, idle);
        write_unpoisoned(&fanout.registered).insert(idle, now - 2 * RELAY_TOPIC_IDLE_SECS);
        assert_eq!(
            fanout.evict_idle(now, RELAY_TOPIC_IDLE_SECS, &registry),
            vec![idle]
        );
        assert!(!registry.has(&idle) && registry.has(&live));
        assert_index_consistent(&fanout);
    }

    #[test]
    fn upload_cap_degrades_normal_forwarded_gossip_but_protects_control_topics() {
        let subscribed = subscriber_set();
        let normal_topic = TopicId::from_entity(b"x0x.groups.public.v1");
        let revocation_topic = TopicId::from_entity(crate::REVOCATION_TOPIC.as_bytes());
        let group_meta_topic = TopicId::from_entity(b"x0x.group.0123456789abcdef.meta");
        {
            let mut guard = write_unpoisoned(&subscribed);
            guard.insert(normal_topic);
            guard.insert(revocation_topic);
            guard.insert(group_meta_topic);
        }

        let cap = crate::network::upload_cap::UploadCap::new(Some(3.0));
        cap.register_never_wait_topic(group_meta_topic);
        let fanout = RelayFanout::new_with_upload_cap(subscribed, Arc::clone(&cap));

        let payload = [0x02u8, 0x00, 0x01, 0x02];
        assert_eq!(
            fanout.verdict(&normal_topic, &payload),
            ValidationAction::ForwardAndDeliver
        );

        cap.record_sent(crate::network::upload_cap::UploadClass::NeverWait, 350_000);
        assert_eq!(
            fanout.verdict(&normal_topic, &payload),
            ValidationAction::LazyForward,
            "normal subscribed topic must degrade to announce-only under upload cap pressure"
        );
        assert_eq!(cap.status().forwarded_gossip_degraded_msgs, 1);
        assert_eq!(
            fanout.verdict(&revocation_topic, &payload),
            ValidationAction::ForwardAndDeliver,
            "revocation carrier must never degrade under upload cap pressure"
        );
        assert_eq!(
            fanout.verdict(&group_meta_topic, &payload),
            ValidationAction::ForwardAndDeliver,
            "group-control metadata topic must never degrade under upload cap pressure"
        );
    }

    #[test]
    fn p8_per_topic_byte_budget_degrades_large_bursts_and_protects_never_wait_topics() {
        let subscribed = subscriber_set();
        let normal_topic = TopicId::from_entity(b"x0x.groups.public.v1");
        let revocation_topic = TopicId::from_entity(crate::REVOCATION_TOPIC.as_bytes());
        {
            let mut guard = write_unpoisoned(&subscribed);
            guard.insert(normal_topic);
            guard.insert(revocation_topic);
        }

        let cap = crate::network::upload_cap::UploadCap::measure_only();
        let fanout = RelayFanout::new_with_upload_cap(subscribed, cap);
        fanout.set_budget(0);
        fanout.set_byte_budget(10_000);
        assert_eq!(fanout.effective_byte_budget(), 10_000);

        let chunk = vec![0xABu8; 4_500];
        assert_eq!(
            fanout.verdict(&normal_topic, &chunk),
            ValidationAction::ForwardAndDeliver
        );
        assert_eq!(
            fanout.verdict(&normal_topic, &chunk),
            ValidationAction::ForwardAndDeliver
        );
        assert_eq!(
            fanout.verdict(&normal_topic, &chunk),
            ValidationAction::LazyForward
        );
        assert_eq!(fanout.byte_budget_lazy_msgs(), 1);

        let oversized = vec![0xCDu8; 12_000];
        assert_eq!(
            fanout.verdict(&normal_topic, &oversized),
            ValidationAction::LazyForward
        );
        assert_eq!(fanout.byte_budget_lazy_msgs(), 2);

        for _ in 0..5 {
            assert_eq!(
                fanout.verdict(&revocation_topic, &oversized),
                ValidationAction::ForwardAndDeliver
            );
        }

        fanout.set_byte_budget(u64::MAX);
        assert_eq!(fanout.effective_byte_budget(), MAX_BUDGET_BYTES_PER_SEC);
        fanout.set_byte_budget(0);
        assert_eq!(fanout.effective_byte_budget(), 0);
        assert_eq!(
            fanout.verdict(&normal_topic, &oversized),
            ValidationAction::ForwardAndDeliver
        );
    }

    #[test]
    fn p8_byte_token_bucket_refills_and_eviction_reclaims_idle_byte_buckets() {
        let t0 = Instant::now();
        let mut bucket = ByteTokenBucket {
            tokens: 1_000 * TOKEN_UNITS_PER_BYTE,
            last_refill: t0,
        };
        assert!(bucket.try_acquire(1_000, 1_000, t0));
        assert!(!bucket.try_acquire(500, 1_000, t0));
        assert!(bucket.try_acquire(500, 1_000, t0 + std::time::Duration::from_millis(500)));

        let fanout = RelayFanout::new(subscriber_set());
        let idle = TopicId::new([77; 32]);
        let now = 20_000u64;
        write_unpoisoned(&fanout.registered).insert(idle, now - 2 * RELAY_TOPIC_IDLE_SECS);
        write_unpoisoned(&fanout.byte_buckets).insert(idle, ByteTokenBucket::full());

        let evicted = fanout.evict_idle(now, RELAY_TOPIC_IDLE_SECS, &NoopRegistry);
        assert_eq!(evicted, vec![idle]);
        assert!(!read_unpoisoned(&fanout.byte_buckets).contains_key(&idle));
    }

    #[test]
    fn p8_msg_and_byte_budgets_are_atomic_on_denial() {
        let subscribed = subscriber_set();
        let topic = TopicId::from_entity(b"x0x.groups.public.v1");
        write_unpoisoned(&subscribed).insert(topic);

        let fanout = RelayFanout::new(subscribed);
        fanout.set_budget(2);
        fanout.set_byte_budget(1_000);

        let oversized = vec![0xEEu8; 1_500];
        assert_eq!(
            fanout.verdict(&topic, &oversized),
            ValidationAction::LazyForward
        );
        assert_eq!(fanout.byte_budget_lazy_msgs(), 1);

        let small = vec![0x11u8; 400];
        assert_eq!(
            fanout.verdict(&topic, &small),
            ValidationAction::ForwardAndDeliver
        );
        assert_eq!(
            fanout.verdict(&topic, &small),
            ValidationAction::ForwardAndDeliver
        );
        assert_eq!(
            fanout.verdict(&topic, &small),
            ValidationAction::LazyForward
        );
        assert_eq!(
            fanout.byte_budget_lazy_msgs(),
            1,
            "message-budget denial must not increment byte-budget lazy counter"
        );
    }

    #[test]
    fn leaf_push_tap_fires_for_unsubscribed_signed_topic_skips_v1_and_counts_full_drops() {
        let subscribed = subscriber_set();
        let unsubscribed_topic = TopicId::from_entity(b"x0x.leaf.only.topic");
        let fanout = RelayFanout::new(subscribed);
        let dropped = Arc::new(AtomicU64::new(0));
        let has_subscribers = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        fanout.install_leaf_push_tap(tx, Arc::clone(&dropped), Arc::clone(&has_subscribers));

        let v2_frame = vec![0x02, 0xAA, 0xBB];
        assert_eq!(
            fanout.verdict(&unsubscribed_topic, &v2_frame),
            ValidationAction::LazyForward
        );
        assert!(rx.try_recv().is_err());

        has_subscribers.store(true, Ordering::Relaxed);

        let v1_frame = vec![0x00, 0x01, b'a', b'x'];
        assert_eq!(
            fanout.verdict(&unsubscribed_topic, &v1_frame),
            ValidationAction::Drop
        );
        assert!(rx.try_recv().is_err());

        let unknown_ver = vec![0x09, 0xAA, 0xBB];
        assert_eq!(
            fanout.verdict(&unsubscribed_topic, &unknown_ver),
            ValidationAction::LazyForward
        );
        assert!(rx.try_recv().is_err());
        assert_eq!(dropped.load(Ordering::Relaxed), 0);

        assert_eq!(
            fanout.verdict(&unsubscribed_topic, &v2_frame),
            ValidationAction::LazyForward
        );
        let v3_frame = vec![0x03, 0xCC, 0xDD];
        assert_eq!(
            fanout.verdict(&unsubscribed_topic, &v3_frame),
            ValidationAction::LazyForward
        );
        assert_eq!(dropped.load(Ordering::Relaxed), 1);

        let (tid, payload, exclude) = rx.try_recv().expect("tap delivered first signed frame");
        assert_eq!(tid, *unsubscribed_topic.as_bytes());
        assert_eq!(payload.as_ref(), v2_frame.as_slice());
        assert!(exclude.is_none());
    }

    fn signed_inner(version: u8, topic: &str) -> Vec<u8> {
        let mut frame = vec![version];
        frame.extend_from_slice(&[0x11; 32]);
        for field in [&[0x22; 4][..], &[0x33; 3][..], topic.as_bytes()] {
            frame.extend_from_slice(&u16::try_from(field.len()).unwrap().to_be_bytes());
            frame.extend_from_slice(field);
        }
        frame.extend_from_slice(b"body");
        frame
    }

    #[test]
    fn issue2487_leaf_push_tap_excludes_dm_bus_and_inbox_frames() {
        let fanout = RelayFanout::new(subscriber_set());
        let dropped = Arc::new(AtomicU64::new(0));
        let has_subscribers = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        fanout.install_leaf_push_tap(tx, Arc::clone(&dropped), has_subscribers);

        let bus = TopicId::from_entity(crate::dm_inbox::DM_BUS_TOPIC.as_bytes());
        let inbox = crate::dm::dm_inbox_topic(&crate::identity::AgentId([0x44; 32]));
        let inbox_name = format!("x0x/dm/v1/inbox/{}", hex::encode([0x44; 32]));
        for (topic, frame) in [
            (bus, signed_inner(0x02, crate::dm_inbox::DM_BUS_TOPIC)),
            (bus, vec![0x03, 0xAA]),
            (inbox, signed_inner(0x02, &inbox_name)),
            (inbox, signed_inner(0x03, &inbox_name)),
        ] {
            assert_eq!(
                fanout.verdict(&topic, &frame),
                ValidationAction::LazyForward
            );
            assert!(rx.try_recv().is_err(), "DM frame reached the leaf push tap");
        }

        let app = TopicId::from_entity(b"x0x.leaf.only.topic");
        let app_frame = signed_inner(0x02, "x0x.leaf.only.topic");
        fanout.verdict(&app, &app_frame);
        let (tid, payload, _) = rx.try_recv().expect("non-DM signed frame is tapped");
        assert_eq!(tid, *app.as_bytes());
        assert_eq!(payload.as_ref(), app_frame.as_slice());
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
    }

    /// A real ML-DSA-signed V2 inner envelope for the given topic name.
    fn signed_v2_envelope(topic: &str) -> Vec<u8> {
        let keypair = crate::identity::AgentKeypair::generate().expect("keygen");
        signed_v2_envelope_by(&keypair, topic)
    }

    fn signed_v2_envelope_by(keypair: &crate::identity::AgentKeypair, topic: &str) -> Vec<u8> {
        let ctx = crate::gossip::pubsub::SigningContext::from_keypair(keypair);
        let payload = b"body";
        let mut signed = b"x0x-msg-v2".to_vec();
        signed.extend_from_slice(ctx.agent_id.as_bytes());
        signed.extend_from_slice(topic.as_bytes());
        signed.extend_from_slice(payload);
        let signature = ctx.sign(&signed).expect("sign inner v2");
        let mut frame = vec![0x02];
        frame.extend_from_slice(ctx.agent_id.as_bytes());
        for field in [
            ctx.public_key_bytes.as_slice(),
            signature.as_slice(),
            topic.as_bytes(),
        ] {
            frame.extend_from_slice(
                &u16::try_from(field.len())
                    .expect("field length")
                    .to_be_bytes(),
            );
            frame.extend_from_slice(field);
        }
        frame.extend_from_slice(payload);
        frame
    }

    fn canonical_inbox(agent: u8) -> (TopicId, Vec<u8>) {
        let topic = crate::dm::dm_inbox_topic(&crate::identity::AgentId([agent; 32]));
        let name = format!("x0x/dm/v1/inbox/{}", hex::encode(topic.as_bytes()));
        (topic, signed_v2_envelope(&name))
    }

    /// Start a new signature-check window, as one second of real time does.
    fn next_verify_window(fanout: &RelayFanout) {
        *fanout
            .relayed_inbox_verify_budget
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = VerifyBudget::new();
    }

    fn verifies(fanout: &RelayFanout) -> u64 {
        fanout.relayed_inbox_verifies.load(Ordering::Relaxed)
    }

    fn priority_recorder(fanout: &RelayFanout) -> Arc<Mutex<Vec<TopicId>>> {
        let raised = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&raised);
        fanout.set_relayed_inbox_priority_hook(move |topic| {
            sink.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(topic);
        });
        raised
    }

    #[test]
    fn issue2456_relay_raises_a_pass_through_dm_inbox_topic_to_critical_once() {
        let fanout = RelayFanout::new(subscriber_set());
        let raised = priority_recorder(&fanout);
        let (inbox, frame) = canonical_inbox(0x44);

        for _ in 0..3 {
            assert_eq!(
                fanout.verdict(&inbox, &frame),
                ValidationAction::LazyForward,
                "the relay verdict for an unsubscribed inbox is unchanged"
            );
        }

        assert_eq!(
            *raised.lock().unwrap_or_else(PoisonError::into_inner),
            vec![inbox],
            "the relay raises the pass-through inbox topic exactly once"
        );
        assert_eq!(fanout.relayed_inbox_priority_topics(), 1);
        assert_eq!(fanout.relayed_inbox_priority_saturated(), 0);
    }

    #[test]
    fn issue2456_relay_raises_only_the_inbox_a_frame_is_bound_to() {
        let fanout = RelayFanout::new(subscriber_set());
        let raised = priority_recorder(&fanout);
        let (inbox, frame) = canonical_inbox(0x44);
        let (other_inbox, _) = canonical_inbox(0x55);
        let app = TopicId::from_entity(b"x0x.app.topic");

        for (topic, payload) in [
            (other_inbox, frame.clone()),
            (app, frame.clone()),
            (inbox, signed_inner(0x02, "x0x/dm/v1/inbox/")),
            (inbox, signed_inner(0x02, crate::dm_inbox::DM_BUS_TOPIC)),
            (app, signed_inner(0x02, "x0x.app.topic")),
        ] {
            assert_eq!(
                fanout.verdict(&topic, &payload),
                ValidationAction::LazyForward
            );
        }

        assert!(
            raised
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "a frame whose inbox name does not carry its own topic id raises nothing"
        );
        assert_eq!(fanout.relayed_inbox_priority_topics(), 0);
    }

    #[test]
    fn issue2456_forged_inner_signature_leaves_the_inbox_topic_normal() {
        let fanout = RelayFanout::new(subscriber_set());
        let raised = priority_recorder(&fanout);
        let (inbox, _) = canonical_inbox(0x44);
        let name = format!("x0x/dm/v1/inbox/{}", hex::encode(inbox.as_bytes()));

        // Canonical name and topic id, but no valid author signature.
        let unsigned_shape = signed_inner(0x02, &name);
        let mut tampered = signed_v2_envelope(&name);
        // Signature field: version(1) + agent(32) + pk_len(2) + pubkey + sig_len(2).
        let pk_len = usize::from(u16::from_be_bytes([tampered[33], tampered[34]]));
        let sig_at = 35 + pk_len + 2;
        tampered[sig_at] ^= 0x01;

        for payload in [unsigned_shape, tampered] {
            assert_eq!(
                fanout.verdict(&inbox, &payload),
                ValidationAction::LazyForward
            );
        }

        assert!(
            raised
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "a forged inner signature must not raise the inbox topic to Critical"
        );
        assert_eq!(fanout.relayed_inbox_priority_topics(), 0);

        // A later genuine frame for the same topic still raises it.
        let genuine = signed_v2_envelope(&name);
        assert_eq!(
            fanout.verdict(&inbox, &genuine),
            ValidationAction::LazyForward
        );
        assert_eq!(
            *raised.lock().unwrap_or_else(PoisonError::into_inner),
            vec![inbox]
        );
    }

    #[test]
    fn issue2456_subscribed_inbox_is_not_raised_through_the_relay_path() {
        let subscribed = subscriber_set();
        let (inbox, frame) = canonical_inbox(0x44);
        subscribed
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(inbox);
        let fanout = RelayFanout::new(subscribed);
        let raised = priority_recorder(&fanout);

        assert_eq!(
            fanout.verdict(&inbox, &frame),
            ValidationAction::ForwardAndDeliver
        );
        assert!(raised
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty());
    }

    #[test]
    fn issue2456_relayed_inbox_priority_set_is_bounded() {
        let fanout = RelayFanout::new(subscriber_set());
        let raised = priority_recorder(&fanout);
        fanout
            .relayed_inbox_topics
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .raised
            .extend(
                (0..RELAYED_INBOX_PRIORITY_TOPIC_CAP).map(|index| {
                    TopicId::from_entity(format!("x0x.cap.filler.{index}").as_bytes())
                }),
            );
        let (inbox, frame) = canonical_inbox(0x44);

        assert_eq!(
            fanout.verdict(&inbox, &frame),
            ValidationAction::LazyForward
        );

        assert!(raised
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty());
        assert_eq!(
            fanout.relayed_inbox_priority_topics(),
            RELAYED_INBOX_PRIORITY_TOPIC_CAP
        );
        assert_eq!(fanout.relayed_inbox_priority_saturated(), 1);
        assert_eq!(verifies(&fanout), 0, "a full set must cost no verify");
    }

    #[test]
    fn issue2456_one_sender_cannot_fill_the_relayed_inbox_cap() {
        let fanout = RelayFanout::new(subscriber_set());
        let raised = priority_recorder(&fanout);
        let attacker = crate::identity::AgentKeypair::generate().expect("keygen");
        let inbox = |index: u64| {
            let topic = TopicId::from_entity(format!("x0x.attacker.{index}").as_bytes());
            let name = format!("x0x/dm/v1/inbox/{}", hex::encode(topic.as_bytes()));
            (topic, name)
        };
        let per_sender = u64::from(RELAYED_INBOX_TOPICS_PER_SENDER);

        for index in 0..per_sender + 20 {
            next_verify_window(&fanout);
            let (topic, name) = inbox(index);
            assert_eq!(
                fanout.verdict(&topic, &signed_v2_envelope_by(&attacker, &name)),
                ValidationAction::LazyForward
            );
        }
        assert_eq!(
            fanout.relayed_inbox_priority_topics(),
            usize::from(RELAYED_INBOX_TOPICS_PER_SENDER)
        );
        assert_eq!(
            verifies(&fanout),
            per_sender,
            "a sender at its limit must cost no verify"
        );

        next_verify_window(&fanout);
        let (legitimate, frame) = canonical_inbox(0x44);
        fanout.verdict(&legitimate, &frame);
        // Another author can still raise an inbox the attacker was refused.
        let (refused, name) = inbox(per_sender);
        fanout.verdict(&refused, &signed_v2_envelope(&name));
        let raised = raised.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(raised.ends_with(&[legitimate, refused]));
    }

    #[test]
    fn issue2456_forged_inbox_frames_have_a_bounded_verify_cost() {
        let fanout = RelayFanout::new(subscriber_set());
        let raised = priority_recorder(&fanout);
        for index in 0..500_u64 {
            let topic = TopicId::from_entity(format!("x0x.forged.{index}").as_bytes());
            let name = format!("x0x/dm/v1/inbox/{}", hex::encode(topic.as_bytes()));
            let mut frame = signed_inner(0x02, &name);
            // A new claimed sender per frame gets past the per-sender budget.
            frame[1..9].copy_from_slice(&index.to_be_bytes());
            assert_eq!(
                fanout.verdict(&topic, &frame),
                ValidationAction::LazyForward,
                "a frame over the budget is still relayed"
            );
        }
        // The loop can cross into later windows on a slow host.
        assert!(verifies(&fanout) < 500, "{}", verifies(&fanout));
        assert_eq!(fanout.relayed_inbox_priority_topics(), 0);

        next_verify_window(&fanout);
        let (legitimate, frame) = canonical_inbox(0x44);
        fanout.verdict(&legitimate, &frame);
        assert_eq!(
            *raised.lock().unwrap_or_else(PoisonError::into_inner),
            vec![legitimate]
        );
    }

    #[test]
    fn issue2456_verify_budget_limits_each_sender_and_the_total_per_second() {
        let start = Instant::now();
        let mut budget = VerifyBudget::new();
        budget.window_start = start;
        let take = |budget: &mut VerifyBudget, sender: u8, now| {
            (0..100)
                .filter(|_| budget.try_take(&[sender; 32], now))
                .count() as u32
        };
        assert_eq!(
            take(&mut budget, 0, start),
            RELAYED_INBOX_VERIFIES_PER_SENDER_PER_SEC
        );
        let rest: u32 = (1..100)
            .map(|sender| take(&mut budget, sender, start))
            .sum();
        assert_eq!(
            rest,
            RELAYED_INBOX_VERIFIES_PER_SEC - RELAYED_INBOX_VERIFIES_PER_SENDER_PER_SEC
        );
        assert_eq!(take(&mut budget, 200, start), 0);
        assert_eq!(
            take(&mut budget, 0, start + Duration::from_secs(1)),
            RELAYED_INBOX_VERIFIES_PER_SENDER_PER_SEC
        );
    }

    #[test]
    fn issue2487_skip_node_drops_the_legacy_dm_bus_only() {
        let subscribed = subscriber_set();
        let bus = TopicId::from_entity(crate::dm_inbox::DM_BUS_TOPIC.as_bytes());
        let inbox = TopicId::from_entity(b"x0x/dm/v1/inbox/skip-node");
        subscribed
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .extend([bus, inbox]);
        let fanout = RelayFanout::new(subscribed);
        let frame = signed_inner(0x02, crate::dm_inbox::DM_BUS_TOPIC);

        assert_eq!(
            fanout.verdict(&bus, &frame),
            ValidationAction::ForwardAndDeliver,
            "the default node still carries the bus"
        );

        fanout.set_skip_legacy_dm_bus(true);
        assert_eq!(fanout.verdict(&bus, &frame), ValidationAction::Drop);
        assert_eq!(fanout.legacy_dm_bus_dropped(), 1);
        assert_eq!(
            fanout.verdict(&inbox, &signed_inner(0x02, "x0x/dm/v1/inbox/skip-node")),
            ValidationAction::ForwardAndDeliver,
            "a skip-node still carries DM inbox topics"
        );

        fanout.set_skip_legacy_dm_bus(false);
        assert_eq!(
            fanout.verdict(&bus, &frame),
            ValidationAction::ForwardAndDeliver
        );
    }

    #[test]
    fn leaf_push_skipped_by_reason_counts_all_tap_reasons_and_stays_zero_without_subscribers() {
        let fanout = RelayFanout::new(subscriber_set());
        assert_eq!(
            fanout.leaf_push_skipped_by_reason(),
            LeafPushSkippedByReasonSnapshot::default()
        );

        let dropped = Arc::new(AtomicU64::new(0));
        let has_subscribers = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        fanout.install_leaf_push_tap(tx, Arc::clone(&dropped), Arc::clone(&has_subscribers));

        let bus = TopicId::from_entity(crate::dm_inbox::DM_BUS_TOPIC.as_bytes());
        let inbox_name = format!("x0x/dm/v1/inbox/{}", hex::encode([0x44; 32]));
        let inbox = TopicId::from_entity(inbox_name.as_bytes());
        let guarded_drop = TopicId::from_entity(b"x0x.guarded.drop");
        let guarded_deliver_only = TopicId::from_entity(b"x0x.guarded.deliver_only");
        fanout.register_base(guarded_drop, Arc::new(|_, _| ValidationAction::Drop));
        fanout.register_base(
            guarded_deliver_only,
            Arc::new(|_, _| ValidationAction::DeliverOnly),
        );

        // No leaf subscribers attached: none of these should increment skip counters.
        fanout.verdict(&bus, &signed_inner(0x02, crate::dm_inbox::DM_BUS_TOPIC));
        fanout.verdict(&guarded_drop, &signed_inner(0x02, "x0x.guarded.drop"));
        assert_eq!(
            fanout.leaf_push_skipped_by_reason(),
            LeafPushSkippedByReasonSnapshot::default()
        );

        // Attach a leaf subscriber and exercise every tap-side skip reason.
        has_subscribers.store(true, Ordering::Relaxed);

        let policy = GroupDeliveryPolicy::new(crate::gossip::GroupDelivery::Roster);
        let withheld_name = format!("x0x/group/{}/kv/{}", "aa".repeat(32), "bb".repeat(32));
        let withheld_topic = TopicId::from_entity(withheld_name.as_bytes());
        let _ = policy.note_opened(&withheld_name, withheld_topic);
        fanout.set_group_delivery(policy);

        fanout.verdict(&bus, &signed_inner(0x02, crate::dm_inbox::DM_BUS_TOPIC));
        fanout.verdict(&inbox, &signed_inner(0x03, &inbox_name));
        fanout.set_skip_legacy_dm_bus(true);
        fanout.verdict(&bus, &signed_inner(0x02, crate::dm_inbox::DM_BUS_TOPIC));
        fanout.set_skip_legacy_dm_bus(false);

        fanout.verdict(&guarded_drop, &signed_inner(0x02, "x0x.guarded.drop"));
        fanout.verdict(
            &guarded_deliver_only,
            &signed_inner(0x02, "x0x.guarded.deliver_only"),
        );

        fanout.verdict(&withheld_topic, &signed_inner(0x02, &withheld_name));

        // Fill the 1-slot tap channel, then overflow it once.
        let app_topic = TopicId::from_entity(b"x0x.app.chat");
        let app_frame = signed_inner(0x02, "x0x.app.chat");
        fanout.verdict(&app_topic, &app_frame);
        fanout.verdict(&app_topic, &app_frame);

        let snap = fanout.leaf_push_skipped_by_reason();
        assert_eq!(snap.dm_excluded, 3);
        assert_eq!(snap.guard_drop_or_deliver_only, 2);
        assert_eq!(snap.withheld_by_roster, 1);
        assert_eq!(snap.queue_full, 1);
        assert_eq!(snap.semaphore_full, 0);
        assert_eq!(snap.oversize, 0);
        assert_eq!(snap.no_direct_conn, 0);
        assert_eq!(dropped.load(Ordering::Relaxed), 1);

        let json = serde_json::to_value(snap).expect("leaf_push_skipped_by_reason json");
        for key in [
            "dm_excluded",
            "guard_drop_or_deliver_only",
            "withheld_by_roster",
            "queue_full",
            "semaphore_full",
            "oversize",
            "no_direct_conn",
        ] {
            assert!(json.get(key).is_some(), "missing {key}");
        }
    }

    #[test]
    fn relay_passthrough_bytes_by_class_default_increment_and_json_shape() {
        let subscribed = subscriber_set();
        let sub_topic = TopicId::from_entity(b"x0x.identity.announce.v2");
        subscribed
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(sub_topic);
        let fanout = RelayFanout::new(subscribed);
        assert_eq!(
            fanout.passthrough_bytes_by_class(),
            RelayPassthroughBytesByClassSnapshot::default()
        );

        // Subscribed topic is NOT pass-through.
        let sub_frame = signed_inner(0x02, "x0x.identity.announce.v2");
        assert_eq!(
            fanout.verdict(&sub_topic, &sub_frame),
            ValidationAction::ForwardAndDeliver
        );
        assert_eq!(
            fanout.passthrough_bytes_by_class(),
            RelayPassthroughBytesByClassSnapshot::default()
        );

        let cases: [(&str, &str); 16] = [
            ("x0x/dm/v1/inbox/012345", "dm_inbox"),
            (crate::dm_inbox::DM_BUS_TOPIC, "dm_bus"),
            ("x0x/group/abab/kv/01", "group_store"),
            ("x0x.directory.tag.42", "group_card"),
            ("x0x.group.abab.card", "group_card"),
            ("x0x.group.abab.meta", "group_meta"),
            ("x0x.group.abab.chat/general", "group_chat"),
            ("x0x.groups.public.demo", "group_chat"),
            ("x0x.machine.announce.v3", "identity_machine"),
            ("x0x/caps/v1", "caps"),
            ("x0x.revocation.v3", "revocation"),
            ("x0x.group.deadbeef.symphony.board", "kv_crdt"),
            ("x0x.rendezvous.shard.1", "rendezvous"),
            ("x0x.move.v1", "key_move"),
            ("x0x.presence.global", "presence"),
            ("x0x/release", "release"),
        ];
        let mut expected = std::collections::HashMap::new();
        for (name, class) in cases
            .into_iter()
            .chain(std::iter::once(("x0x.custom.unclassified", "other")))
        {
            let tid = TopicId::from_entity(name.as_bytes());
            let frame = signed_inner(0x02, name);
            assert_eq!(fanout.verdict(&tid, &frame), ValidationAction::LazyForward);
            *expected.entry(class).or_insert(0_u64) += frame.len() as u64;
        }

        let snap = fanout.passthrough_bytes_by_class();
        let json = serde_json::to_value(snap).expect("passthrough bytes json");
        for (class, bytes) in expected {
            assert_eq!(
                json[class].as_u64(),
                Some(bytes),
                "class {class} byte count mismatch"
            );
        }
    }
}
